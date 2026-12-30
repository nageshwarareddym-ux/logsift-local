"""Parsing, redaction and aggregation. No network or disk I/O."""
from __future__ import annotations

import csv
import io
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from .deployment import analyze_deployments

MAX_BYTES = 10 * 1024 * 1024
MAX_LINES = 100_000
MAX_LINE_LENGTH = 32_768
LEVELS = ("FATAL", "ERROR", "WARN", "INFO", "DEBUG", "TRACE", "UNKNOWN")
ISSUE_LEVELS = {"FATAL", "ERROR", "WARN"}
ALIASES = {"WARNING": "WARN", "CRITICAL": "FATAL", "PANIC": "FATAL", "ERR": "ERROR", "SEVERE": "ERROR", "CONFIG": "INFO", "FINE": "DEBUG", "FINER": "TRACE", "FINEST": "TRACE"}
LEVEL_RE = re.compile(r"^\s*\[?(FATAL|CRITICAL|PANIC|ERROR|ERR|SEVERE|WARNING|WARN|INFO|CONFIG|DEBUG|FINEST|FINER|FINE|TRACE)\]?\b\s*[:|\-]?\s*", re.I)
TIMESTAMP_RE = re.compile(r"^\s*\[?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)\]?\s*")
TIME_ONLY_RE = re.compile(r"^\s*((?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:[.,]\d{1,9})?)\s+")
ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
SPRING_RE = re.compile(r"^(?P<pid>\d+)\s+---\s+(?P<context>(?:\[[^\]\r\n]{0,200}\]\s*){1,3})(?P<logger>[\w.$/-]+)\s*:\s*(?P<message>.*)$")
WILDFLY_RE = re.compile(r"^\[(?P<logger>[^\]\r\n]{1,200})\]\s+\((?P<thread>[^)\r\n]{1,200})\)\s*(?P<message>.*)$")
CODE_RE = re.compile(r"\b(?:WFLY[A-Z]{2,12}|JBAS|JBOSS[A-Z]{0,8}|IJ|MSC|UT|ARJUNA|ELY|ISPN|AMQ|HHH)\d{4,7}\b")
OFFSET_RE = re.compile(r"^([+-])(\d{2}):(\d{2})$")
SOURCE_RE = re.compile(r"^\[([^\]\r\n]{1,100})\]\s*")
HTTP_RE = re.compile(r'^\S+ \S+ \S+ \[([^\]]+)\] "(\S+ [^"]+)" (\d{3}) (\S+)(?:\s.*)?$')
STACK_RE = re.compile(r"^(?:\s+at\s|\s+File\s|\s+\^+\s*$|\s+\.\.\. \d+ (?:more|common frames omitted)|\s*(?:Caused by:|Suppressed:|Exception in thread|Traceback \(most recent call last\):)|\s*(?:[\w$]+\.)*[\w$]*(?:Exception|Error|Throwable)(?::|\s*$))")
INDENTED_RE = re.compile(r"^\s+\S")
SPRING_FAILURE_RE = re.compile(r"^\s*(?:\*{5,}|APPLICATION FAILED TO START|Description:|Action:)\s*$")
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
HEX_RE = re.compile(r"\b(?:0x[0-9a-f]+|[0-9a-f]{16,})\b", re.I)
NUMBER_RE = re.compile(r"(?<![\w])\d+(?:\.\d+)?(?![\w])")
EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
SECRET_KEYS = r"(?:pass(?:word|wd)?|pwd|secret|client[_-]?secret|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|authorization|cookie|set[_-]?cookie|private[_-]?key|session[_-]?id)"
SECRET_KEY_RE = re.compile(r"^" + SECRET_KEYS + r"$", re.I)
SECRET_VALUE_RE = re.compile(r'(?i)(\b' + SECRET_KEYS + r'\b\s*["\']?\s*[:=]\s*)(?:"[^"\r\n]*"|\'[^\'\r\n]*\'|(?:Bearer|Basic)\s+[^\s,;]+|[^\s,;\]}]+)')
AUTH_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")


def redact(text: str) -> str:
    """Best-effort masking of common credential and personal-data patterns."""
    text = SECRET_VALUE_RE.sub(r"\1[REDACTED]", text)
    text = AUTH_RE.sub(r"\1 [REDACTED]", text)
    text = JWT_RE.sub("[REDACTED]", text)
    text = EMAIL_RE.sub("[EMAIL]", text)
    return IP_RE.sub("[IP]", text)


def redact_obj(value):
    if isinstance(value, dict):
        return {
            redact(str(key)): "[REDACTED]" if SECRET_KEY_RE.fullmatch(str(key)) else redact_obj(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_obj(item) for item in value]
    if isinstance(value, str):
        return redact(value)
    return value


def normalize_level(level) -> str:
    key = str(level or "").upper()
    key = ALIASES.get(key, key)
    return key if key in LEVELS else "UNKNOWN"


def timezone_from_offset(value: str):
    """Return a fixed-offset timezone for otherwise naive log timestamps."""
    if value.strip().upper() in {"UTC", "Z", "+00:00", "-00:00"}:
        return timezone.utc
    match = OFFSET_RE.fullmatch(value.strip())
    if not match:
        raise ValueError("Timezone must be UTC or an offset such as +05:30.")
    sign, hour, minute = match.groups()
    hours, minutes = int(hour), int(minute)
    if hours > 14 or minutes > 59 or (hours == 14 and minutes):
        raise ValueError("Timezone offset must be within ±14:00.")
    delta = timedelta(hours=hours, minutes=minutes)
    return timezone(delta if sign == "+" else -delta)


def parse_time(value, naive_tz=timezone.utc):
    if value is None or isinstance(value, bool):
        return None
    try:
        if isinstance(value, (int, float)):
            seconds = value / 1000 if abs(value) >= 100_000_000_000 else value
            dt = datetime.fromtimestamp(seconds, tz=timezone.utc)
        else:
            dt = datetime.fromisoformat(str(value).replace(",", ".").replace("Z", "+00:00"))
        if not dt.tzinfo:
            dt = dt.replace(tzinfo=naive_tz)
        return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    except (ValueError, OverflowError, OSError, TypeError):
        return None


def _entry(line_no, timestamp, level, source, message, detail="", *, format="text", thread="", application="", pid="", clock_time=""):
    return {
        "line": line_no, "timestamp": timestamp, "level": level,
        "source": str(source or ""), "message": str(message), "detail": str(detail or ""),
        "format": format, "thread": str(thread or ""), "application": str(application or ""),
        "pid": str(pid or ""), "clock_time": str(clock_time or ""),
    }


def _string(value):
    return "" if value is None else value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def parse_line(line: str, line_no: int, should_redact=True, naive_tz=timezone.utc):
    raw = ANSI_RE.sub("", line).strip()
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                if should_redact:
                    obj = redact_obj(obj)
                ts = next((obj[k] for k in ("timestamp", "time", "@timestamp", "ts") if k in obj), None)
                level = next((obj[k] for k in ("level", "severity", "loglevel", "levelname") if k in obj), None)
                source = next((obj[k] for k in ("loggerName", "logger", "source", "service", "component", "name") if k in obj), "")
                thread = next((obj[k] for k in ("threadName", "thread", "thread_name") if k in obj), "")
                application = next((obj[k] for k in ("application", "app") if k in obj), obj.get("service", "") if obj.get("service") != source else "")
                pid = next((obj[k] for k in ("processId", "pid", "process_id") if k in obj), "")
                msg = next((obj[k] for k in ("message", "msg", "event") if k in obj), None)
                extras = {k: v for k, v in obj.items() if k not in {"timestamp", "time", "@timestamp", "ts", "level", "severity", "loglevel", "levelname", "service", "loggerName", "logger", "source", "component", "name", "message", "msg", "event", "threadName", "thread", "thread_name", "application", "app", "processId", "pid", "process_id"}}
                return _entry(line_no, parse_time(ts, naive_tz), normalize_level(level), _string(source), _string(msg) if msg is not None else _string(obj), _string(extras) if extras else "", format="json", thread=_string(thread), application=_string(application), pid=_string(pid))
        except (json.JSONDecodeError, RecursionError):
            pass

    match = HTTP_RE.match(raw)
    if match:
        stamp, request, status, size = match.groups()
        try:
            dt = datetime.strptime(stamp, "%d/%b/%Y:%H:%M:%S %z")
            timestamp = parse_time(dt.isoformat())
        except ValueError:
            timestamp = None
        code = int(status)
        level = "ERROR" if code >= 500 else "WARN" if code >= 400 else "INFO"
        # Preserve status as part of the source so different statuses are not grouped together.
        message = f"HTTP {status} {request}"
        return _entry(line_no, timestamp, level, f"http:{status}", redact(message) if should_redact else message, f"bytes={size}", format="http-access")

    timestamp = None
    clock_time = ""
    match = TIMESTAMP_RE.match(raw)
    if match:
        timestamp = parse_time(match.group(1), naive_tz)
        raw = raw[match.end():]
    else:
        match = TIME_ONLY_RE.match(raw)
        if match and LEVEL_RE.match(raw[match.end():]):
            clock_time = match.group(1).replace(",", ".")
            raw = raw[match.end():]
    level = "UNKNOWN"
    match = LEVEL_RE.match(raw)
    if match:
        level = normalize_level(match.group(1))
        raw = raw[match.end():]
        raw = raw.lstrip("] :|-")
    # Spring Boot: PID --- [application] [thread] logger : message.
    # Older default layouts omit the application bracket.
    spring = SPRING_RE.match(raw) if level != "UNKNOWN" else None
    if spring:
        brackets = re.findall(r"\[([^\]]*)\]", spring["context"])
        thread = brackets[-1].strip()
        application = brackets[0].strip() if len(brackets) > 1 else ""
        fields = [spring["logger"], spring["message"], thread, application]
        if should_redact:
            fields = [redact(value) for value in fields]
        logger, message, thread, application = fields
        return _entry(line_no, timestamp, level, logger, message, format="spring-boot", thread=thread, application=application, pid=spring["pid"], clock_time=clock_time)
    # Widely used WildFly/JBoss EAP server and console pattern.
    wildfly = WILDFLY_RE.match(raw) if level != "UNKNOWN" and (timestamp or clock_time) else None
    if wildfly:
        fields = [wildfly["logger"], wildfly["message"], wildfly["thread"]]
        if should_redact:
            fields = [redact(value) for value in fields]
        return _entry(line_no, timestamp, level, fields[0], fields[1], format="wildfly-jboss", thread=fields[2], clock_time=clock_time)
    source = ""
    match = SOURCE_RE.match(raw)
    if match:
        source = match.group(1)
        raw = raw[match.end():]
    if should_redact:
        raw, source = redact(raw), redact(source)
    return _entry(line_no, timestamp, level, source, raw, format="unknown" if level == "UNKNOWN" and not timestamp else "text", clock_time=clock_time)


CODE_FAMILIES = (
    ("WFLYCTL", "Controller / management"), ("WFLYSRV", "Server / deployment"),
    ("WFLYDS", "Datasources / JDBC"), ("WFLYJCA", "Datasources / JDBC"),
    ("IJ", "Datasources / JDBC"), ("WFLYUT", "Web / Undertow"), ("UT", "Web / Undertow"),
    ("WFLYEJB", "EJB"), ("WFLYTX", "Transactions"), ("ARJUNA", "Transactions"),
    ("WFLYELY", "Security / Elytron"), ("ELY", "Security / Elytron"),
    ("WFLYSEC", "Security"), ("WFLYMSG", "Messaging"), ("AMQ", "Messaging"),
    ("WFLYCL", "Clustering / cache"), ("ISPN", "Clustering / cache"),
    ("MSC", "Service container"), ("HHH", "Hibernate ORM"), ("JBAS", "JBoss legacy"),
)

LOGGER_FAMILIES = (
    ("org.jboss.as.controller", "Controller / management"),
    ("org.jboss.as.server", "Server / deployment"),
    ("org.jboss.as.connector", "Datasources / JDBC"),
    ("org.jboss.jca", "Datasources / JDBC"),
    ("org.jboss.as.ejb", "EJB"),
    ("org.wildfly.extension.undertow", "Web / Undertow"),
    ("io.undertow", "Web / Undertow"),
    ("org.wildfly.security", "Security / Elytron"),
    ("org.jboss.msc", "Service container"),
    ("com.arjuna", "Transactions"),
    ("org.apache.activemq", "Messaging"),
    ("org.infinispan", "Clustering / cache"),
    ("org.hibernate", "Hibernate ORM"),
    ("com.zaxxer.hikari", "Datasources / JDBC"),
    ("o.s.b", "Spring Boot"), ("org.springframework.boot", "Spring Boot"),
)


def message_codes(text):
    return list(dict.fromkeys(CODE_RE.findall(text)))[:50]


def classify_subsystem(code, logger):
    for prefix, label in CODE_FAMILIES:
        if code.startswith(prefix):
            return label
    for prefix, label in LOGGER_FAMILIES:
        if logger.startswith(prefix):
            return label
    return ""


def starts_event(line):
    raw = ANSI_RE.sub("", line).lstrip()
    if TIMESTAMP_RE.match(raw) or LEVEL_RE.match(raw) or HTTP_RE.match(raw):
        return True
    match = TIME_ONLY_RE.match(raw)
    if match and LEVEL_RE.match(raw[match.end():]):
        return True
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
            return isinstance(obj, dict) and bool({"timestamp", "time", "@timestamp", "ts", "level", "severity", "message", "msg"} & obj.keys())
        except (json.JSONDecodeError, RecursionError):
            pass
    return False


def _finalize(entry, parts):
    if parts:
        entry["detail"] = "\n".join(filter(None, [entry["detail"], *parts]))
    codes = message_codes(entry["message"] + "\n" + entry["detail"])
    entry["message_codes"] = codes
    entry["message_code"] = codes[0] if codes else ""
    entry["subsystem"] = classify_subsystem(entry["message_code"], entry["source"])
    return entry


def fingerprint(message: str) -> str:
    text = UUID_RE.sub("<id>", message)
    text = HEX_RE.sub("<hex>", text)
    text = NUMBER_RE.sub("<n>", text)
    return re.sub(r"\s+", " ", text).strip().casefold()


def _timeline(entries):
    timed = [e for e in entries if e["timestamp"]]
    if not timed:
        return {"bucket_seconds": None, "buckets": []}
    stamps = [datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00")) for e in timed]
    span = (max(stamps) - min(stamps)).total_seconds()
    # Coarsen buckets to keep long log periods readable and avoid empty-range expansion.
    step = next((s for s in (60, 300, 900, 3600, 21600, 86400, 604800, 2592000) if span / s <= 48), max(2592000, int(span / 48) + 1))
    buckets = defaultdict(Counter)
    for e, stamp in zip(timed, stamps):
        bucket = int(stamp.timestamp() // step) * step
        buckets[bucket][e["level"]] += 1
    first, last = min(buckets), max(buckets)
    result = []
    for bucket in range(first, last + 1, step):
        counts = buckets[bucket]
        # The earliest representable datetime can precede the first bucket boundary.
        try:
            label = datetime.fromtimestamp(bucket, tz=timezone.utc).isoformat().replace("+00:00", "Z")
        except (ValueError, OverflowError, OSError):
            label = "out-of-range"
        result.append({"start": label, **{level: counts[level] for level in LEVELS}})
    return {"bucket_seconds": step, "buckets": result}


def analyze(text: str, *, should_redact=True, naive_offset="UTC"):
    """Analyze up to 10 MiB / 100,000 input lines; return JSON-serializable output."""
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise ValueError("Input exceeds the 10 MiB limit.")
    naive_tz = timezone_from_offset(naive_offset)
    lines = text.splitlines()
    if len(lines) > MAX_LINES:
        raise ValueError("Input exceeds the 100,000 line limit.")
    if any(len(line) > MAX_LINE_LENGTH for line in lines):
        raise ValueError("An input line exceeds the 32,768 character limit.")
    entries = []
    current, parts = None, []
    spring_failure = False
    for no, line in enumerate(lines, start=1):
        clean = ANSI_RE.sub("", line)
        if not clean.strip():
            continue
        if current is not None and not starts_event(clean):
            is_issue = current["level"] in ISSUE_LEVELS
            middleware = current["format"] in {"spring-boot", "wildfly-jboss"}
            if is_issue and current["format"] == "spring-boot" and SPRING_FAILURE_RE.match(clean):
                spring_failure = True
            if (is_issue and (INDENTED_RE.match(clean) or spring_failure or
                             (middleware and clean.strip() in {"}", "},", "]", "],"}))) or ((is_issue or middleware) and STACK_RE.match(clean)):
                parts.append(redact(clean) if should_redact else clean)
                continue
        if current is not None:
            entries.append(_finalize(current, parts))
        current = parse_line(clean, no, should_redact, naive_tz)
        parts = []
        spring_failure = False
    if current is not None:
        entries.append(_finalize(current, parts))
    deployments = analyze_deployments(entries)
    counts = Counter(e["level"] for e in entries)
    groups = {}
    for e in entries:
        if e["level"] not in ISSUE_LEVELS:
            continue
        # Preserve the source, application and severity. A stable middleware message
        # identifier is usually a better grouping key than a dynamic payload.
        pattern = e["message_code"] or fingerprint(e["message"])
        key = (e["level"], e["source"], e["application"], e.get("deployment_name", ""), pattern)
        if key not in groups:
            groups[key] = {"id": f"issue-{len(groups)+1}", "level": e["level"], "source": e["source"], "pattern": pattern, "application": e["application"], "deployment_name": e.get("deployment_name", ""), "message_code": e["message_code"], "subsystem": e["subsystem"], "example": e["message"], "count": 0, "lines": [], "first_seen": None, "last_seen": None}
        group = groups[key]
        e["group_id"] = group["id"]
        group["count"] += 1
        if len(group["lines"]) < 10:
            group["lines"].append(e["line"])
        if e["timestamp"]:
            group["first_seen"] = min(group["first_seen"] or e["timestamp"], e["timestamp"])
            group["last_seen"] = max(group["last_seen"] or e["timestamp"], e["timestamp"])
    issues = sorted(groups.values(), key=lambda g: (-g["count"], LEVELS.index(g["level"]), g["pattern"]))
    stamps = [e["timestamp"] for e in entries if e["timestamp"]]
    return {
        "schema_version": 3, "redacted": should_redact,
        "deployments": deployments,
        "diagnostics": {
            "formats": dict(Counter(e["format"] for e in entries)),
            "message_codes": [{"code": code, "count": n, "subsystem": classify_subsystem(code, "")}
                              for code, n in Counter(code for e in entries for code in e["message_codes"]).most_common(100)],
            "subsystems": dict(Counter(e["subsystem"] for e in entries if e["subsystem"])),
            "clock_only_entries": sum(bool(e["clock_time"]) for e in entries),
        },
        "summary": {
            "input_lines": len(lines), "entries": len(entries),
            "counts": {level: counts[level] for level in LEVELS},
            "issue_groups": len(issues),
            "first_seen": min(stamps) if stamps else None,
            "last_seen": max(stamps) if stamps else None,
            "timestamped_entries": len(stamps),
            "naive_timezone": "UTC" if naive_tz == timezone.utc else naive_offset.strip(),
        },
        "timeline": _timeline(entries), "issues": issues, "entries": entries,
    }


def csv_report(entries):
    """CSV export neutralizes possible spreadsheet formula injection."""
    def cell(value):
        s = "" if value is None else str(value)
        return "'" + s if s.lstrip().startswith(("=", "+", "-", "@")) or s.startswith(("\t", "\r", "\n")) else s
    stream = io.StringIO()
    fields = ("line", "timestamp", "level", "source", "message", "detail", "format", "application", "pid", "thread", "clock_time", "message_code", "subsystem", "message_codes", "deployment_name", "deployment_id", "deployment_attempt_id", "deployment_event", "deployment_phase", "deployment_subdeployments", "deployment_exceptions", "deployment_signals", "deployment_unassigned_reason")
    writer = csv.writer(stream)
    writer.writerow(fields)
    for entry in entries:
        writer.writerow([cell(";".join(entry.get(k, [])) if k in {"message_codes", "deployment_subdeployments", "deployment_exceptions", "deployment_signals"} else entry.get(k)) for k in fields])
    return stream.getvalue()
