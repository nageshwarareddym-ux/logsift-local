"""Parsing, redaction and aggregation. No network or disk I/O."""
from __future__ import annotations

import csv
import io
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

MAX_BYTES = 10 * 1024 * 1024
MAX_LINES = 100_000
MAX_LINE_LENGTH = 32_768
LEVELS = ("FATAL", "ERROR", "WARN", "INFO", "DEBUG", "TRACE", "UNKNOWN")
ISSUE_LEVELS = {"FATAL", "ERROR", "WARN"}
ALIASES = {"WARNING": "WARN", "CRITICAL": "FATAL", "PANIC": "FATAL", "ERR": "ERROR"}
LEVEL_RE = re.compile(r"^\s*\[?(FATAL|CRITICAL|PANIC|ERROR|ERR|WARNING|WARN|INFO|DEBUG|TRACE)\]?\b\s*[:|\-]?\s*", re.I)
TIMESTAMP_RE = re.compile(r"^\s*\[?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)\]?\s*")
SOURCE_RE = re.compile(r"^\[([^\]\r\n]{1,100})\]\s*")
HTTP_RE = re.compile(r'^\S+ \S+ \S+ \[([^\]]+)\] "(\S+ [^"]+)" (\d{3}) (\S+)(?:\s.*)?$')
STACK_RE = re.compile(r"^(?:\s+at\s|\s+File\s|\s+\^+\s*$|\s+\.\.\. \d+ more|\s+\w.*|Caused by:|Suppressed:|Traceback \(most recent call last\):|[\w.]+(?:Error|Exception):)")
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


def parse_time(value):
    if value is None or isinstance(value, bool):
        return None
    try:
        if isinstance(value, (int, float)):
            seconds = value / 1000 if abs(value) >= 100_000_000_000 else value
            dt = datetime.fromtimestamp(seconds, tz=timezone.utc)
        else:
            dt = datetime.fromisoformat(str(value).replace(",", ".").replace("Z", "+00:00"))
        if not dt.tzinfo:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    except (ValueError, OverflowError, OSError, TypeError):
        return None


def _entry(line_no, timestamp, level, source, message, detail=""):
    return {
        "line": line_no, "timestamp": timestamp, "level": level,
        "source": str(source or ""), "message": str(message), "detail": str(detail or ""),
    }


def _string(value):
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def parse_line(line: str, line_no: int, should_redact=True):
    raw = line.strip()
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                if should_redact:
                    obj = redact_obj(obj)
                ts = next((obj[k] for k in ("timestamp", "time", "@timestamp", "ts") if k in obj), None)
                level = next((obj[k] for k in ("level", "severity", "loglevel", "levelname") if k in obj), None)
                source = next((obj[k] for k in ("service", "logger", "source", "component", "name") if k in obj), "")
                msg = next((obj[k] for k in ("message", "msg", "event") if k in obj), None)
                extras = {k: v for k, v in obj.items() if k not in {"timestamp", "time", "@timestamp", "ts", "level", "severity", "loglevel", "levelname", "service", "logger", "source", "component", "name", "message", "msg", "event"}}
                return _entry(line_no, parse_time(ts), normalize_level(level), _string(source), _string(msg) if msg is not None else _string(obj), _string(extras) if extras else "")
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
        return _entry(line_no, timestamp, level, f"http:{status}", redact(message) if should_redact else message, f"bytes={size}")

    timestamp = None
    match = TIMESTAMP_RE.match(raw)
    if match:
        timestamp = parse_time(match.group(1))
        raw = raw[match.end():]
    level = "UNKNOWN"
    match = LEVEL_RE.match(raw)
    if match:
        level = normalize_level(match.group(1))
        raw = raw[match.end():]
        raw = raw.lstrip("] :|-")
    source = ""
    match = SOURCE_RE.match(raw)
    if match:
        source = match.group(1)
        raw = raw[match.end():]
    if should_redact:
        raw, source = redact(raw), redact(source)
    return _entry(line_no, timestamp, level, source, raw)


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


def analyze(text: str, *, should_redact=True):
    """Analyze up to 10 MiB / 100,000 input lines; return JSON-serializable output."""
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise ValueError("Input exceeds the 10 MiB limit.")
    lines = text.splitlines()
    if len(lines) > MAX_LINES:
        raise ValueError("Input exceeds the 100,000 line limit.")
    if any(len(line) > MAX_LINE_LENGTH for line in lines):
        raise ValueError("An input line exceeds the 32,768 character limit.")
    entries = []
    for no, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        if entries and STACK_RE.match(line) and entries[-1]["level"] in ISSUE_LEVELS and not TIMESTAMP_RE.match(line) and not LEVEL_RE.match(line):
            continuation = redact(line) if should_redact else line
            entries[-1]["detail"] += ("\n" if entries[-1]["detail"] else "") + continuation
        else:
            entries.append(parse_line(line, no, should_redact))
    counts = Counter(e["level"] for e in entries)
    groups = {}
    for e in entries:
        if e["level"] not in ISSUE_LEVELS:
            continue
        key = (e["level"], e["source"], fingerprint(e["message"]))
        if key not in groups:
            groups[key] = {"id": f"issue-{len(groups)+1}", "level": e["level"], "source": e["source"], "pattern": key[2], "example": e["message"], "count": 0, "lines": [], "first_seen": None, "last_seen": None}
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
        "schema_version": 1, "redacted": should_redact,
        "summary": {
            "input_lines": len(lines), "entries": len(entries),
            "counts": {level: counts[level] for level in LEVELS},
            "issue_groups": len(issues),
            "first_seen": min(stamps) if stamps else None,
            "last_seen": max(stamps) if stamps else None,
            "timestamped_entries": len(stamps),
        },
        "timeline": _timeline(entries), "issues": issues, "entries": entries,
    }


def csv_report(entries):
    """CSV export neutralizes possible spreadsheet formula injection."""
    def cell(value):
        s = "" if value is None else str(value)
        return "'" + s if s.lstrip().startswith(("=", "+", "-", "@")) or s.startswith(("\t", "\r", "\n")) else s
    stream = io.StringIO()
    fields = ("line", "timestamp", "level", "source", "message", "detail")
    writer = csv.writer(stream)
    writer.writerow(fields)
    for entry in entries:
        writer.writerow([cell(entry.get(k)) for k in fields])
    return stream.getvalue()
