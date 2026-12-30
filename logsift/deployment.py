"""Heuristic deployment-event correlation for single-server WildFly/JBoss log extracts.

The engine consumes already parsed (and normally redacted) entries. It never
contacts a server, executes CLI commands, or claims that a logged success is
proof of application health.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime

# Lifecycle families checked against the JBoss EAP log-message reference.
LIFECYCLE_CODES = {
    "WFLYSRV0027": "started",
    "WFLYSRV0010": "deployed",
    "WFLYSRV0013": "redeployed",
    "WFLYSRV0021": "rolled-back",
    "WFLYSRV0022": "rolled-back",
    "WFLYSRV0011": "rolled-back",
    "WFLYSRV0012": "rolled-back",
    "WFLYSRV0153": "phase-failed",
    "WFLYSRV0028": "stopped",
    "WFLYSRV0009": "undeployed",
    "WFLYSRV0007": "undeploy-rollback",
    "WFLYSRV0008": "undeploy-rollback",
    "WFLYSRV0014": "replacement-rollback",
    "WFLYSRV0015": "replacement-rollback",
    "WFLYSRV0016": "replacement",
}
FAIL_EVENTS = {"failed", "phase-failed", "rolled-back"}
SUCCESS_EVENTS = {"deployed", "redeployed"}
DEPLOY_EVENT_CODES = set(LIFECYCLE_CODES)
PRIMARY_CODE_RE = re.compile(r"^\s*(WFLY[A-Z]+\d+|JBAS\d+|MSC\d+)\b")
ARCHIVE = r"[\w@+.$~()-][\w@+.$~()\-]{0,179}\.(?:war|ear|jar|rar|sar|esb)"
# Only explicit deployment contexts can name an artifact; generic dependency
# archive references (including jars in stack traces) are deliberately ignored.
NAME = r'(?:"([^"\r\n]{1,200})"|\'([^\'\r\n]{1,200})\'|(' + ARCHIVE + r'))'
LIFECYCLE_NAME_RE = re.compile(
    r"\b(?:starting deployment of|deploy(?:ed)?|redeploy(?:ed)?|undeploy(?:ed)?|stopped deployment|"
    r"(?:re|un)?deploy of deployment|replacement of deployment|with deployment|by deployment|deployment)\s+"
    + NAME, re.I,
)
ADDRESS_RE = re.compile(r'(?:\(?["\']deployment["\']\s*=>\s*|\bdeployment\s*=\s*)' + NAME, re.I)
RUNTIME_RE = re.compile(r'\bruntime-name\s*:\s*' + NAME, re.I)
SERVICE_UNIT_RE = re.compile(r'\bjboss\.deployment\.unit\.' + NAME, re.I)
SERVICE_SUBUNIT_RE = re.compile(r'\bjboss\.deployment\.subunit\.' + NAME + r'\.' + NAME, re.I)
SUBDEPLOY_RE = re.compile(r'\bsubdeployment\s+' + NAME + r'\s+of\s+deployment\s+' + NAME, re.I)
PHASE_RE = re.compile(r"\bfailed to process phase\s+([A-Z][A-Z0-9_]{1,40})\b", re.I)
SERVICE_PHASE_RE = re.compile(r'\bjboss\.deployment\.(?:unit|subunit)\.[^\n]{1,440}?\.(STRUCTURE|PARSE|DEPENDENCIES|CONFIGURE_MODULE|FIRST_MODULE_USE|POST_MODULE|INSTALL|CLEANUP)\b')
DEPLOY_OPERATION_RE = re.compile(r'\boperation\s*\(\s*["\'](?:deploy|redeploy|full-replace-deployment|replace-deployment|add)["\']\s*\)\s+failed\b', re.I)
EXPLICIT_FAILURE_RE = re.compile(r"\b(?:deploy(?:ment)?|redeploy(?:ment)?)\b[^\r\n]{0,180}?\b(?:failed|failure|rolled back)\b|\bfailed to (?:deploy|process phase)\b|failed to start service\s+jboss\.deployment\.", re.I)
EXCEPTION_RE = re.compile(r"\b(?:[A-Za-z_$][\w$]*\.)+(?:[A-Za-z_$][\w$]*)?(?:Exception|Error|Throwable)\b")

# Signal matches are clues, never root-cause verdicts. Checks are static,
# read-only recommendations; no input text is interpreted as shell commands.
SIGNALS = (
    ("missing-class-module", "Class or module loading", r"\b(?:ModuleNotFoundException|ClassNotFoundException|NoClassDefFoundError)\b",
     "Inspect the packaged dependencies, module.xml and jboss-deployment-structure.xml. Compare the missing class or module with the deployed artifact and the EAP version."),
    ("java-version", "Java version compatibility", r"\bUnsupportedClassVersionError\b|class file version",
     "Compare the Java runtime version with the artifact's build target; check the supported JVM matrix for your EAP/WildFly version."),
    ("linkage", "Library or linkage compatibility", r"\b(?:NoSuchMethodError|AbstractMethodError|IncompatibleClassChangeError|LinkageError|ClassCastException)\b",
     "Compare bundled and server-provided library versions and inspect classloading dependencies. Do not replace server modules without an approved change."),
    ("missing-services", "Missing service dependencies", r"\b(?:WFLYCTL0412|WFLYCTL0180)\b|required services that are not installed|services with missing/unavailable dependencies",
     "Read the failure description for the exact missing service names and inspect the corresponding deployment or subsystem state."),
    ("datasource-jndi", "Datasource / naming evidence", r"\b(?:IJ\d{4,7}|NameNotFoundException|SQL(?:NonTransientConnection|TransientConnection|Recoverable|SyntaxError)?Exception)\b|(?:data source|datasource|JNDI)[^\n]{0,80}?(?:not found|not bound|unavailable)",
     "Check configured datasource/JNDI names, driver availability and the nested database exception; inspect pool statistics and authorized connectivity separately."),
    ("port-bind", "Socket binding evidence", r"\bBindException\b|address already in use|cannot assign requested address",
     "Inspect configured socket bindings, port offsets and the existing listener on the affected host before changing configuration."),
    ("descriptor-xml", "Descriptor or XML parsing", r"\b(?:XMLStreamException|SAXParseException|XMLParseException)\b|parse error at",
     "Inspect the relevant deployment descriptor at the reported line/column and compare it with the supported schema."),
    ("archive", "Archive or packaging evidence", r"\bZipException\b|invalid (?:CEN|LOC) header|failed to mount deployment content",
     "Inspect archive integrity, expected WAR/EAR structure and the build artifact checksum; compare with the approved package."),
    ("permissions", "Filesystem or permissions evidence", r"\bAccessDeniedException\b|permission denied",
     "Inspect the failing path, ownership, service-account access and available disk space; use your organization's approved remediation process."),
    ("memory", "Memory pressure evidence", r"\bOutOfMemoryError\b",
     "Review heap, garbage collection and process/container memory evidence around the event before changing JVM sizing."),
    ("duplicate-service", "Duplicate resource or service", r"\bDuplicateServiceException\b|duplicate resource",
     "Inspect existing deployment and service registrations for duplicate names; confirm whether earlier deployments are still present."),
)
COMPILED_SIGNALS = [(key, label, re.compile(pattern, re.I), check) for key, label, pattern, check in SIGNALS]
MAX_SIGNAL_EVENTS = 15
MAX_ATTEMPT_LINES = 30


def _name(groups):
    return next((value.strip() for value in groups if value and value.strip()), "")


def _names(regex, text):
    return [_name(match.groups()) for match in regex.finditer(text)]


def _unique(items):
    return list(dict.fromkeys(item for item in items if item))


def _is_middleware(entry):
    return (entry.get("format") == "wildfly-jboss"
            or entry.get("source", "").startswith(("org.jboss.", "org.wildfly."))
            or any(code.startswith(("WFLY", "JBAS", "MSC")) for code in entry.get("message_codes", [])))


def _extract_context(message, detail):
    combined = message + "\n" + detail
    parents, children = [], []
    # A subdeployment is a child module, not a second standalone deployment.
    for match in SERVICE_SUBUNIT_RE.finditer(combined):
        parents.append(_name(match.groups()[:3]))
        children.append(_name(match.groups()[3:]))
    for match in SUBDEPLOY_RE.finditer(combined):
        children.append(_name(match.groups()[:3]))
        parents.append(_name(match.groups()[3:]))
    header = _unique(_names(LIFECYCLE_NAME_RE, message) + _names(ADDRESS_RE, message) + _names(SERVICE_UNIT_RE, message))
    context = _unique(header + _names(LIFECYCLE_NAME_RE, detail) + _names(ADDRESS_RE, detail)
                      + _names(SERVICE_UNIT_RE, detail) + parents)
    # Restrict a child when the source explicitly identifies its top-level parent.
    if parents:
        context = [name for name in context if name not in children or name in parents]
    runtime = _unique(_names(RUNTIME_RE, message))
    phase = PHASE_RE.search(combined) or SERVICE_PHASE_RE.search(combined)
    return {"names": context, "header_names": header, "runtime": runtime,
            "subdeployments": _unique(children), "phase": phase.group(1).upper() if phase else ""}


def _evidence(entry, text):
    findings = []
    for key, label, regex, check in COMPILED_SIGNALS:
        match = regex.search(text)
        if match:
            findings.append({"id": key, "label": label, "match": match.group(0),
                             "line": entry["line"], "check": check})
    return findings


def classify_event(entry):
    """Return deployment event evidence, or None for unrelated log events."""
    if not _is_middleware(entry):
        return None
    message, detail = entry.get("message", ""), entry.get("detail", "")
    text = message + "\n" + detail
    codes = entry.get("message_codes", [])
    direct = PRIMARY_CODE_RE.search(message)
    code = direct.group(1) if direct else ""
    kind = LIFECYCLE_CODES.get(code)
    if kind is None:
        # Nested phase failures may be wrapped in a controller/service exception.
        if "WFLYSRV0153" in codes:
            kind = "phase-failed"
        elif entry.get("level") in {"ERROR", "FATAL"} and (DEPLOY_OPERATION_RE.search(message) or EXPLICIT_FAILURE_RE.search(text)):
            kind = "rolled-back" if re.search(r"\brolled back\b", message, re.I) else "failed"
        elif entry.get("level") == "INFO":
            if re.search(r"\bstarting deployment of\b", message, re.I):
                kind = "started"
            elif re.search(r"\bredeployed\s+[\"']", message, re.I):
                kind = "redeployed"
            elif re.search(r"\bundeployed\s+[\"']", message, re.I):
                kind = "undeployed"
            elif re.search(r"\bdeployed\s+[\"']", message, re.I):
                kind = "deployed"
            elif re.search(r"\bstopped deployment\b", message, re.I):
                kind = "stopped"
    if not kind:
        return None
    context = _extract_context(message, detail)
    # A management add operation may target any subsystem. Don't count generic
    # non-deployment controller failures without an explicit deployment context.
    if code not in DEPLOY_EVENT_CODES and "WFLYSRV0153" not in codes and not context["names"]:
        if re.search(r'\boperation\s*\(\s*["\']add["\']\s*\)', message, re.I):
            return None
        if not re.search(r"\bdeploy(?:ment|ed)?\b|jboss\.deployment\.", message, re.I):
            return None
    # Runtime names describe aliases, not a second artifact on lifecycle lines.
    if kind in {"started", "deployed", "redeployed", "stopped", "undeployed"}:
        if len(context["header_names"]) == 1:
            context["names"] = context["header_names"]
    exc = _unique(EXCEPTION_RE.findall(text))[:20]
    findings = _evidence(entry, text) if kind in FAIL_EVENTS | {"replacement-rollback", "undeploy-rollback"} else []
    return {"kind": kind, **context, "codes": codes, "exceptions": exc, "signals": findings}


def _attempt(artifact, entry, started):
    n = len(artifact["attempts"]) + 1
    return {
        "id": f"{artifact['id']}-attempt-{n}",
        "number": n, "start_observed": started, "start_line": entry["line"] if started else None,
        "start_time": entry["timestamp"] if started else None, "end_time": None,
        "first_line": entry["line"], "last_line": entry["line"], "outcome": "incomplete",
        "event_count": 0, "failure_events": 0, "event_lines": [], "phases": [],
        "message_codes": [], "exceptions": [], "subdeployments": [], "signals": [],
        "duration_seconds": None,
    }


def _add_unique_limited(target, values, limit):
    existing = set(target)
    for item in values:
        if item not in existing and len(target) < limit:
            target.append(item)
            existing.add(item)


def _duration(attempt):
    if not attempt["start_time"] or not attempt["end_time"]:
        return None
    start = datetime.fromisoformat(attempt["start_time"].replace("Z", "+00:00"))
    end = datetime.fromisoformat(attempt["end_time"].replace("Z", "+00:00"))
    seconds = (end - start).total_seconds()
    return round(seconds, 3) if seconds >= 0 else None


def _add_event(attempt, event, entry):
    kind = event["kind"]
    attempt["event_count"] += 1
    attempt["last_line"] = entry["line"]
    if len(attempt["event_lines"]) < MAX_ATTEMPT_LINES:
        attempt["event_lines"].append(entry["line"])
    _add_unique_limited(attempt["phases"], [event["phase"]] if event["phase"] else [], 20)
    _add_unique_limited(attempt["message_codes"], event["codes"], 50)
    _add_unique_limited(attempt["exceptions"], event["exceptions"], 20)
    _add_unique_limited(attempt["subdeployments"], event["subdeployments"], 30)
    # Count distinct signal events; multiple clues on the same log entry are kept.
    for finding in event["signals"]:
        row = next((r for r in attempt["signals"] if r["id"] == finding["id"]), None)
        if not row:
            row = {**finding, "count": 0, "evidence_lines": []}
            attempt["signals"].append(row)
        row["count"] += 1
        if len(row["evidence_lines"]) < MAX_SIGNAL_EVENTS:
            row["evidence_lines"].append(entry["line"])
    if kind in FAIL_EVENTS:
        attempt["failure_events"] += 1
        if kind == "rolled-back":
            attempt["outcome"] = "rolled-back"
            attempt["end_time"] = entry["timestamp"] or attempt["end_time"]
        elif attempt["outcome"] != "rolled-back":
            attempt["outcome"] = "failed"
            # First observed failure is the end of the attempted deployment.
            if not attempt["end_time"]:
                attempt["end_time"] = entry["timestamp"]
    elif kind in SUCCESS_EVENTS:
        attempt["outcome"] = "deployed"
        attempt["end_time"] = entry["timestamp"]
    attempt["duration_seconds"] = _duration(attempt)


def analyze_deployments(entries):
    """Annotate entries and summarize observed attempts in input-line order.

    Runtime aliases are only resolved if unique in the extract. Ambiguous
    replacement/composite events and unknown names are never assigned by
    temporal proximity. A missing-start attempt is explicitly marked.
    """
    events = [(entry, event) for entry in entries if (event := classify_event(entry))]
    aliases = defaultdict(set)
    for _, event in events:
        if event["kind"] in {"started", "deployed", "stopped", "undeployed"} and len(event["header_names"]) == 1:
            for runtime in event["runtime"]:
                aliases[runtime].add(event["header_names"][0])
    artifacts = {}
    unassigned = []
    seen_failed = set()
    for entry, event in events:
        raw_names = event["names"]
        names = _unique(next(iter(aliases[name])) if len(aliases[name]) == 1 else name for name in raw_names)
        ambiguous_alias = any(len(aliases[name]) > 1 for name in raw_names)
        # An explicit management name on a lifecycle header is authoritative;
        # ambiguous runtime aliases in failure evidence are not.
        explicit = event["kind"] in {"started", "deployed", "redeployed", "stopped", "undeployed", "rolled-back", "undeploy-rollback"} and len(event["header_names"]) == 1
        if explicit:
            names = event["header_names"]
            ambiguous_alias = False
        entry["deployment_event"] = event["kind"]
        entry["deployment_phase"] = event["phase"]
        entry["deployment_subdeployments"] = event["subdeployments"]
        entry["deployment_exceptions"] = event["exceptions"]
        entry["deployment_signals"] = [finding["id"] for finding in event["signals"]]
        entry["deployment_signal_evidence"] = [{"id": finding["id"], "match": finding["match"]} for finding in event["signals"]]
        # Explicit replacement messages concern two artifacts. Leave the
        # evidence unassigned rather than misattribute a replacement operation.
        if len(names) != 1 or ambiguous_alias or event["kind"] in {"replacement", "replacement-rollback"}:
            reason = ("multiple deployment references" if len(names) > 1 else
                      "runtime name maps to several deployments" if ambiguous_alias else
                      "replacement operation involves potentially multiple artifacts" if event["kind"].startswith("replacement") else
                      "no explicit deployment name")
            entry["deployment_id"] = ""
            entry["deployment_name"] = ""
            entry["deployment_attempt_id"] = ""
            entry["deployment_unassigned_reason"] = reason
            unassigned.append({"line": entry["line"], "kind": event["kind"], "reason": reason,
                               "candidates": names[:10], "message_codes": event["codes"][:10]})
            continue
        name = names[0]
        if name not in artifacts:
            artifacts[name] = {"id": f"deployment-{len(artifacts)+1}", "name": name,
                               "runtime_names": [], "attempts": [], "event_count": 0,
                               "first_line": entry["line"], "last_line": entry["line"],
                               "last_event": "", "last_event_time": None, "recovery_observed": False}
        artifact = artifacts[name]
        _add_unique_limited(artifact["runtime_names"], event["runtime"], 20)
        artifact["event_count"] += 1
        artifact["last_event"] = event["kind"]
        artifact["last_line"] = entry["line"]
        artifact["last_event_time"] = entry["timestamp"]
        entry["deployment_name"] = name
        entry["deployment_id"] = artifact["id"]
        current = artifact["attempts"][-1] if artifact["attempts"] else None
        kind = event["kind"]
        # A new explicit start always opens a new attempt. Failures after an
        # earlier terminal success and standalone successes after failure
        # open implicit attempts, not retroactive updates of earlier outcomes.
        if kind == "started":
            current = _attempt(artifact, entry, True)
            artifact["attempts"].append(current)
        elif kind in FAIL_EVENTS and (not current or current["outcome"] == "deployed"):
            current = _attempt(artifact, entry, False)
            artifact["attempts"].append(current)
        elif kind in SUCCESS_EVENTS and (not current or current["outcome"] != "incomplete"):
            current = _attempt(artifact, entry, False)
            artifact["attempts"].append(current)
        # Stop/undeploy/undeploy-rollback events are lifecycle evidence, not
        # deployment attempts or evidence that the application recovered.
        if kind in FAIL_EVENTS | SUCCESS_EVENTS | {"started"} and current:
            _add_event(current, event, entry)
            entry["deployment_attempt_id"] = current["id"]
            if kind in FAIL_EVENTS:
                seen_failed.add(name)
            if kind in SUCCESS_EVENTS and name in seen_failed:
                artifact["recovery_observed"] = True
        else:
            entry["deployment_attempt_id"] = ""
    results = list(artifacts.values())
    for artifact in results:
        outcomes = Counter(attempt["outcome"] for attempt in artifact["attempts"])
        artifact["attempt_count"] = len(artifact["attempts"])
        artifact["failed_attempts"] = outcomes["failed"] + outcomes["rolled-back"]
        artifact["latest_outcome"] = artifact["attempts"][-1]["outcome"] if artifact["attempts"] else "not-observed"
    results.sort(key=lambda a: (-a["failed_attempts"], a["first_line"]))
    attempts = [attempt for artifact in results for attempt in artifact["attempts"]]
    outcomes = Counter(attempt["outcome"] for attempt in attempts)
    return {
        "summary": {"artifacts": len(results), "attempts": len(attempts),
                    "failed_attempts": outcomes["failed"] + outcomes["rolled-back"],
                    "deployed_attempts": outcomes["deployed"], "incomplete_attempts": outcomes["incomplete"],
                    "unassigned_events": len(unassigned), "events": len(events),
                    "recovery_observed_artifacts": sum(a["recovery_observed"] for a in results)},
        "artifacts": results, "unassigned": unassigned,
        "signal_catalog": {key: {"label": label, "check": check} for key, label, _, check in COMPILED_SIGNALS},
    }
