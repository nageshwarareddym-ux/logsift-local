# Changelog

## 0.3.0 — 2026-12-31

- Add WildFly/JBoss artifact-level deployment lifecycle correlation, including phase failures, successful attempts, rollbacks, stops, undeployments and later observed success.
- Preserve EAR subdeployment context, correlate unique runtime-name aliases, and keep ambiguous/missing-name events unassigned.
- Surface exception-class evidence and heuristic troubleshooting clues with read-only checks; do not assume a cause or execute remediation.
- Add an interactive deployment triage panel, per-artifact/attempt/unassigned event filters, enriched CSV/JSON exports (schema version 3), synthetic incident fixture and regression tests.
- Document single-server scope, incomplete attempt semantics and safe administrator verification.


## 0.2.0 — 2026-12-31

- Added Spring Boot and WildFly/JBoss EAP common text log layouts, including time-only console events.
- Added Java middleware fields: logger, thread, application, PID, message codes, and heuristic subsystem families.
- Group recognized middleware message codes while preserving severity, logger and application; retain nested error codes.
- Improve Java exception, cause and Spring Boot failure-analysis block handling.
- Add fixed-offset timezone selection, code/format filters, a synthetic middleware demo and enriched CSV/JSON reports (schema version 2).
- Add middleware-specific regression tests and troubleshooting documentation.


## 0.1.0 — 2026-12-31

- Initial public release of LogSift Local.
- Local dashboard and dependency-free CLI.
- Plain-text, JSON lines, and common HTTP access-log parsing.
- Severity summaries, UTC event timelines, recurring issue groups, and searchable entry details.
- Best-effort sensitive-data redaction and JSON/CSV exports.
- Synthetic examples, Python tests, and a browser smoke test workflow.
