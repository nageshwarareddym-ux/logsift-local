# LogSift Local

A lightweight, local-first log analyzer for developers and Java middleware administrators. Inspect recurring Spring Boot, WildFly and JBoss EAP errors, stack traces and message-code families without sending logs to an external AI service.

**Version 0.3.0** · Python 3.10+ · No third-party runtime dependencies · MIT license

## Quick start

Download or clone this repository and open a terminal inside the project folder.

```sh
git clone https://github.com/nageshwarareddym-ux/logsift-local.git
cd logsift-local
```

```sh
python -m logsift serve
```

Open **http://127.0.0.1:8765**. The dashboard starts with synthetic demo logs. Choose **Load deployment demo** for JBoss deployment incident triage or **Load JBoss / Spring demo** for middleware-specific diagnostics, or choose a file, drag one into the upload area, or paste log text. No account or API key is required.

On systems where Python is available as `python3`, use that instead. Press Ctrl+C in the terminal to stop the local server. Use `--port 8766` if port 8765 is already in use.

## Features

- **Dashboard:** totals, severity breakdown, UTC event timeline, ranked issue patterns, search, filters, and paginated entry details.
- **Multiple formats:** common Spring Boot (older and newer text layouts), WildFly/JBoss EAP server and time-only console logs, JSON lines, generic timestamped text and Apache-style access logs.
- **Deployment triage:** correlate WildFly/JBoss WAR/EAR deployment lifecycle events into observed attempts, track phase failures, rollbacks and subsequent success, and inspect matched exception clues with read-only checks. Ambiguous or nameless events are kept unassigned.
- **Java middleware:** extract application name, PID, logger, thread, message codes and approximate subsystem families. Search or filter by format and exact detected code; click an issue to inspect examples.
- **Timezone handling:** choose a fixed offset such as `+05:30` for timestamps that lack an explicit offset. Time-only console events preserve original clock time and are excluded from the dated timeline.
- **Recurring issues:** group warnings and errors by severity, source, application, and a recognized message code when present (otherwise a normalized message pattern). Message-code families are heuristic, not a guaranteed diagnosis.
- **Multiline context:** attach common Java stack-trace continuations, nested cause chains and Spring Boot failure-analysis blocks to the preceding event.
- **Exports:** complete redacted JSON reports and CSV entries; CSV fields are guarded against common formula-injection patterns.
- **Local privacy:** common credential, email and IPv4 patterns are masked by default. No telemetry, external API, account or server-side persistence.

## CLI

```sh
# Human-readable summary
python -m logsift analyze examples/sample.log

# Analyze your own file and export a structured report
python -m logsift analyze application.log --format json -o report.json

# Export individual entries
python -m logsift analyze application.log --format csv -o report.csv

# Analyze a JBoss/WildFly server.log excerpt recorded at UTC+05:30
python -m logsift analyze examples/wildfly-server.log --timezone +05:30
python -m logsift analyze examples/wildfly-server.log --format json -o jboss-report.json

# Analyze Spring Boot
python -m logsift analyze examples/spring-boot.log

# Investigate a synthetic deployment incident
python -m logsift analyze examples/deployment-incidents.log

# Read logs from stdin (Linux/macOS/Git Bash)
cat application.log | python -m logsift analyze -

# Optional: install a local command
python -m pip install .
logsift --version
```

The optional installation requires an available setuptools build environment; running from the source folder requires only Python. `--no-redact` is available in the CLI for controlled local debugging; it may expose credentials and should not be used for shareable output.

## Supported input examples

```text
2026-12-30T09:01:49Z ERROR [payments] Upstream payment request 8391 timed out after 3000 ms
2026-12-30 09:02:10,123 WARN [database] Pool acquisition took 950 ms
{"timestamp":"2026-12-30T09:02:15Z","level":"error","service":"api","message":"Request failed"}
192.0.2.10 - - [30/Dec/2026:09:02:30 +0000] "GET /health HTTP/1.1" 503 123
2026-12-30T11:00:00.100+05:30 INFO 4120 --- [orders-demo] [main] com.example.orders.Application : Synthetic application began
2026-12-30 05:30:21,124 WARN [org.jboss.jca.core.connectionmanager] (default task-3) IJ000453: Synthetic datasource connection unavailable
05:31:12,945 ERROR [org.jboss.as.controller] (Controller Boot Thread) WFLYCTL0013: Synthetic operation failed
```

Unsupported nonempty lines are generally kept as UNKNOWN events instead of silently discarded. Recognized Java stack traces and other heuristic continuation lines are combined with the preceding event. All bundled logs are synthetic; they do not claim that the example messages are exact product error text.

See [Java middleware troubleshooting](docs/middleware.md) for practical JBoss admin workflows and [Deployment triage](docs/deployment-triage.md) for lifecycle correlation, clues, interpretation and limits.

## Design

```text
Log file / pasted text / stdin
             │
             ▼
        Python parser
             │
     redaction + grouping
             │
     summaries + timeline
         ┌───┴────┐
         ▼        ▼
    Local web UI   CLI / JSON / CSV
```

`logsift/core.py` contains a pure analysis engine. `logsift/cli.py` provides the CLI and a loopback-only HTTP server. The dashboard is static HTML, CSS and JavaScript; it uses the same analysis engine through a local endpoint.

## Limits and important assumptions

- Input is limited to 10 MiB, 100,000 lines and 32,768 characters per line, all analyzed in memory. Intended for log extracts, not large-scale ingestion or continuous monitoring.
- Input is decoded as UTF-8, replacing invalid bytes. Timestamps with no explicit offset default to UTC; select their actual fixed offset when known. Time-only lines are never assigned a date. Daylight-saving/IANA timezone rules are not supported.
- Severity detection, stack-trace stitching and issue grouping are heuristic. Fingerprints can merge distinct errors or split related ones. No AI root-cause diagnosis is performed; a subsystem label is only a code or logger family hint. Custom formatters and uncommon multiline patterns may require new parsers. JSON report schema version is now 3: the v2 middleware fields are retained, with deployment event entry annotations and a top-level deployment triage summary. The CSV export appends new deployment columns.
- Masking is best effort and not a guarantee of anonymization. Review output before sharing it, and only analyze logs you are authorized to access.
- Deployment correlation is heuristic, in input-line order, and intended for a single server's log extract. Names/unique runtime aliases link observed attempts, not live server state. Incomplete and ambiguous events are retained; timeout/health status and exact root cause cannot be inferred.
- The HTTP server listens on localhost only. It has no authentication or multi-user support and must not be exposed on a public network.

## Tests

Run from the repository root:

```sh
python -m unittest discover -s tests -v
```

The GitHub Actions workflow runs tests on pushes and pull requests across Python 3.10–3.13 on Linux and Windows. It also includes a dedicated Chromium dashboard smoke test. To run the optional browser test locally:

```sh
python -m pip install playwright
python -m playwright install chromium
python -m tests.browser_check
```

These browser-test dependencies are not needed for normal usage. This first release includes synthetic fixture data only.

## Roadmap

- [x] Spring Boot and WildFly/JBoss EAP text formats
- [x] WildFly/JBoss deployment failure triage
- [ ] Datasource and connection pool diagnostics
- [ ] Java thread dump analysis
- [ ] Additional formats including syslog, Docker and Kubernetes
- [ ] Streaming support for large files
- [ ] Custom fingerprint patterns and redaction rules
- [ ] Compare two incident log files
- [ ] Saved filter presets

Contributions and genuine user feedback are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE).
