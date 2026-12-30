# LogSift Local

A lightweight, local-first log analyzer that helps developers spot recurring failures, inspect individual events and export usable incident reports without sending logs to an external AI service.

**Version 0.1.0** · Python 3.10+ · No third-party runtime dependencies · MIT license

## Quick start

Download or clone this repository and open a terminal inside the project folder.

```sh
git clone https://github.com/nageshwarareddym-ux/logsift-local.git
cd logsift-local
```

```sh
python -m logsift serve
```

Open **http://127.0.0.1:8765**. The dashboard starts with synthetic demo logs. Choose a file, drag one into the upload area, or paste log text. No account or API key is required.

On systems where Python is available as `python3`, use that instead. Press Ctrl+C in the terminal to stop the local server. Use `--port 8766` if port 8765 is already in use.

## Features

- **Dashboard:** totals, severity breakdown, UTC event timeline, ranked issue patterns, search, filters, and paginated entry details.
- **Multiple formats:** timestamped text, bracketed severity, JSON lines and common Apache-style access logs.
- **Recurring issues:** group warnings and errors by severity, source, and a normalized message pattern, collapsing changing numbers, UUIDs and long hex values.
- **Multiline context:** attach common stack-trace continuations to the preceding warning/error.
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
```

Unsupported nonempty lines are kept as UNKNOWN events instead of silently discarded. Common trace lines after warnings/errors are combined with the preceding event.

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
- Input is decoded as UTF-8, replacing invalid bytes. Timestamps with no explicit offset are assumed UTC.
- Severity detection, stack-trace stitching and issue grouping are heuristic. Fingerprints can merge distinct errors or split related ones. No AI root-cause diagnosis is performed.
- Masking is best effort and not a guarantee of anonymization. Review output before sharing it, and only analyze logs you are authorized to access.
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

- [ ] Additional formats including syslog, Spring Boot and Kubernetes
- [ ] Streaming support for large files
- [ ] Custom fingerprint patterns and redaction rules
- [ ] Compare two incident log files
- [ ] Saved filter presets

Contributions and genuine user feedback are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE).
