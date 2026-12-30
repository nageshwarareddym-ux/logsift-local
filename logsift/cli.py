"""Command-line interface and loopback-only dashboard server."""
from __future__ import annotations

import argparse
import json
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__
from .core import MAX_BYTES, analyze, csv_report

STATIC = Path(__file__).resolve().parent / "static"
MIME_TYPES = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"), "/style.css": ("style.css", "text/css"), "/sample.log": ("sample.log", "text/plain"), "/middleware.log": ("middleware.log", "text/plain"), "/deployment-incidents.log": ("deployment-incidents.log", "text/plain")}


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "LogSift"
    sys_version = ""

    def log_message(self, format, *args):
        # Do not retain request paths or any user log content.
        pass

    def _valid_host(self):
        port = self.server.server_address[1]
        return self.headers.get("Host", "") in {f"127.0.0.1:{port}", f"localhost:{port}"}

    def _send(self, code, body, kind="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, data):
        self._send(code, json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8", errors="replace"))

    def do_GET(self):
        if not self._valid_host():
            return self._json(403, {"error": "Unexpected host."})
        path = urlsplit(self.path).path
        if path not in MIME_TYPES:
            return self._json(404, {"error": "Not found."})
        filename, kind = MIME_TYPES[path]
        return self._send(200, (STATIC / filename).read_bytes(), kind)

    def do_POST(self):
        if not self._valid_host():
            return self._json(403, {"error": "Unexpected host."})
        origin = self.headers.get("Origin")
        if origin is not None and origin != f"http://{self.headers.get('Host')}":
            return self._json(403, {"error": "Cross-origin requests are not allowed."})
        if self.headers.get("Sec-Fetch-Site") in {"cross-site", "same-site"}:
            return self._json(403, {"error": "Cross-origin requests are not allowed."})
        if self.path != "/api/analyze":
            return self._json(404, {"error": "Not found."})
        if self.headers.get_content_type() != "text/plain":
            return self._json(415, {"error": "Expected text/plain."})
        try:
            size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self._json(411, {"error": "Content-Length required."})
        if not 0 <= size <= MAX_BYTES:
            return self._json(413, {"error": "Input exceeds the 10 MiB limit."})
        try:
            self.connection.settimeout(20)
            data = self.rfile.read(size)
            if len(data) != size:
                return self._json(400, {"error": "Incomplete request."})
            report = analyze(data.decode("utf-8-sig", errors="replace"), naive_offset=self.headers.get("X-LogSift-Timezone", "UTC"))
            return self._json(200, report)
        except ValueError as exc:
            return self._json(400, {"error": str(exc)})
        except (TimeoutError, OSError):
            return


def serve(port):
    if not 1024 <= port <= 65535:
        raise ValueError("Choose a port from 1024 to 65535.")
    with ThreadingHTTPServer(("127.0.0.1", port), DashboardHandler) as server:
        print(f"LogSift Local is running at http://127.0.0.1:{port}", flush=True)
        print("Open the address in your browser. Press Ctrl+C to stop.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nLogSift stopped.")


def read_input(filename):
    if filename == "-":
        data = sys.stdin.buffer.read(MAX_BYTES + 1)
    else:
        with Path(filename).open("rb") as handle:
            data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("Input exceeds the 10 MiB limit.")
    return data.decode("utf-8-sig", errors="replace")


def _terminal_safe(value):
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", lambda match: f"\\x{ord(match.group()):02x}", str(value))


def format_summary(report):
    summary = report["summary"]
    lines = [
        f"LogSift Local | {'redaction enabled' if report['redacted'] else 'UNREDACTED'}",
        f"Lines: {summary['input_lines']:,} | Entries: {summary['entries']:,} | Issue groups: {summary['issue_groups']:,}",
        " | ".join(f"{level}: {count:,}" for level, count in summary["counts"].items()),
        "Formats: " + ", ".join(f"{name}={n:,}" for name, n in report["diagnostics"]["formats"].items()),
        "Assumed timezone for naive timestamps: " + summary["naive_timezone"],
        "",
        "Top recurring issues:",
    ]
    for group in report["issues"][:10]:
        lines.append(f"  {group['count']:>5} × {group['level']:5} {_terminal_safe(group['source'] or '—')} | {_terminal_safe(group['example'][:240])} (line {group['lines'][0]})")
    if not report["issues"]:
        lines.append("  No warnings or errors detected.")
    codes = report["diagnostics"]["message_codes"]
    if codes:
        lines.append("")
        lines.append("Middleware message codes (events containing the code):")
        for code in codes[:10]:
            lines.append(f"  {code['count']:>5} × {code['code']} | {code['subsystem'] or 'Unclassified'}")
    if report["diagnostics"]["clock_only_entries"]:
        lines.append("Note: time-only console events have no date and are excluded from the timeline.")
    deployment = report["deployments"]
    summary = deployment["summary"]
    if summary["events"]:
        lines += ["", "Deployment triage (observed log events, not live server status):",
                  f"  {summary['artifacts']} artifacts | {summary['attempts']} attempts | {summary['failed_attempts']} failed/rolled back | {summary['unassigned_events']} unassigned events"]
        for artifact in deployment["artifacts"][:10]:
            lines.append(f"  {_terminal_safe(artifact['name'])}: latest attempt {artifact['latest_outcome']}; last event {artifact['last_event']}; {artifact['failed_attempts']} failed attempt(s)")
            if artifact["recovery_observed"]:
                lines.append("    Later deployment success observed after failure (verify application health separately).")
            failed = next((a for a in reversed(artifact["attempts"]) if a["outcome"] in {"failed", "rolled-back"}), None)
            if failed:
                phases = ", ".join(failed["phases"]) or "not captured"
                codes = ", ".join(failed["message_codes"][:8]) or "not captured"
                lines.append(f"    Last failed attempt: lines {failed['first_line']}–{failed['last_line']} | phase(s): {phases} | codes: {codes}")
                for clue in failed["signals"][:5]:
                    lines.append(f"    Clue: {clue['label']} ({_terminal_safe(clue['match'])}, event line {clue['line']})")
                    lines.append("      Check: " + clue["check"])
        if summary["unassigned_events"]:
            lines.append("  Unassigned deployment evidence retained in JSON/entry details; no artifact guessed.")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(prog="logsift", description="Analyze logs locally. No account or API key.")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("analyze", help="Analyze a file or stdin")
    run.add_argument("file", help="UTF-8 log file, or - for stdin")
    run.add_argument("--format", choices=["text", "json", "csv"], default="text")
    run.add_argument("--output", "-o", help="Write report to a local file (overwrites if it exists)")
    run.add_argument("--timezone", default="UTC", help="Fixed timezone offset for naive timestamps (UTC or +05:30, for example)")
    run.add_argument("--no-redact", action="store_true", help="Disable masking; may expose secrets in output")
    ui = sub.add_parser("serve", help="Start the local dashboard")
    ui.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)
    try:
        if args.command == "serve":
            serve(args.port)
            return 0
        report = analyze(read_input(args.file), should_redact=not args.no_redact, naive_offset=args.timezone)
        output = {"text": lambda: format_summary(report), "json": lambda: json.dumps(report, ensure_ascii=False, indent=2) + "\n", "csv": lambda: csv_report(report["entries"])}[args.format]()
        if args.output:
            Path(args.output).write_text(output, encoding="utf-8")
        else:
            sys.stdout.write(output)
        return 0
    except (OSError, ValueError) as exc:
        print(f"logsift: {exc}", file=sys.stderr)
        return 1
