# Security

LogSift runs a local HTTP dashboard bound to 127.0.0.1. Do not expose it to the internet, a shared network, or a reverse proxy. It is a developer utility, not an authenticated multi-user service.

If you find a security issue, contact the repository maintainer privately using GitHub's private vulnerability reporting feature when enabled. Do not post real credentials or exploit logs in a public issue. Use synthetic data to demonstrate the problem.

## Data handling

- The application does not transmit logs to an external service or save them automatically.
- Input and reports exist in process/browser memory while being handled. Your operating system or local extensions may have their own behavior.
- The masking rules cover common credential keys, authorization tokens, JWT-like strings, emails and IPv4-like addresses. They are not comprehensive; unrecognized or multiline secrets may remain.
- Review all output before sending or posting it. Never treat redaction as proof that a report is safe to share.
- CLI exports persist only when explicitly redirected or written to a file. Dashboard downloads intentionally create local files.
