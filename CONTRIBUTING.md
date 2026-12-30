# Contributing

LogSift Local welcomes improvements to parsing, accessibility, performance and redaction.

1. Fork and clone the repository. Use Python 3.10 or newer.
2. Create a focused branch. Add a regression test in `tests/`.
3. Run `python -m unittest discover -s tests -v` and try the dashboard with the bundled synthetic sample.
4. Open a pull request explaining the problem, approach, and any limitations.

Never include a company's internal logs, credentials, personal information, or production system details in a contribution. Use short synthetic examples instead. Please avoid adding external network calls or mandatory runtime dependencies without discussing the tradeoff first.

## Good first contributions

- Add fixtures for a log format not covered by the current parser.
- Improve redaction for multiline and escaped credential formats.
- Improve keyboard and screen-reader interaction in the dashboard.
- Assess performance on synthetic, high-volume logs and propose a streaming parser.
