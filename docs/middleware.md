# Java middleware troubleshooting

LogSift Local supports the common default text layouts used by Spring Boot and WildFly/JBoss EAP, plus JSON lines where fields such as `loggerName`, `threadName`, and `processId` are available. It is an offline triage utility, not a management-console client or a substitute for vendor documentation.

## For JBoss / WildFly administrators

For deployment-related issues, begin with the [deployment triage guide](deployment-triage.md).

1. Work from an authorized, local log extract (for example a small `server.log` excerpt). Do not upload corporate logs into public GitHub issues.
2. Set the timezone that the server actually used for date-stamped entries without a timezone; e.g. `--timezone +05:30` if the server used that offset. Time-only console events have no date, so they are displayed but excluded from the timeline.
3. Open the dashboard or use the CLI:

   ```sh
   python -m logsift serve
   python -m logsift analyze examples/wildfly-server.log
   python -m logsift analyze /path/to/server.log --timezone +05:30 --format json -o incident.json
   ```

4. In **Middleware diagnostics**, select a recognized message code to see all events that contain it, including codes found in attached stack traces. Use format and severity filters to narrow the search.
5. Open a log entry to inspect the original redacted message, logger, thread, nested cause chain and other context. Verify the actual error and its cause with your server's documentation and metrics.
6. Export only after reviewing the report for sensitive information.

## Common code-family hints

These labels categorize prefixes and known logger namespaces. They are intentionally coarse: the same family can represent information, warnings and many unrelated failures.

| Prefix | Diagnostic family |
|---|---|
| WFLYCTL | Controller / management |
| WFLYSRV | Server / deployment |
| WFLYDS, WFLYJCA, IJ | Datasources / JDBC |
| WFLYUT, UT | Web / Undertow |
| WFLYEJB | EJB |
| WFLYTX, ARJUNA | Transactions |
| WFLYELY, ELY | Security / Elytron |
| WFLYMSG, AMQ | Messaging |
| ISPN | Clustering / cache |
| MSC | Service container |
| HHH | Hibernate ORM |
| JBAS | Legacy JBoss |

**A code does not identify the complete root cause.** For example, several operations may emit the same management failure code with entirely different nested causes. LogSift groups recognized primary message codes only within the same severity, logger and application. Secondary codes are retained for filtering. No automated remediation or configuration changes are performed.

## For Spring Boot developers

The parser supports common layouts with a numeric PID, delimiter, bracketed thread, logger and colon-delimited message. If an application-name bracket is present, it is extracted too. It captures common Java stack traces, cause chains and Spring Boot failure-analysis blocks after errors.

Custom logging configurations, nonstandard PID/thread layouts and unusual JSON schemas may need additional adapters. Unrecognized nonempty input is generally retained rather than discarded. Stack-trace stitching is heuristic.

## Privacy and limits

Analysis is local (no external processing), but masking is best effort and cannot guarantee that logs are anonymized. The application handles extracts up to 10 MiB and 100,000 lines; analyze a relevant time window rather than a whole large production log. Only use data you are authorized to access.

## Format references

- [Spring Boot — logging format](https://docs.spring.io/spring-boot/reference/features/logging.html)
- [Red Hat JBoss EAP 7.4 — logging configuration](https://docs.redhat.com/en/documentation/red_hat_jboss_enterprise_application_platform/7.4/html/configuration_guide/logging_with_jboss_eap)
- [WildFly — pattern formatter reference](https://docs.wildfly.org/38/feature-pack/doc/reference/subsystem/logging/pattern-formatter/index.html)

The examples in this repository are invented test fixtures, not copied production logs or an exhaustive catalog of vendor messages.
