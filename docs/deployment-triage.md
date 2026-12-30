# Deployment triage for WildFly / JBoss EAP

LogSift Local helps administrators organize a single server's log excerpt into observed deployment attempts. It does not connect to JBoss, run a management command, inspect an archive or automatically change any configuration.

## Quick start

Run the dashboard and select **Load deployment demo**, or analyze a file:

```sh
python -m logsift serve
python -m logsift analyze examples/deployment-incidents.log
python -m logsift analyze /path/to/server.log --timezone +05:30 --format json -o incident.json
```

Use the real server's timezone for timestamps without an explicit offset. Do not apply a timezone by guessing.

### Interpreting an incident

1. Review the **Deployment triage** summary and select a WAR, EAR or other named deployment.
2. Select an observed attempt. The timeline shows an explicit start where present, outcome, observed duration when both timestamps are available, the processing phase, relevant message codes, child modules and exception classes.
3. View **Evidence-based checks**. These are heuristic matches against the redacted event message and attached exception/management details. A matched class or code is an observed clue, not a verified root cause.
4. Choose **View artifact events** or **View attempt events** to filter the underlying log table. Review the actual error, related events, timestamps and nested causes.
5. Inspect **Unassigned events** separately. LogSift deliberately does not assign a failure to the closest preceding deployment when the name is missing or ambiguous.
6. Verify the current state in an authorized management environment. For example, JBoss EAP 7.4 documents the read-only management CLI command `deployment info` (or `deployment info billing-v2.war` for the synthetic name). Use the correct management target and version-specific syntax; do not run commands against production without the appropriate authorization.

## Recognized lifecycle evidence

The analyzer supports commonly observed WildFly/JBoss EAP server patterns, including these codes:

| Code | Event interpretation |
|---|---|
| WFLYSRV0027 | Deployment start |
| WFLYSRV0010 / 0013 | Deployed / redeployed |
| WFLYSRV0153 | Deployment phase failure |
| WFLYSRV0021 / 0022 | Deployment rollback |
| WFLYSRV0011 / 0012 | Redeployment rollback |
| WFLYSRV0028 | Deployment stopped |
| WFLYSRV0009 | Undeployed |
| WFLYSRV0007 / 0008 | Undeployment rollback (not deployment failure) |
| WFLYSRV0014 / 0015 / 0016 | Replacement operation (left unassigned for review) |

It also considers explicit deployment operation failures and deployment service failures when identifying an artifact, e.g. a management operation with a deployment address or a service name such as `jboss.deployment.unit."demo.war".INSTALL`. Code meanings may vary with server versions; check the vendor's documentation.

### What the outcomes mean

- **Incomplete:** a start was observed but no matching success, phase failure or rollback was found in the extract.
- **Failed:** a deployment operation or phase failure was observed.
- **Rolled back:** a rollback of a deployment or redeployment was observed.
- **Deployed:** a deployment success event was observed. This is **not** proof that the application is healthy or running now.
- **Later success observed:** a subsequent success event followed a failed attempt for the same identified artifact. A success without a captured new start opens an implicit attempt with start/duration marked unavailable.
- **Not observed:** a named artifact has lifecycle evidence such as an undeployment but no deployment attempt in the extract.

A stop or undeployment is recorded separately as the last observed lifecycle event. It does not erase the outcome of a prior deployment attempt. Observed elapsed time is available only when a start and failure/rollback/success timestamp are both parseable and nonnegative; it is not a measured application startup or downtime metric.

## Evidence families and suggested checks

| Observed clue | Read-only first check |
|---|---|
| ClassNotFoundException / NoClassDefFoundError / ModuleNotFoundException | Review missing class/module, artifact dependencies, deployment descriptor and configured modules. |
| UnsupportedClassVersionError | Compare artifact bytecode target and server JVM version. |
| NoSuchMethodError / LinkageError | Compare bundled libraries and server-provided APIs. |
| WFLYCTL0412 / WFLYCTL0180 | Inspect the named missing services and failure description. |
| IJ codes, naming and SQL connection exceptions | Review JNDI names, datasource/driver configuration and nested exception. |
| BindException / address already in use | Inspect socket binding, port offset and existing listener. |
| XMLStreamException / SAXParseException | Inspect descriptor line/column and relevant schema. |
| ZipException / content mount failure | Inspect archive checksum and package structure. |
| AccessDeniedException / permission denied | Inspect service-account permissions and failing path. |
| OutOfMemoryError | Review heap, GC and memory-limit evidence. |

These checks do not authorize changes. Confirm the failing condition, service owner, change-control requirements and rollback plan before remediation. Not every deployment failure is covered.

## Correlation boundaries

- Analyze one server per extract. The engine uses log input order and names, not a live operation identifier; mixed-host/domain logs, repeated or out-of-order extracts can merge or split attempts incorrectly.
- Only uniquely mapped runtime-name aliases are used for failure attribution. Explicit EAR subdeployment context is assigned to the parent EAR and stored as child module evidence. Multiple artifact references and ambiguous replacements are left for manual review.
- `deployment_id` and `deployment_attempt_id` identify records only within one report. They are not globally stable across log extracts.
- The report's event and attempt times reflect observed log evidence. Missing start, time-only events or reversed timestamps suppress duration rather than invent a timestamp.
- Deployment evidence and checks use the same best-effort redaction as other report fields. Review exports for secrets and proprietary identifiers; never publish actual corporate logs.
- JSON schema v3 keeps existing report fields and adds `deployments` and deployment annotations on relevant entries. CSV appends deployment fields. The full log-entry records remain available.

## Synthetic demonstration

The demo intentionally contains a failed WAR followed by later success, an EAR with a failed child WAR, a deployed then undeployed application, an incomplete attempt, an unrelated datasource-management error and an unassigned phase failure. The names and messages are invented fixtures, not production logs or a verbatim vendor catalog.

### Documentation references

- [JBoss EAP 8.0 log-message reference](https://access.redhat.com/webassets/avalon/d/red_hat_jboss_enterprise_application_platform/8.0/mgmt_model/log-message-reference.html)
- [JBoss EAP 7.4 configuration guide: deployments and deployment info](https://docs.redhat.com/en/documentation/red_hat_jboss_enterprise_application_platform/7.4/pdf/configuration_guide/Red_Hat_JBoss_Enterprise_Application_Platform-7.4-Configuration_Guide-en-US.pdf)
- [JBoss EAP class loading and module dependencies](https://docs.redhat.com/en/documentation/red_hat_jboss_enterprise_application_platform/8.1/html/configuration_guide/jboss-eap-class-loading_default)
