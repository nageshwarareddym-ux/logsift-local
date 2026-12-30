import csv
import io
import json
import unittest
from pathlib import Path

from logsift.core import analyze, csv_report


def log(message, level="ERROR", stamp="2026-12-30 06:00:00,100", source="org.jboss.as.server"):
    return f"{stamp} {level} [{source}] (main) {message}"


def analyze_lines(*lines):
    return analyze("\n".join(lines))


class DeploymentTests(unittest.TestCase):
    def test_fixture_summary_and_recovery(self):
        report = analyze(Path("examples/deployment-incidents.log").read_text(encoding="utf-8"))
        d = report["deployments"]
        self.assertEqual(d["summary"], {"artifacts": 4, "attempts": 5, "failed_attempts": 2,
                         "deployed_attempts": 2, "incomplete_attempts": 1, "unassigned_events": 1,
                         "events": 15, "recovery_observed_artifacts": 1})
        billing = next(a for a in d["artifacts"] if a["name"] == "billing-v2.war")
        self.assertEqual(billing["runtime_names"], ["billing.war"])
        self.assertEqual(billing["latest_outcome"], "deployed")
        self.assertTrue(billing["recovery_observed"])
        failed = billing["attempts"][0]
        self.assertEqual(failed["outcome"], "rolled-back")
        self.assertEqual(failed["duration_seconds"], 2.0)
        self.assertEqual(failed["phases"], ["POST_MODULE"])
        self.assertEqual(failed["failure_events"], 3)
        self.assertEqual(failed["signals"][0]["id"], "missing-class-module")
        self.assertEqual(failed["signals"][0]["evidence_lines"], [3])
        self.assertIn("java.lang.ClassNotFoundException", failed["exceptions"])
        self.assertEqual(billing["attempts"][1]["outcome"], "deployed")

    def test_subdeployment_not_separate_war(self):
        report = analyze(Path("examples/deployment-incidents.log").read_text(encoding="utf-8"))
        artifacts = report["deployments"]["artifacts"]
        self.assertNotIn("web.war", [a["name"] for a in artifacts])
        portal = next(a for a in artifacts if a["name"] == "portal.ear")
        attempt = portal["attempts"][0]
        self.assertEqual(attempt["subdeployments"], ["web.war"])
        self.assertEqual(attempt["phases"], ["INSTALL"])
        self.assertEqual({s["id"] for s in attempt["signals"]}, {"missing-services", "datasource-jndi"})

    def test_stop_after_failure_does_not_erase_failure(self):
        report = analyze_lines(log('WFLYSRV0021: Deploy of deployment "a.war" was rolled back'),
                               log('WFLYSRV0028: Stopped deployment a.war (runtime-name: a.war) in 12ms', "INFO"))
        a = report["deployments"]["artifacts"][0]
        self.assertEqual(a["latest_outcome"], "rolled-back")
        self.assertEqual(a["last_event"], "stopped")
        self.assertFalse(a["recovery_observed"])
        self.assertEqual(a["attempt_count"], 1)

    def test_success_without_new_start_creates_implicit_attempt(self):
        report = analyze_lines(log('WFLYSRV0021: Deploy of deployment "a.war" was rolled back'),
                               log('WFLYSRV0010: Deployed "a.war" (runtime-name: "a.war")', "INFO"))
        a = report["deployments"]["artifacts"][0]
        self.assertEqual([x["outcome"] for x in a["attempts"]], ["rolled-back", "deployed"])
        self.assertFalse(a["attempts"][1]["start_observed"])
        self.assertIsNone(a["attempts"][1]["duration_seconds"])
        self.assertTrue(a["recovery_observed"])

    def test_missing_name_is_not_guessed_from_nearby_start(self):
        report = analyze_lines(log('WFLYSRV0027: Starting deployment of "a.war" (runtime-name: "a.war")', "INFO"),
                               log("WFLYSRV0153: Failed to process phase INSTALL of deployment"))
        d = report["deployments"]
        self.assertEqual(d["summary"]["unassigned_events"], 1)
        self.assertEqual(d["artifacts"][0]["latest_outcome"], "incomplete")
        self.assertEqual(report["entries"][1]["deployment_id"], "")
        self.assertIn("no explicit", d["unassigned"][0]["reason"])

    def test_ambiguous_runtime_alias_not_attributed(self):
        report = analyze_lines(
            log('WFLYSRV0027: Starting deployment of "a-v1.war" (runtime-name: "app.war")', "INFO"),
            log('WFLYSRV0027: Starting deployment of "a-v2.war" (runtime-name: "app.war")', "INFO"),
            log('WFLYSRV0153: Failed to process phase PARSE of deployment "app.war"'))
        self.assertEqual(report["deployments"]["summary"]["unassigned_events"], 1)
        self.assertTrue(all(a["latest_outcome"] == "incomplete" for a in report["deployments"]["artifacts"]))
        self.assertIn("runtime name", report["deployments"]["unassigned"][0]["reason"])

    def test_multiple_named_artifacts_not_guessed(self):
        report = analyze_lines(
            log('WFLYCTL0013: Operation ("deploy") failed - address: ([("deployment" => "a.war")]) failure description: deployment "b.war" unavailable'))
        self.assertEqual(report["deployments"]["summary"]["artifacts"], 0)
        self.assertEqual(report["deployments"]["unassigned"][0]["candidates"], ["b.war", "a.war"])

    def test_unrelated_management_failure_ignored(self):
        report = analyze_lines(log('WFLYCTL0013: Operation ("add") failed - address: ([("subsystem" => "datasources"), ("data-source" => "DemoDS")])'))
        self.assertEqual(report["deployments"]["summary"]["events"], 0)
        scanner = analyze_lines(log('WFLYCTL0013: Operation ("add") failed - address: ([("subsystem" => "deployment-scanner")])'))
        self.assertEqual(scanner["deployments"]["summary"]["events"], 0)

    def test_undeploy_rollback_is_not_deployment_failure(self):
        report = analyze_lines(log('WFLYSRV0010: Deployed "a.war" (runtime-name: "a.war")', "INFO"),
                               log('WFLYSRV0007: Undeploy of deployment "a.war" was rolled back'))
        a = report["deployments"]["artifacts"][0]
        self.assertEqual(a["latest_outcome"], "deployed")
        self.assertEqual(a["last_event"], "undeploy-rollback")
        self.assertEqual(a["failed_attempts"], 0)

    def test_replacement_is_unassigned(self):
        report = analyze_lines(log('WFLYSRV0014: Replacement of deployment "a.war" by deployment "b.war" was rolled back'))
        self.assertEqual(report["deployments"]["summary"]["unassigned_events"], 1)
        self.assertEqual(report["deployments"]["summary"]["attempts"], 0)

    def test_signal_and_sensitive_redaction(self):
        report = analyze_lines(log('WFLYSRV0153: Failed to process phase PARSE of deployment "demo.war"'),
                               '    Caused by: javax.xml.stream.XMLStreamException: api_key=fake-secret',
                               '    Caused by: java.net.BindException: Address already in use')
        attempt = report["deployments"]["artifacts"][0]["attempts"][0]
        self.assertEqual({s["id"] for s in attempt["signals"]}, {"descriptor-xml", "port-bind"})
        self.assertNotIn("fake-secret", json.dumps(report))
        self.assertIsNone(attempt["duration_seconds"])

    def test_time_only_and_out_of_order_have_no_inferred_duration(self):
        report = analyze_lines(log('WFLYSRV0027: Starting deployment of "demo.war"', "INFO", "06:00:00,100"),
                               log('WFLYSRV0010: Deployed "demo.war"', "INFO", "06:00:01,100"))
        self.assertIsNone(report["deployments"]["artifacts"][0]["attempts"][0]["duration_seconds"])
        report = analyze_lines(log('WFLYSRV0027: Starting deployment of "demo.war"', "INFO", "2026-12-30 06:02:00,100"),
                               log('WFLYSRV0010: Deployed "demo.war"', "INFO", "2026-12-30 06:01:01,100"))
        self.assertIsNone(report["deployments"]["artifacts"][0]["attempts"][0]["duration_seconds"])

    def test_csv_metadata_and_distinct_issue_groups(self):
        report = analyze_lines(log('WFLYSRV0153: Failed to process phase INSTALL of deployment "a.war"'),
                               log('WFLYSRV0153: Failed to process phase INSTALL of deployment "b.war"'))
        self.assertEqual(report["summary"]["issue_groups"], 2)
        rows = list(csv.DictReader(io.StringIO(csv_report(report["entries"]))))
        self.assertEqual(rows[0]["deployment_name"], "a.war")
        self.assertEqual(rows[0]["deployment_phase"], "INSTALL")
        self.assertEqual(rows[1]["deployment_event"], "phase-failed")
        self.assertNotEqual(rows[0]["deployment_id"], rows[1]["deployment_id"])


if __name__ == "__main__":
    unittest.main()
