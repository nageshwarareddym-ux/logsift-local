import csv
import io
import json
import unittest
from pathlib import Path

from logsift.core import analyze, csv_report, timezone_from_offset


class MiddlewareTests(unittest.TestCase):
    def test_spring_boot_with_application_and_offset(self):
        entry = analyze("2026-12-30T11:01:02.123+05:30 ERROR 4120 --- [orders] [http-nio-8080-exec-2] com.example.Api : request failed")["entries"][0]
        self.assertEqual(entry["timestamp"], "2026-12-30T05:31:02.123Z")
        self.assertEqual(entry["format"], "spring-boot")
        self.assertEqual(entry["pid"], "4120")
        self.assertEqual(entry["application"], "orders")
        self.assertEqual(entry["thread"], "http-nio-8080-exec-2")
        self.assertEqual(entry["source"], "com.example.Api")
        self.assertEqual(entry["message"], "request failed")

    def test_spring_boot_legacy_and_ansi(self):
        raw = "2026-12-30 11:00:00.010 \x1b[31mERROR\x1b[0m 99 --- [           main] o.s.b.SpringApplication : boot failed"
        entry = analyze(raw, naive_offset="+05:30")["entries"][0]
        self.assertEqual(entry["timestamp"], "2026-12-30T05:30:00.010Z")
        self.assertEqual(entry["application"], "")
        self.assertEqual(entry["thread"], "main")
        self.assertEqual(entry["source"], "o.s.b.SpringApplication")
        self.assertEqual(entry["subsystem"], "Spring Boot")

    def test_wildfly_server_log_code_groups(self):
        raw = "\n".join([
            "2026-12-30 11:00:01,001 ERROR [org.jboss.as.controller] (Controller Boot Thread) WFLYCTL0013: Synthetic operation A failed",
            "2026-12-30 11:00:02,003 ERROR [org.jboss.as.controller] (management-handler-thread - 1) WFLYCTL0013: Synthetic operation B failed",
            "2026-12-30 11:00:03,004 WARN [org.jboss.as.controller] (Controller Boot Thread) WFLYCTL0013: Synthetic warning",
            "2026-12-30 11:00:04,005 ERROR [org.jboss.as.server] (ServerService Thread Pool -- 2) WFLYSRV0153: Synthetic deployment failure",
        ])
        report = analyze(raw, naive_offset="+05:30")
        entry = report["entries"][0]
        self.assertEqual(entry["format"], "wildfly-jboss")
        self.assertEqual(entry["source"], "org.jboss.as.controller")
        self.assertEqual(entry["thread"], "Controller Boot Thread")
        self.assertEqual(entry["message_code"], "WFLYCTL0013")
        self.assertEqual(entry["subsystem"], "Controller / management")
        self.assertEqual(entry["timestamp"], "2026-12-30T05:30:01.001Z")
        self.assertEqual(report["issues"][0]["count"], 2)
        self.assertEqual(report["diagnostics"]["formats"]["wildfly-jboss"], 4)
        self.assertEqual(report["diagnostics"]["message_codes"][0]["count"], 3)
        self.assertEqual(report["summary"]["issue_groups"], 3)

    def test_time_only_console_preserves_clock_no_date(self):
        report = analyze("11:01:02,253 ERROR [org.jboss.jca] (default task-2) IJ000453: Synthetic example")
        entry = report["entries"][0]
        self.assertIsNone(entry["timestamp"])
        self.assertEqual(entry["clock_time"], "11:01:02.253")
        self.assertEqual(entry["format"], "wildfly-jboss")
        self.assertEqual(entry["subsystem"], "Datasources / JDBC")
        self.assertEqual(report["timeline"]["buckets"], [])
        self.assertEqual(report["diagnostics"]["clock_only_entries"], 1)

    def test_java_stack_and_nested_codes(self):
        report = analyze("\n".join([
            "2026-12-30 11:00:00,000 ERROR [org.jboss.as.controller] (main) WFLYCTL0013: Demo failure",
            '    {"WFLYCTL0080: failed services" => {"demo" => "password=demo-secret"}}',
            "    Caused by: java.lang.IllegalStateException: Demo failure",
            "        at com.example.Service.start(Service.java:12)",
            "    ... 2 more",
            "2026-12-30 11:01:00,000 INFO [org.jboss.as.server] (main) Demo recovered",
        ]))
        self.assertEqual(report["summary"]["entries"], 2)
        entry = report["entries"][0]
        self.assertEqual(entry["message_code"], "WFLYCTL0013")
        self.assertEqual(entry["message_codes"], ["WFLYCTL0013", "WFLYCTL0080"])
        self.assertIn("IllegalStateException", entry["detail"])
        self.assertNotIn("demo-secret", json.dumps(report))
        self.assertEqual(report["entries"][1]["line"], 6)

    def test_spring_failure_analysis_block(self):
        report = analyze("\n".join([
            "2026-12-30T05:30:00Z ERROR 42 --- [demo] [main] o.s.b.d.LoggingFailureAnalysisReporter : ",
            "***************************",
            "APPLICATION FAILED TO START",
            "***************************",
            "Description:",
            "Synthetic configuration failure",
            "Action:",
            "Review synthetic configuration",
            "2026-12-30T05:31:00Z INFO 42 --- [demo] [main] com.example.App : New event",
        ]))
        self.assertEqual(report["summary"]["entries"], 2)
        self.assertIn("Review synthetic configuration", report["entries"][0]["detail"])

    def test_json_wildfly_metadata(self):
        report = analyze(json.dumps({"timestamp": "2026-12-30T05:30:00Z", "level": "SEVERE",
                                     "loggerName": "org.jboss.as.controller", "threadName": "Controller Boot Thread",
                                     "processId": 55, "message": "JBAS014134: synthetic",
                                     "headers": {"Authorization": "Bearer demo-token"}}))
        e = report["entries"][0]
        self.assertEqual(e["level"], "ERROR")
        self.assertEqual(e["format"], "json")
        self.assertEqual(e["pid"], "55")
        self.assertEqual(e["thread"], "Controller Boot Thread")
        self.assertEqual(e["message_code"], "JBAS014134")
        self.assertNotIn("demo-token", json.dumps(report))

    def test_different_applications_not_grouped(self):
        lines = [
            "2026-12-30T05:30:00Z ERROR 40 --- [app-a] [main] com.example.Service : request 45 failed",
            "2026-12-30T05:31:00Z ERROR 41 --- [app-a] [worker] com.example.Service : request 46 failed",
            "2026-12-30T05:32:00Z ERROR 42 --- [app-b] [main] com.example.Service : request 47 failed",
        ]
        report = analyze("\n".join(lines))
        self.assertEqual([g["count"] for g in report["issues"]], [2, 1])

    def test_offset_validation_and_explicit_zone_unchanged(self):
        raw = "2026-12-30T05:30:00Z INFO [api] explicit\n2026-12-30 11:00:00 INFO [api] implicit"
        report = analyze(raw, naive_offset="+05:30")
        self.assertEqual(report["entries"][0]["timestamp"], report["entries"][1]["timestamp"])
        self.assertEqual(report["summary"]["naive_timezone"], "+05:30")
        for offset in ("local", "+24:00", "+14:30", "+05:90"):
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                timezone_from_offset(offset)

    def test_csv_middleware_fields(self):
        report = analyze("05:12:32,100 WARN [org.jboss.jca] (main) IJ000453: Demo")
        row = next(csv.DictReader(io.StringIO(csv_report(report["entries"]))))
        self.assertEqual(row["format"], "wildfly-jboss")
        self.assertEqual(row["thread"], "main")
        self.assertEqual(row["message_codes"], "IJ000453")
        self.assertEqual(row["clock_time"], "05:12:32.100")

    def test_mixed_fixture(self):
        report = analyze(Path("logsift/static/middleware.log").read_text(encoding="utf-8"))
        self.assertEqual(report["summary"]["entries"], 15)
        self.assertEqual(report["diagnostics"]["formats"], {"spring-boot": 6, "wildfly-jboss": 8, "json": 1})
        self.assertEqual(report["diagnostics"]["message_codes"][0]["code"], "IJ000453")
        self.assertEqual(report["diagnostics"]["message_codes"][0]["count"], 3)


if __name__ == "__main__":
    unittest.main()
