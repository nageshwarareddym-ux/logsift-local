import csv
import io
import json
import unittest
from pathlib import Path

from logsift.core import MAX_BYTES, analyze, csv_report, fingerprint, parse_time, redact


class AnalyzerTests(unittest.TestCase):
    def test_demo_summary(self):
        report = analyze(Path("examples/sample.log").read_text(encoding="utf-8"))
        self.assertEqual(report["summary"]["entries"], 30)
        self.assertEqual(report["summary"]["input_lines"], 32)
        self.assertEqual(report["summary"]["counts"]["ERROR"], 7)
        self.assertEqual(report["summary"]["counts"]["WARN"], 6)
        self.assertEqual(report["summary"]["issue_groups"], 4)
        self.assertEqual(report["issues"][0]["count"], 5)
        self.assertEqual(sum(b["ERROR"] for b in report["timeline"]["buckets"]), 7)
        self.assertNotIn("demo-not-a-real-secret", json.dumps(report))
        self.assertNotIn("demo@example.invalid", json.dumps(report))

    def test_mixed_formats(self):
        raw = '\n'.join([
            '2026-12-30 10:20:30,123 [WARN] [api] slow request',
            '{"time":"2026-12-30T15:51:30+05:30","severity":"critical","logger":"db","msg":"down"}',
            '192.0.2.55 - - [30/Dec/2026:10:20:30 +0000] "GET /health HTTP/1.1" 503 123',
            'unstructured log message',
            'DEBUG: cache refreshed',
        ])
        report = analyze(raw)
        self.assertEqual([e["level"] for e in report["entries"]], ["WARN","FATAL","ERROR","UNKNOWN","DEBUG"])
        self.assertEqual(report["entries"][0]["source"], "api")
        self.assertEqual(report["entries"][1]["timestamp"], "2026-12-30T10:21:30.000Z")
        self.assertEqual(report["entries"][2]["source"], "http:503")

    def test_json_nested_masking(self):
        line = json.dumps({"level":"error","message":"email=user@example.invalid", "meta":{"api_key":"not-a-key","headers":{"Authorization":"Bearer abc123","Cookie":"a=1; b=2"}}})
        report = analyze(line)
        serialized = json.dumps(report)
        for secret in ("user@example.invalid", "not-a-key", "abc123", "a=1; b=2"):
            self.assertNotIn(secret, serialized)
        self.assertIn("[REDACTED]", serialized)

    def test_plain_redaction(self):
        output = redact('password="hello there" api_key=123456 Authorization: Bearer fake-abc ip=192.0.2.22 token=abc123')
        for secret in ("hello there", "123456", "fake-abc", "192.0.2.22", "abc123"):
            self.assertNotIn(secret, output)

    def test_no_redaction_switch(self):
        self.assertIn("abc123", json.dumps(analyze("INFO token=abc123", should_redact=False)))
        self.assertFalse(analyze("INFO hello", should_redact=False)["redacted"])

    def test_grouping_preserves_severity_source(self):
        report = analyze("ERROR [one] request 12 failed\nERROR [one] request 13 failed\nWARN [one] request 14 failed\nERROR [two] request 15 failed")
        self.assertEqual([g["count"] for g in report["issues"]], [2,1,1])
        self.assertEqual(report["entries"][0]["group_id"],report["entries"][1]["group_id"])
        self.assertNotEqual(report["entries"][1]["group_id"],report["entries"][2]["group_id"])

    def test_group_dynamic_ids(self):
        self.assertEqual(fingerprint("Request 123 (8d003027-101e-4ef8-8e41-7a049ca65f28)"), fingerprint("Request 456 (2d003027-101e-4ef8-8e41-7a049ca65f29)"))

    def test_traceback(self):
        report = analyze("ERROR [app] crash\nTraceback (most recent call last):\n  File \"app.py\", line 3, in run\nValueError: bad\nINFO [app] recovered")
        self.assertEqual(report["summary"]["entries"],2)
        self.assertEqual(report["entries"][1]["line"],5)
        self.assertIn("ValueError",report["entries"][0]["detail"])

    def test_empty_and_invalid_json(self):
        self.assertEqual(analyze("\n  \n")["summary"]["entries"],0)
        result=analyze("{ invalid JSON }")
        self.assertEqual(result["entries"][0]["level"],"UNKNOWN")
        self.assertEqual(result["timeline"]["buckets"],[])

    def test_timestamp_variants(self):
        self.assertEqual(parse_time("2026-12-30T00:00:00"),"2026-12-30T00:00:00.000Z")
        self.assertEqual(parse_time(0),"1970-01-01T00:00:00.000Z")
        self.assertEqual(parse_time(1672531200000),"2023-01-01T00:00:00.000Z")
        self.assertIsNone(parse_time("bad timestamp"))

    def test_long_timeline_bounded(self):
        report=analyze("2000-01-01T00:00:00Z INFO old\n2026-12-30T00:00:00Z ERROR new")
        self.assertLessEqual(len(report["timeline"]["buckets"]),50)

    def test_limits(self):
        with self.assertRaisesRegex(ValueError, "10 MiB"):
            analyze("x"*(MAX_BYTES+1))
        with self.assertRaisesRegex(ValueError, "100,000"):
            analyze("x\n"*100001)
        with self.assertRaisesRegex(ValueError, "32,768"):
            analyze("x"*32769)

    def test_csv_formula_neutralization(self):
        output=csv_report([{"line":1,"message":"  =HYPERLINK(\"example\")","source":"+1"}])
        row=next(csv.DictReader(io.StringIO(output)))
        self.assertTrue(row["message"].startswith("'"))
        self.assertTrue(row["source"].startswith("'"))

    def test_unparseable_lines_retained(self):
        report=analyze("bare message\n2026-12-30T00:00:00Z custom data")
        self.assertEqual(report["summary"]["counts"]["UNKNOWN"],2)
        self.assertEqual(report["entries"][1]["message"],"custom data")


if __name__ == "__main__":
    unittest.main()
