"""Unit tests for SentinelLog Mini report generator."""

from datetime import datetime, timezone
import json
import unittest

from sentinellog.models import (
    Alert,
    AlertCategory,
    AlertSeverity,
    AnalysisReport,
    DetectionConfig,
    ParseError,
)
from sentinellog.reporter import Reporter


class TestReporter(unittest.TestCase):
    """Test terminal formatting and JSON report generation."""

    def setUp(self):
        self.reporter_color = Reporter(color_enabled=True)
        self.reporter_no_color = Reporter(color_enabled=False)

        self.sample_report = AnalysisReport(
            tool_name="SentinelLog Mini",
            version="1.0.0",
            generated_at=datetime(2026, 10, 11, 8, 30, 0, tzinfo=timezone.utc),
            log_source="test.log",
            total_lines=10,
            valid_events_count=8,
            malformed_lines_count=2,
            success_count=3,
            failure_count=5,
            unique_users_count=2,
            unique_ips_count=2,
            time_start=datetime(2026, 10, 11, 8, 0, 0, tzinfo=timezone.utc),
            time_end=datetime(2026, 10, 11, 8, 5, 0, tzinfo=timezone.utc),
            alerts=[
                Alert(
                    category=AlertCategory.IP_BRUTE_FORCE,
                    severity=AlertSeverity.HIGH,
                    title="Persistent Brute Force from IP 192.0.2.100 (5 failures)",
                    description="IP address 192.0.2.100 generated 5 failed authentication attempts.",
                    count=5,
                    threshold=5,
                    source_ip="192.0.2.100",
                    target_user="root",
                    time_start=datetime(2026, 10, 11, 8, 0, 0, tzinfo=timezone.utc),
                    time_end=datetime(2026, 10, 11, 8, 5, 0, tzinfo=timezone.utc),
                    mitigation="Block IP 192.0.2.100 on firewall.",
                )
            ],
            malformed_errors=[
                ParseError(line_number=4, raw_line="BAD_LINE", reason="Unrecognized format")
            ],
            config=DetectionConfig(),
        )

    def test_generate_terminal_summary(self):
        text = self.reporter_no_color.generate_terminal_summary(self.sample_report)
        self.assertIn("SentinelLog Mini v1.0.0", text)
        self.assertIn("Total Lines Read      : 10", text)
        self.assertIn("Valid Auth Events     : 8", text)
        self.assertIn("Malformed Lines       : 2", text)
        self.assertIn("Persistent Brute Force", text)
        self.assertIn("Block IP 192.0.2.100", text)
        self.assertIn("THREATS DETECTED", text)

    def test_generate_json_report(self):
        json_str = self.reporter_no_color.generate_json_report(self.sample_report)
        data = json.loads(json_str)
        self.assertEqual(data["tool"]["name"], "SentinelLog Mini")
        self.assertEqual(data["summary"]["total_lines"], 10)
        self.assertEqual(len(data["alerts"]), 1)
        self.assertEqual(data["alerts"][0]["category"], "IP_BRUTE_FORCE")
        self.assertEqual(len(data["malformed_errors"]), 1)


if __name__ == "__main__":
    unittest.main()
