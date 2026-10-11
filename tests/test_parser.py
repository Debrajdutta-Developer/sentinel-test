"""Unit tests for SentinelLog Mini log parser and utils."""

from datetime import datetime, timezone
import unittest

from sentinellog.models import AuthStatus
from sentinellog.parser import LogParser
from sentinellog.utils import parse_timestamp, sanitize_string, validate_ip


class TestUtils(unittest.TestCase):
    """Test utility validation, time parsing, and sanitization."""

    def test_validate_ip(self):
        self.assertEqual(validate_ip("192.0.2.1"), "192.0.2.1")
        self.assertEqual(validate_ip("2001:db8::1"), "2001:db8::1")
        self.assertIsNone(validate_ip("999.999.999.999"))
        self.assertIsNone(validate_ip("not-an-ip"))
        self.assertIsNone(validate_ip(""))
        self.assertIsNone(validate_ip("192.0.2.1/24"))  # Subnet, not single host IP

    def test_sanitize_string(self):
        self.assertEqual(sanitize_string("alice"), "alice")
        self.assertEqual(sanitize_string("  bob \t\n"), "bob")
        # Control character injection
        self.assertEqual(sanitize_string("root\x1b[31m"), "root[31m")
        # Empty
        self.assertEqual(sanitize_string(""), "")

    def test_parse_timestamp_iso(self):
        dt = parse_timestamp("2026-10-11T08:00:00Z")
        self.assertIsNotNone(dt)
        self.assertEqual(dt.year, 2026)
        self.assertEqual(dt.month, 10)
        self.assertEqual(dt.hour, 8)

        dt2 = parse_timestamp("2026-10-11 08:30:15")
        self.assertIsNotNone(dt2)
        self.assertEqual(dt2.minute, 30)

    def test_parse_timestamp_syslog(self):
        dt = parse_timestamp("Oct 11 08:15:20", default_year=2026)
        self.assertIsNotNone(dt)
        self.assertEqual(dt.year, 2026)
        self.assertEqual(dt.month, 10)
        self.assertEqual(dt.day, 11)
        self.assertEqual(dt.hour, 8)
        self.assertEqual(dt.minute, 15)

    def test_parse_timestamp_invalid(self):
        self.assertIsNone(parse_timestamp("not-a-timestamp"))
        self.assertIsNone(parse_timestamp(""))


class TestLogParser(unittest.TestCase):
    """Test parser for standard KV, syslog, JSON, and malformed lines."""

    def setUp(self):
        self.parser = LogParser(default_year=2026)

    def test_parse_standard_kv(self):
        line = "2026-10-11T08:00:10Z [SUCCESS] user=alice ip=192.0.2.15 service=sshd"
        event, err = self.parser.parse_line(line, 1)
        self.assertIsNone(err)
        self.assertIsNotNone(event)
        self.assertEqual(event.user, "alice")
        self.assertEqual(event.ip, "192.0.2.15")
        self.assertEqual(event.status, AuthStatus.SUCCESS)
        self.assertEqual(event.service, "sshd")

    def test_parse_standard_kv_failure(self):
        line = "2026-10-11T08:00:10Z [FAILURE] user=root ip=192.0.2.100 service=sshd reason=\"bad password\""
        event, err = self.parser.parse_line(line, 2)
        self.assertIsNone(err)
        self.assertIsNotNone(event)
        self.assertEqual(event.user, "root")
        self.assertEqual(event.ip, "192.0.2.100")
        self.assertEqual(event.status, AuthStatus.FAILURE)

    def test_parse_syslog_accepted(self):
        line = "Oct 11 08:01:05 bastion sshd[1041]: Accepted publickey for alice from 192.0.2.15 port 49152 ssh2"
        event, err = self.parser.parse_line(line, 3)
        self.assertIsNone(err)
        self.assertIsNotNone(event)
        self.assertEqual(event.user, "alice")
        self.assertEqual(event.ip, "192.0.2.15")
        self.assertEqual(event.status, AuthStatus.SUCCESS)

    def test_parse_syslog_failed(self):
        line = "Oct 11 08:03:00 bastion sshd[1043]: Failed password for root from 198.51.100.99 port 51100 ssh2"
        event, err = self.parser.parse_line(line, 4)
        self.assertIsNone(err)
        self.assertIsNotNone(event)
        self.assertEqual(event.user, "root")
        self.assertEqual(event.ip, "198.51.100.99")
        self.assertEqual(event.status, AuthStatus.FAILURE)

    def test_parse_syslog_invalid_user(self):
        line = "Oct 11 08:04:00 bastion sshd[1049]: Failed password for invalid user admin from 203.0.113.88 port 52001 ssh2"
        event, err = self.parser.parse_line(line, 5)
        self.assertIsNone(err)
        self.assertIsNotNone(event)
        self.assertEqual(event.user, "admin")
        self.assertEqual(event.ip, "203.0.113.88")
        self.assertEqual(event.status, AuthStatus.FAILURE)

    def test_parse_json_lines(self):
        line = '{"timestamp": "2026-10-11T12:00:01Z", "status": "SUCCESS", "user": "alice", "ip": "192.0.2.10", "service": "web"}'
        event, err = self.parser.parse_line(line, 6)
        self.assertIsNone(err)
        self.assertIsNotNone(event)
        self.assertEqual(event.user, "alice")
        self.assertEqual(event.ip, "192.0.2.10")
        self.assertEqual(event.status, AuthStatus.SUCCESS)

    def test_parse_empty_line(self):
        event, err = self.parser.parse_line("   \n", 7)
        self.assertIsNone(event)
        self.assertIsNone(err)

    def test_parse_malformed_lines(self):
        # Missing IP
        line = "2026-10-11T08:00:00Z [FAILURE] user=root"
        event, err = self.parser.parse_line(line, 8)
        self.assertIsNone(event)
        self.assertIsNotNone(err)
        self.assertEqual(err.line_number, 8)

        # Corrupted JSON
        line_json = '{"timestamp": "2026-10-11T08:00:00Z", broken_json'
        event, err = self.parser.parse_line(line_json, 9)
        self.assertIsNone(event)
        self.assertIsNotNone(err)

        # Invalid IP in JSON
        line_bad_ip = '{"timestamp": "2026-10-11T08:00:00Z", "status": "SUCCESS", "user": "test", "ip": "999.999.999.999"}'
        event, err = self.parser.parse_line(line_bad_ip, 10)
        self.assertIsNone(event)
        self.assertIsNotNone(err)

        # Random garbage text
        line_garbage = "UNPARSEABLE_GARBAGE_RANDOM_TEXT"
        event, err = self.parser.parse_line(line_garbage, 11)
        self.assertIsNone(event)
        self.assertIsNotNone(err)

    def test_empty_files_handling(self):
        events, errors = self.parser.parse_lines([])
        self.assertEqual(len(events), 0)
        self.assertEqual(len(errors), 0)

        events2, errors2 = self.parser.parse_lines(["\n", "   \n", "\r\n"])
        self.assertEqual(len(events2), 0)
        self.assertEqual(len(errors2), 0)


if __name__ == "__main__":
    unittest.main()
