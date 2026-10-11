"""Unit tests for SentinelLog Mini command-line interface."""

import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from sentinellog.cli import main


class TestCLI(unittest.TestCase):
    """Test CLI arguments, error handling, exit codes, and outputs."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.dir_path = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_missing_file_handling(self):
        fake_path = str(self.dir_path / "non_existent_file.log")
        with patch("sys.stderr", new_callable=io.StringIO) as mock_stderr:
            code = main([fake_path])
            self.assertEqual(code, 1)
            self.assertIn("Log file not found", mock_stderr.getvalue())

    def test_directory_argument_handling(self):
        with patch("sys.stderr", new_callable=io.StringIO) as mock_stderr:
            code = main([str(self.dir_path)])
            self.assertEqual(code, 1)
            self.assertIn("Target path is a directory", mock_stderr.getvalue())

    def test_invalid_threshold_negative(self):
        dummy_file = self.dir_path / "test.log"
        dummy_file.write_text("")
        with patch("sys.stderr", new_callable=io.StringIO):
            code = main([str(dummy_file), "--fail-user-threshold", "-5"])
            self.assertEqual(code, 2)

    def test_invalid_threshold_zero(self):
        dummy_file = self.dir_path / "test.log"
        dummy_file.write_text("")
        with patch("sys.stderr", new_callable=io.StringIO):
            code = main([str(dummy_file), "--fail-ip-threshold", "0"])
            self.assertEqual(code, 2)

    def test_invalid_threshold_non_integer(self):
        dummy_file = self.dir_path / "test.log"
        dummy_file.write_text("")
        with patch("sys.stderr", new_callable=io.StringIO):
            code = main([str(dummy_file), "--burst-threshold", "abc"])
            self.assertEqual(code, 2)

    def test_empty_file_execution(self):
        empty_file = self.dir_path / "empty.log"
        empty_file.write_text("")
        with patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
            code = main([str(empty_file)])
            self.assertEqual(code, 0)
            self.assertIn("Total Lines Read      : 0", mock_stdout.getvalue())
            self.assertIn("No suspicious authentication anomalies", mock_stdout.getvalue())

    def test_normal_log_clean_exit(self):
        log_file = self.dir_path / "normal.log"
        log_file.write_text(
            "2026-10-11T08:00:00Z [SUCCESS] user=alice ip=192.0.2.10\n"
            "2026-10-11T08:01:00Z [SUCCESS] user=bob ip=192.0.2.20\n"
        )
        with patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
            code = main([str(log_file)])
            self.assertEqual(code, 0)
            self.assertIn("CLEAN", mock_stdout.getvalue())

    def test_threat_detected_exit_codes(self):
        log_file = self.dir_path / "attack.log"
        lines = [
            f"2026-10-11T08:00:0{i}Z [FAILURE] user=root ip=192.0.2.100\n"
            for i in range(1, 6)
        ]
        log_file.write_text("".join(lines))

        # Default: returns 1 when alerts are detected
        code = main([str(log_file), "--no-color"])
        self.assertEqual(code, 1)

        # With --exit-zero: returns 0 even when alerts are detected
        code_zero = main([str(log_file), "--exit-zero", "--no-color"])
        self.assertEqual(code_zero, 0)

    def test_json_stdout_flag(self):
        log_file = self.dir_path / "attack.log"
        lines = [
            f"2026-10-11T08:00:0{i}Z [FAILURE] user=admin ip=192.0.2.100\n"
            for i in range(1, 6)
        ]
        log_file.write_text("".join(lines))

        with patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
            code = main([str(log_file), "--json", "--exit-zero"])
            self.assertEqual(code, 0)
            output = mock_stdout.getvalue()
            parsed = json.loads(output)
            self.assertIn("summary", parsed)
            self.assertIn("alerts", parsed)
            self.assertEqual(parsed["summary"]["failures"], 5)
            self.assertGreater(len(parsed["alerts"]), 0)

    def test_json_out_file_export(self):
        log_file = self.dir_path / "test.log"
        log_file.write_text("2026-10-11T08:00:00Z [SUCCESS] user=alice ip=192.0.2.10\n")
        out_json = self.dir_path / "sub" / "report.json"

        code = main([str(log_file), "--json-out", str(out_json)])
        self.assertEqual(code, 0)
        self.assertTrue(out_json.exists())

        with open(out_json, "r", encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(data["summary"]["valid_events"], 1)

    def test_stdin_reading(self):
        sample_input = "2026-10-11T08:00:00Z [SUCCESS] user=alice ip=192.0.2.10\n"
        with patch("sys.stdin", io.StringIO(sample_input)):
            with patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
                code = main(["-", "--no-color"])
                self.assertEqual(code, 0)
                self.assertIn("Valid Auth Events     : 1", mock_stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
