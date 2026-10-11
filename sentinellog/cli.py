"""Command-line interface for SentinelLog Mini."""

import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import sys
from typing import List, Optional

from sentinellog import __tool_name__, __version__
from sentinellog.detector import DetectionEngine
from sentinellog.models import AnalysisReport, DetectionConfig
from sentinellog.parser import LogParser
from sentinellog.reporter import Reporter


def positive_int(val: str) -> int:
    """Validate positive integer command-line arguments."""
    try:
        ival = int(val)
        if ival <= 0:
            raise argparse.ArgumentTypeError(f"Value must be a positive integer (> 0), got: {val}")
        return ival
    except ValueError:
        raise argparse.ArgumentTypeError(f"Expected integer, got: {val}")


def parse_args(args: Optional[List[str]] = None) -> argparse.Namespace:
    """Construct and parse command line arguments."""
    parser = argparse.ArgumentParser(
        prog="sentinellog-mini",
        description=(
            f"{__tool_name__} v{__version__} - Defensive cybersecurity CLI for analyzing "
            "authentication logs, detecting brute-force, password spraying, and burst anomalies."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Analyze a standard or syslog auth log file
  python3 sentinellog_mini.py samples/auth_sample_combined.log

  # Custom thresholds for rapid burst and IP brute-force detection
  python3 sentinellog_mini.py auth.log --fail-ip-threshold 3 --burst-threshold 5 --burst-window 30

  # Output machine-readable JSON to stdout
  python3 sentinellog_mini.py auth.log --json

  # Save JSON report to a file while displaying terminal summary
  python3 sentinellog_mini.py auth.log --json-out report.json

  # Read authentication logs from stdin
  cat auth.log | python3 sentinellog_mini.py -
        """,
    )

    parser.add_argument(
        "logfile",
        metavar="LOGFILE",
        help="Path to authentication log file to analyze, or '-' to read from standard input.",
    )

    # Threshold flags
    thresh_group = parser.add_argument_group("Detection Thresholds")
    thresh_group.add_argument(
        "--fail-user-threshold",
        type=positive_int,
        default=5,
        metavar="N",
        help="Number of failed logins targeting a specific username to trigger an alert (default: 5).",
    )
    thresh_group.add_argument(
        "--fail-ip-threshold",
        type=positive_int,
        default=5,
        metavar="N",
        help="Number of failed logins from a single IP address to trigger an alert (default: 5).",
    )
    thresh_group.add_argument(
        "--burst-threshold",
        type=positive_int,
        default=10,
        metavar="N",
        help="Number of authentication attempts in a time window to trigger burst alert (default: 10).",
    )
    thresh_group.add_argument(
        "--burst-window",
        type=positive_int,
        default=60,
        metavar="SECONDS",
        help="Sliding time window duration in seconds for burst detection (default: 60).",
    )
    thresh_group.add_argument(
        "--spray-threshold",
        type=positive_int,
        default=3,
        metavar="N",
        help="Number of distinct accounts targeted by a single IP to trigger password spray alert (default: 3).",
    )

    # Output options
    output_group = parser.add_argument_group("Output Options")
    output_group.add_argument(
        "--json",
        action="store_true",
        help="Output results in JSON format to stdout.",
    )
    output_group.add_argument(
        "--json-out",
        metavar="FILEPATH",
        help="Save full analysis report in JSON format to the specified file path.",
    )
    output_group.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors in terminal summary.",
    )
    output_group.add_argument(
        "--default-year",
        type=positive_int,
        metavar="YEAR",
        help="Default year to assume for syslog lines without year (default: current year).",
    )
    output_group.add_argument(
        "--exit-zero",
        action="store_true",
        help="Always exit with code 0 even when security alerts are detected (useful for non-blocking audits).",
    )

    parser.add_argument(
        "--version",
        "-v",
        action="version",
        version=f"{__tool_name__} {__version__}",
    )

    return parser.parse_args(args)


def main(cli_args: Optional[List[str]] = None) -> int:
    """CLI execution entrypoint."""
    try:
        args = parse_args(cli_args)
    except SystemExit as exc:
        return exc.code

    # Validate inputs
    log_path = args.logfile
    raw_lines: List[str] = []

    if log_path == "-":
        # Read from stdin
        try:
            raw_lines = sys.stdin.readlines()
        except KeyboardInterrupt:
            sys.stderr.write("\nOperation interrupted by user.\n")
            return 130
        except Exception as exc:
            sys.stderr.write(f"Error reading from standard input: {exc}\n")
            return 1
        log_source_name = "standard input (stdin)"
    else:
        p = Path(log_path)
        if not p.exists():
            sys.stderr.write(f"Error: Log file not found: '{log_path}'\n")
            return 1
        if p.is_dir():
            sys.stderr.write(f"Error: Target path is a directory, not a file: '{log_path}'\n")
            return 1
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                raw_lines = f.readlines()
        except PermissionError:
            sys.stderr.write(f"Error: Permission denied reading log file: '{log_path}'\n")
            return 1
        except Exception as exc:
            sys.stderr.write(f"Error reading log file '{log_path}': {exc}\n")
            return 1
        log_source_name = str(p.name)

    # Prepare configuration
    config = DetectionConfig(
        fail_user_threshold=args.fail_user_threshold,
        fail_ip_threshold=args.fail_ip_threshold,
        burst_threshold=args.burst_threshold,
        burst_window_seconds=args.burst_window,
        spray_threshold=args.spray_threshold,
    )

    # Parse log entries
    parser = LogParser(default_year=args.default_year)
    events, errors = parser.parse_lines(raw_lines)

    # Execute detection engine
    detector = DetectionEngine(config)
    alerts = detector.analyze(events)

    # Calculate summary metrics
    total_lines = len(raw_lines)
    valid_count = len(events)
    malformed_count = len(errors)
    success_count = sum(1 for e in events if e.status.value == "SUCCESS")
    failure_count = sum(1 for e in events if e.status.value == "FAILURE")
    unique_users = len({e.user for e in events})
    unique_ips = len({e.ip for e in events})
    t_start = events[0].timestamp if events else None
    t_end = events[-1].timestamp if events else None

    report = AnalysisReport(
        tool_name=__tool_name__,
        version=__version__,
        generated_at=datetime.now(timezone.utc),
        log_source=log_source_name,
        total_lines=total_lines,
        valid_events_count=valid_count,
        malformed_lines_count=malformed_count,
        success_count=success_count,
        failure_count=failure_count,
        unique_users_count=unique_users,
        unique_ips_count=unique_ips,
        time_start=t_start,
        time_end=t_end,
        alerts=alerts,
        malformed_errors=errors,
        config=config,
    )

    reporter = Reporter(color_enabled=not args.no_color)

    # Handle JSON file export if requested
    if args.json_out:
        out_p = Path(args.json_out)
        try:
            if out_p.parent and not out_p.parent.exists():
                out_p.parent.mkdir(parents=True, exist_ok=True)
            with open(out_p, "w", encoding="utf-8") as f:
                f.write(reporter.generate_json_report(report, indent=2))
                f.write("\n")
        except Exception as exc:
            sys.stderr.write(f"Error saving JSON report to '{args.json_out}': {exc}\n")
            return 1

    # Output to stdout
    if args.json:
        print(reporter.generate_json_report(report, indent=2))
    else:
        print(reporter.generate_terminal_summary(report))
        if args.json_out:
            print(f"  [+] JSON report successfully written to: {args.json_out}")

    # Exit code: 0 if no alerts (or --exit-zero), 1 if security alerts detected
    if len(alerts) > 0 and not args.exit_zero:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
