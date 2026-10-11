"""Report generator for SentinelLog Mini.

Provides:
1. Human-readable, colored or plain-text terminal summary.
2. Structured JSON report for SIEM ingestion or automated pipelines.
"""

from collections import Counter
import json
from typing import Optional

from sentinellog.models import AlertSeverity, AnalysisReport
from sentinellog.utils import Colors


class Reporter:
    """Generates formatted reports in terminal text or JSON."""

    def __init__(self, color_enabled: bool = True):
        self.colors = Colors(enabled=color_enabled)

    def generate_terminal_summary(self, report: AnalysisReport) -> str:
        """Create a readable, professional terminal report."""
        c = self.colors
        lines = []

        # Header banner
        border = "=" * 70
        sub_border = "-" * 70
        lines.append(c.cyan(border))
        lines.append(c.bold(f"  {report.tool_name} v{report.version} - Authentication Security Analysis"))
        lines.append(c.cyan(border))

        # Metadata
        lines.append(f"  Log Source      : {report.log_source}")
        lines.append(f"  Generated At    : {report.generated_at.strftime('%Y-%m-%d %H:%M:%S UTC')}")
        if report.time_start and report.time_end:
            duration = (report.time_end - report.time_start).total_seconds()
            dur_str = f"{duration:.0f}s" if duration < 3600 else f"{duration / 3600:.1f}h"
            lines.append(f"  Log Time Span   : {report.time_start.strftime('%Y-%m-%d %H:%M:%S')} -> {report.time_end.strftime('%Y-%m-%d %H:%M:%S')} ({dur_str})")
        else:
            lines.append("  Log Time Span   : N/A (no valid events)")

        lines.append("")
        lines.append(c.bold("  [1] EXECUTION & TRAFFIC METRICS"))
        lines.append(c.dim(sub_border))
        lines.append(f"  Total Lines Read      : {report.total_lines:,}")
        lines.append(f"  Valid Auth Events     : {report.valid_events_count:,}")
        if report.malformed_lines_count > 0:
            lines.append(c.yellow(f"  Malformed Lines       : {report.malformed_lines_count:,} (see warnings below)"))
        else:
            lines.append(f"  Malformed Lines       : 0")

        fail_pct = (report.failure_count / max(1, report.valid_events_count)) * 100
        lines.append(f"  Successful Logins     : {c.green(str(report.success_count))}")
        fail_display = f"{report.failure_count} ({fail_pct:.1f}%)"
        if report.failure_count > 0:
            lines.append(f"  Failed Logins         : {c.red(fail_display)}")
        else:
            lines.append(f"  Failed Logins         : {fail_display}")
        lines.append(f"  Unique Usernames      : {report.unique_users_count:,}")
        lines.append(f"  Unique IP Addresses   : {report.unique_ips_count:,}")

        # Alert Summary
        crit_count = sum(1 for a in report.alerts if a.severity == AlertSeverity.CRITICAL)
        high_count = sum(1 for a in report.alerts if a.severity == AlertSeverity.HIGH)
        med_count = sum(1 for a in report.alerts if a.severity == AlertSeverity.MEDIUM)
        low_count = sum(1 for a in report.alerts if a.severity == AlertSeverity.LOW)
        total_alerts = len(report.alerts)

        lines.append("")
        lines.append(c.bold("  [2] THREAT DETECTION OVERVIEW"))
        lines.append(c.dim(sub_border))
        if total_alerts == 0:
            lines.append(c.green("  [OK] No suspicious authentication anomalies exceeded configured thresholds."))
        else:
            alert_summary_parts = []
            if crit_count > 0:
                alert_summary_parts.append(c.red(f"{crit_count} CRITICAL"))
            if high_count > 0:
                alert_summary_parts.append(c.yellow(f"{high_count} HIGH"))
            if med_count > 0:
                alert_summary_parts.append(c.blue(f"{med_count} MEDIUM"))
            if low_count > 0:
                alert_summary_parts.append(f"{low_count} LOW")
            lines.append(f"  Total Security Alerts : {c.bold(str(total_alerts))} ({', '.join(alert_summary_parts)})")

        # Detailed Alerts
        if total_alerts > 0:
            lines.append("")
            lines.append(c.bold("  [3] DETAILED SECURITY FINDINGS"))
            lines.append(c.dim(sub_border))

            for idx, alert in enumerate(report.alerts, start=1):
                sev_badge = self._format_severity_badge(alert.severity)
                lines.append(f"  {idx}. {sev_badge} {c.bold(alert.title)}")
                lines.append(f"     Category  : {alert.category.value}")
                lines.append(f"     Details   : {alert.description}")
                if alert.source_ip:
                    lines.append(f"     Source IP : {alert.source_ip}")
                if alert.target_user:
                    lines.append(f"     Target    : {alert.target_user}")
                if alert.time_start and alert.time_end:
                    lines.append(f"     Window    : {alert.time_start.strftime('%H:%M:%S')} -> {alert.time_end.strftime('%H:%M:%S')}")
                if alert.mitigation:
                    lines.append(f"     Action    : {c.cyan(alert.mitigation)}")
                lines.append("")

        # Malformed Lines Breakdown (if any)
        if report.malformed_errors:
            lines.append(c.bold("  [4] PARSING DIAGNOSTICS & ANOMALIES"))
            lines.append(c.dim(sub_border))
            lines.append(c.yellow(f"  Encountered {len(report.malformed_errors)} line(s) that could not be parsed:"))
            for err in report.malformed_errors[:5]:
                trunc_raw = err.raw_line[:60] + "..." if len(err.raw_line) > 60 else err.raw_line
                lines.append(f"    Line {err.line_number}: {err.reason} -> '{trunc_raw}'")
            if len(report.malformed_errors) > 5:
                lines.append(f"    ... and {len(report.malformed_errors) - 5} more malformed lines.")
            lines.append("")

        # Footer
        lines.append(c.cyan(border))
        if total_alerts > 0:
            lines.append(c.yellow(f"  Defensive Status: THREATS DETECTED ({total_alerts} alert(s) require review)"))
        else:
            lines.append(c.green("  Defensive Status: CLEAN (No active alerts)"))
        lines.append(c.cyan(border))

        return "\n".join(lines)

    def generate_json_report(self, report: AnalysisReport, indent: int = 2) -> str:
        """Create a complete JSON representation of the analysis report."""
        return json.dumps(report.to_dict(), indent=indent)

    def _format_severity_badge(self, sev: AlertSeverity) -> str:
        c = self.colors
        if sev == AlertSeverity.CRITICAL:
            return c.red("[CRITICAL]")
        if sev == AlertSeverity.HIGH:
            return c.yellow("[HIGH]")
        if sev == AlertSeverity.MEDIUM:
            return c.blue("[MEDIUM]")
        return c.dim("[LOW]")
