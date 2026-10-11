"""Unit tests for SentinelLog Mini detection engine and threshold boundaries."""

from datetime import datetime, timedelta, timezone
import unittest

from sentinellog.detector import DetectionEngine
from sentinellog.models import (
    AlertCategory,
    AlertSeverity,
    AuthStatus,
    DetectionConfig,
    LogEvent,
)


def make_event(
    dt_str: str,
    status: AuthStatus,
    user: str,
    ip: str,
    service: str = "sshd",
    line_num: int = 1,
) -> LogEvent:
    dt = datetime.fromisoformat(dt_str.replace("Z", "+00:00"))
    return LogEvent(
        timestamp=dt,
        status=status,
        user=user,
        ip=ip,
        service=service,
        line_number=line_num,
    )


class TestDetector(unittest.TestCase):
    """Test detection logic and boundary conditions."""

    def setUp(self):
        self.config = DetectionConfig(
            fail_user_threshold=5,
            fail_ip_threshold=5,
            burst_threshold=10,
            burst_window_seconds=60,
            spray_threshold=3,
        )
        self.engine = DetectionEngine(self.config)

    def test_normal_logins_produce_no_alerts(self):
        events = [
            make_event("2026-10-11T08:00:00Z", AuthStatus.SUCCESS, "alice", "192.0.2.10"),
            make_event("2026-10-11T08:05:00Z", AuthStatus.SUCCESS, "bob", "192.0.2.20"),
            make_event("2026-10-11T08:10:00Z", AuthStatus.FAILURE, "charlie", "192.0.2.30"),
            make_event("2026-10-11T08:10:30Z", AuthStatus.SUCCESS, "charlie", "192.0.2.30"),
        ]
        alerts = self.engine.analyze(events)
        self.assertEqual(len(alerts), 0)

    def test_user_failure_threshold_boundary(self):
        # Boundary: threshold is 5
        # 4 failures should NOT trigger an alert
        events_4 = [
            make_event(f"2026-10-11T08:00:0{i}Z", AuthStatus.FAILURE, "dev", "192.0.2.10", line_num=i)
            for i in range(1, 5)
        ]
        alerts_4 = self.engine.analyze(events_4)
        user_alerts_4 = [a for a in alerts_4 if a.category == AlertCategory.USER_BRUTE_FORCE]
        self.assertEqual(len(user_alerts_4), 0)

        # 5 failures SHOULD trigger an alert
        events_5 = [
            make_event(f"2026-10-11T08:00:0{i}Z", AuthStatus.FAILURE, "dev", "192.0.2.10", line_num=i)
            for i in range(1, 6)
        ]
        alerts_5 = self.engine.analyze(events_5)
        user_alerts_5 = [a for a in alerts_5 if a.category == AlertCategory.USER_BRUTE_FORCE]
        self.assertEqual(len(user_alerts_5), 1)
        self.assertEqual(user_alerts_5[0].target_user, "dev")
        self.assertEqual(user_alerts_5[0].count, 5)

    def test_ip_failure_threshold_boundary(self):
        # Boundary: threshold is 5
        # 4 failures from IP
        events_4 = [
            make_event(f"2026-10-11T08:00:0{i}Z", AuthStatus.FAILURE, f"user{i}", "198.51.100.99", line_num=i)
            for i in range(1, 5)
        ]
        alerts_4 = self.engine.analyze(events_4)
        ip_alerts_4 = [a for a in alerts_4 if a.category == AlertCategory.IP_BRUTE_FORCE]
        self.assertEqual(len(ip_alerts_4), 0)

        # 5 failures from IP
        events_5 = [
            make_event(f"2026-10-11T08:00:0{i}Z", AuthStatus.FAILURE, f"user{i}", "198.51.100.99", line_num=i)
            for i in range(1, 6)
        ]
        alerts_5 = self.engine.analyze(events_5)
        ip_alerts_5 = [a for a in alerts_5 if a.category == AlertCategory.IP_BRUTE_FORCE]
        self.assertEqual(len(ip_alerts_5), 1)
        self.assertEqual(ip_alerts_5[0].source_ip, "198.51.100.99")
        self.assertEqual(ip_alerts_5[0].count, 5)

    def test_ip_compromise_escalation(self):
        # 5 failures followed by a SUCCESS from the same IP should escalate to CRITICAL
        events = [
            make_event(f"2026-10-11T08:00:0{i}Z", AuthStatus.FAILURE, "admin", "192.0.2.150")
            for i in range(1, 6)
        ]
        events.append(make_event("2026-10-11T08:00:10Z", AuthStatus.SUCCESS, "admin", "192.0.2.150"))

        alerts = self.engine.analyze(events)
        ip_alerts = [a for a in alerts if a.category == AlertCategory.IP_BRUTE_FORCE]
        self.assertEqual(len(ip_alerts), 1)
        self.assertEqual(ip_alerts[0].severity, AlertSeverity.CRITICAL)
        self.assertIn("Compromise Risk", ip_alerts[0].title)

    def test_password_spraying_detection(self):
        # spray_threshold = 3. Single IP fails against 3 distinct users
        events = [
            make_event("2026-10-11T08:00:01Z", AuthStatus.FAILURE, "user1", "203.0.113.50"),
            make_event("2026-10-11T08:00:02Z", AuthStatus.FAILURE, "user2", "203.0.113.50"),
            make_event("2026-10-11T08:00:03Z", AuthStatus.FAILURE, "user3", "203.0.113.50"),
        ]
        alerts = self.engine.analyze(events)
        spray_alerts = [a for a in alerts if a.category == AlertCategory.PASSWORD_SPRAY]
        self.assertEqual(len(spray_alerts), 1)
        self.assertEqual(spray_alerts[0].source_ip, "203.0.113.50")
        self.assertEqual(spray_alerts[0].count, 3)

    def test_burst_detection_boundary(self):
        # burst_threshold = 10 within 60s
        # 9 events within 20s -> NO burst alert
        events_9 = [
            make_event(f"2026-10-11T08:00:{i:02d}Z", AuthStatus.FAILURE, "admin", "192.0.2.1")
            for i in range(9)
        ]
        alerts_9 = self.engine.analyze(events_9)
        burst_alerts_9 = [a for a in alerts_9 if a.category == AlertCategory.AUTH_BURST]
        self.assertEqual(len(burst_alerts_9), 0)

        # 10 events within 20s -> YES burst alert
        events_10 = [
            make_event(f"2026-10-11T08:00:{i:02d}Z", AuthStatus.FAILURE, "admin", "192.0.2.1")
            for i in range(10)
        ]
        alerts_10 = self.engine.analyze(events_10)
        burst_alerts_10 = [a for a in alerts_10 if a.category == AlertCategory.AUTH_BURST]
        self.assertEqual(len(burst_alerts_10), 1)
        self.assertEqual(burst_alerts_10[0].count, 10)

    def test_burst_outside_window(self):
        # 10 events spread out over 200 seconds (outside 60s window) -> NO burst alert
        base_time = datetime(2026, 10, 11, 8, 0, 0, tzinfo=timezone.utc)
        events = []
        for i in range(10):
            t = base_time + timedelta(seconds=i * 20)
            events.append(
                LogEvent(
                    timestamp=t,
                    status=AuthStatus.FAILURE,
                    user="admin",
                    ip="192.0.2.1",
                )
            )
        alerts = self.engine.analyze(events)
        burst_alerts = [a for a in alerts if a.category == AlertCategory.AUTH_BURST]
        self.assertEqual(len(burst_alerts), 0)

    def test_empty_events(self):
        alerts = self.engine.analyze([])
        self.assertEqual(len(alerts), 0)


if __name__ == "__main__":
    unittest.main()
