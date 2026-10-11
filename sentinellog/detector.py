"""Defensive security detection engines for SentinelLog Mini.

Detects:
1. Repeated failed logins targeting specific usernames.
2. Repeated failed logins originating from a single IP address.
3. Rapid authentication bursts within a configurable sliding time window.
4. Password spraying attacks (single IP targeting multiple distinct accounts).
"""

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Set, Tuple

from sentinellog.models import (
    Alert,
    AlertCategory,
    AlertSeverity,
    AuthStatus,
    DetectionConfig,
    LogEvent,
)


HIGH_VALUE_USERS = {
    "root", "admin", "administrator", "sysadmin", "sa", "master",
    "deploy", "operator", "postgres", "mysql", "oracle", "manager"
}


class DetectionEngine:
    """Executes defensive detection rules across parsed authentication events."""

    def __init__(self, config: DetectionConfig):
        self.config = config

    def analyze(self, events: List[LogEvent]) -> List[Alert]:
        """Analyze a chronologically sorted list of LogEvents and produce Alerts."""
        if not events:
            return []

        alerts: List[Alert] = []
        alerts.extend(self._detect_user_brute_force(events))
        alerts.extend(self._detect_ip_brute_force(events))
        alerts.extend(self._detect_password_spraying(events))
        alerts.extend(self._detect_auth_bursts(events))

        # Sort alerts: CRITICAL -> HIGH -> MEDIUM -> LOW, then chronological
        severity_order = {
            AlertSeverity.CRITICAL: 0,
            AlertSeverity.HIGH: 1,
            AlertSeverity.MEDIUM: 2,
            AlertSeverity.LOW: 3,
        }
        alerts.sort(key=lambda a: (severity_order.get(a.severity, 4), a.time_start or datetime.min))
        return alerts

    def _detect_user_brute_force(self, events: List[LogEvent]) -> List[Alert]:
        """Detect repeated failed logins targeting individual accounts."""
        user_failures: Dict[str, List[LogEvent]] = defaultdict(list)
        for ev in events:
            if ev.status == AuthStatus.FAILURE:
                user_failures[ev.user].append(ev)

        alerts: List[Alert] = []
        threshold = self.config.fail_user_threshold

        for user, fails in user_failures.items():
            count = len(fails)
            if count >= threshold:
                ips = sorted(list({f.ip for f in fails}))
                t_start = fails[0].timestamp
                t_end = fails[-1].timestamp
                is_privileged = user.lower() in HIGH_VALUE_USERS

                # Determine severity
                if count >= threshold * 3 or (is_privileged and count >= threshold * 2):
                    severity = AlertSeverity.CRITICAL
                elif is_privileged or count >= threshold * 2 or len(ips) > 1:
                    severity = AlertSeverity.HIGH
                else:
                    severity = AlertSeverity.MEDIUM

                is_distributed = len(ips) > 1
                attack_type = "Distributed Account Targeting" if is_distributed else "Targeted Account Brute Force"
                title = f"{attack_type} on user '{user}' ({count} failures)"
                desc = (
                    f"User '{user}' incurred {count} failed authentication attempts "
                    f"(threshold: {threshold}) between {t_start.isoformat()} and {t_end.isoformat()}. "
                    f"Attempts originated from {len(ips)} IP address(es): {', '.join(ips[:5])}"
                    f"{' (and others)' if len(ips) > 5 else ''}."
                )

                mitigation = (
                    f"Defensive Action: Inspect account '{user}'. If active, temporarily disable password "
                    f"authentication in favor of SSH public keys/FIDO2 MFA. Review whether account was "
                    f"subsequently accessed. Consider an IP block on repeat offenders."
                )

                evidence = [f.to_dict() for f in fails[:5]]

                alerts.append(
                    Alert(
                        category=AlertCategory.USER_BRUTE_FORCE,
                        severity=severity,
                        title=title,
                        description=desc,
                        count=count,
                        threshold=threshold,
                        target_user=user,
                        source_ip=ips[0] if len(ips) == 1 else None,
                        time_start=t_start,
                        time_end=t_end,
                        evidence=evidence,
                        mitigation=mitigation,
                    )
                )

        return alerts

    def _detect_ip_brute_force(self, events: List[LogEvent]) -> List[Alert]:
        """Detect repeated failed logins originating from single IP addresses."""
        ip_failures: Dict[str, List[LogEvent]] = defaultdict(list)
        ip_successes: Dict[str, List[LogEvent]] = defaultdict(list)

        for ev in events:
            if ev.status == AuthStatus.FAILURE:
                ip_failures[ev.ip].append(ev)
            elif ev.status == AuthStatus.SUCCESS:
                ip_successes[ev.ip].append(ev)

        alerts: List[Alert] = []
        threshold = self.config.fail_ip_threshold

        for ip, fails in ip_failures.items():
            count = len(fails)
            if count >= threshold:
                users = sorted(list({f.user for f in fails}))
                t_start = fails[0].timestamp
                t_end = fails[-1].timestamp
                has_subsequent_success = any(s.timestamp >= t_start for s in ip_successes.get(ip, []))

                if has_subsequent_success:
                    # Critical: IP had repeated failures AND a successful login! Possible breach!
                    severity = AlertSeverity.CRITICAL
                    title = f"High-Confidence Compromise Risk: IP {ip} logged in after {count} failures"
                    desc = (
                        f"IP address {ip} accumulated {count} failed attempts (threshold: {threshold}) "
                        f"and subsequently succeeded in authenticating! This strongly indicates a successful "
                        f"brute-force or credential guessing compromise."
                    )
                    mitigation = (
                        f"URGENT Incident Response: Immediately terminate active sessions from {ip}. "
                        f"Force credential resets on affected account(s): {', '.join(users)}. "
                        f"Block {ip} on perimeter firewall and inspect host activity for post-exploitation."
                    )
                elif count >= threshold * 3:
                    severity = AlertSeverity.CRITICAL
                    title = f"Aggressive Brute Force from IP {ip} ({count} failures)"
                    desc = (
                        f"IP address {ip} generated {count} failed authentication attempts "
                        f"(threshold: {threshold}) targeting {len(users)} username(s)."
                    )
                    mitigation = (
                        f"Defensive Action: Block IP {ip} at perimeter firewall / iptables / fail2ban. "
                        f"Verify rate limiting on authentication gateway."
                    )
                elif count >= threshold * 2:
                    severity = AlertSeverity.HIGH
                    title = f"Persistent Brute Force from IP {ip} ({count} failures)"
                    desc = (
                        f"IP address {ip} generated {count} failed authentication attempts "
                        f"(threshold: {threshold}) targeting: {', '.join(users[:5])}."
                    )
                    mitigation = f"Defensive Action: Rate-limit or temporarily shun IP {ip} via perimeter rules."
                else:
                    severity = AlertSeverity.MEDIUM
                    title = f"Repeated Login Failures from IP {ip} ({count} failures)"
                    desc = (
                        f"IP address {ip} generated {count} failed authentication attempts "
                        f"(threshold: {threshold}) targeting: {', '.join(users[:5])}."
                    )
                    mitigation = f"Defensive Action: Monitor IP {ip} for ongoing anomaly activity."

                evidence = [f.to_dict() for f in fails[:5]]

                alerts.append(
                    Alert(
                        category=AlertCategory.IP_BRUTE_FORCE,
                        severity=severity,
                        title=title,
                        description=desc,
                        count=count,
                        threshold=threshold,
                        source_ip=ip,
                        target_user=users[0] if len(users) == 1 else None,
                        time_start=t_start,
                        time_end=t_end,
                        evidence=evidence,
                        mitigation=mitigation,
                    )
                )

        return alerts

    def _detect_password_spraying(self, events: List[LogEvent]) -> List[Alert]:
        """Detect password spraying: a single IP attempting logins against many distinct usernames."""
        ip_user_map: Dict[str, Set[str]] = defaultdict(set)
        ip_fails: Dict[str, List[LogEvent]] = defaultdict(list)

        for ev in events:
            if ev.status == AuthStatus.FAILURE:
                ip_user_map[ev.ip].add(ev.user)
                ip_fails[ev.ip].append(ev)

        alerts: List[Alert] = []
        spray_thresh = self.config.spray_threshold

        for ip, users in ip_user_map.items():
            user_count = len(users)
            if user_count >= spray_thresh:
                fails = ip_fails[ip]
                t_start = fails[0].timestamp
                t_end = fails[-1].timestamp
                title = f"Password Spraying Detected from IP {ip} ({user_count} distinct users targeted)"
                desc = (
                    f"IP address {ip} attempted failed logins across {user_count} distinct usernames "
                    f"(spray threshold: {spray_thresh}). Target accounts include: {', '.join(sorted(list(users))[:6])}. "
                    f"This pattern indicates horizontal credential spraying designed to evade per-account lockouts."
                )
                mitigation = (
                    f"Defensive Action: Implement global IP-based rate limiting, apply geo/reputation IP blocking, "
                    f"and enforce Multi-Factor Authentication across all accounts."
                )

                severity = AlertSeverity.CRITICAL if user_count >= spray_thresh * 3 else AlertSeverity.HIGH

                alerts.append(
                    Alert(
                        category=AlertCategory.PASSWORD_SPRAY,
                        severity=severity,
                        title=title,
                        description=desc,
                        count=user_count,
                        threshold=spray_thresh,
                        source_ip=ip,
                        target_user=None,
                        time_start=t_start,
                        time_end=t_end,
                        evidence=[f.to_dict() for f in fails[:5]],
                        mitigation=mitigation,
                    )
                )

        return alerts

    def _detect_auth_bursts(self, events: List[LogEvent]) -> List[Alert]:
        """Detect rapid bursts of authentication attempts within a sliding time window."""
        if not events or self.config.burst_threshold <= 1:
            return []

        burst_thresh = self.config.burst_threshold
        window_sec = self.config.burst_window_seconds
        window_delta = timedelta(seconds=window_sec)

        alerts: List[Alert] = []
        n = len(events)
        i = 0

        # Use two pointers sliding window over chronologically sorted events
        # We also merge overlapping burst windows to avoid duplicate alerts
        burst_windows: List[Tuple[int, int]] = []  # List of (start_index, end_index)

        right = 0
        for left in range(n):
            while right < n and (events[right].timestamp - events[left].timestamp) <= window_delta:
                right += 1
            # Events in window [left, right-1]
            count_in_window = right - left
            if count_in_window >= burst_thresh:
                burst_windows.append((left, right - 1))

        if not burst_windows:
            return []

        # Merge overlapping or contiguous burst intervals
        merged_windows: List[Tuple[int, int]] = []
        current_start, current_end = burst_windows[0]

        for w_start, w_end in burst_windows[1:]:
            if w_start <= current_end + 1:
                current_end = max(current_end, w_end)
            else:
                merged_windows.append((current_start, current_end))
                current_start, current_end = w_start, w_end
        merged_windows.append((current_start, current_end))

        # Convert merged windows into alerts
        for m_start, m_end in merged_windows:
            window_events = events[m_start : m_end + 1]
            total_attempts = len(window_events)
            failures = sum(1 for e in window_events if e.status == AuthStatus.FAILURE)
            t_start = window_events[0].timestamp
            t_end = window_events[-1].timestamp
            duration_sec = max(1.0, (t_end - t_start).total_seconds())
            rate_per_sec = total_attempts / duration_sec
            ips = sorted(list({e.ip for e in window_events}))
            users = sorted(list({e.user for e in window_events}))

            failure_rate = (failures / total_attempts) * 100

            if total_attempts >= burst_thresh * 2 or failure_rate >= 80:
                severity = AlertSeverity.HIGH
            else:
                severity = AlertSeverity.MEDIUM

            title = f"Authentication Burst: {total_attempts} attempts in {duration_sec:.1f}s ({rate_per_sec:.1f} req/s)"
            desc = (
                f"Detected an intense authentication surge of {total_attempts} attempts "
                f"(burst threshold: {burst_thresh} attempts within {window_sec}s window). "
                f"Failures: {failures}/{total_attempts} ({failure_rate:.1f}%). "
                f"Active IPs: {len(ips)} ({', '.join(ips[:4])}). "
                f"Target users: {len(users)} ({', '.join(users[:4])})."
            )

            mitigation = (
                f"Defensive Action: Investigate automated script or bot activity. "
                f"Enforce rate-limiting or anti-automation challenge (e.g., fail2ban findtime/maxretry, "
                f"TCP SYN rate-limiting, edge reverse-proxy rate-limiting)."
            )

            evidence = [e.to_dict() for e in window_events[:5]]

            alerts.append(
                Alert(
                    category=AlertCategory.AUTH_BURST,
                    severity=severity,
                    title=title,
                    description=desc,
                    count=total_attempts,
                    threshold=burst_thresh,
                    source_ip=ips[0] if len(ips) == 1 else None,
                    target_user=users[0] if len(users) == 1 else None,
                    time_start=t_start,
                    time_end=t_end,
                    evidence=evidence,
                    mitigation=mitigation,
                )
            )

        return alerts
