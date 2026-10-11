"""Authentication log parser supporting multiple defensive log formats.

Formats supported:
1. Standard Key-Value format: 'TIMESTAMP [STATUS] user=USER ip=IP [service=SVC]'
2. Linux Syslog auth.log: 'Oct 11 08:00:01 host sshd[123]: Failed password for user from IP'
3. JSON Lines format: '{"timestamp": "...", "status": "FAILURE", "user": "...", "ip": "..."}'
"""

import json
import re
from typing import List, Optional, Tuple

from sentinellog.models import AuthStatus, LogEvent, ParseError
from sentinellog.utils import parse_timestamp, sanitize_string, validate_ip


# Regular expressions for Syslog sshd / auth.log formats
RE_SYSLOG_FAILED = re.compile(
    r"^([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+([\w\.\-]+)\s+([\w\-]+)(?:\[\d+\])?:\s+"
    r"Failed\s+(?:password|publickey|none)\s+for\s+(?:invalid\s+user\s+)?([^\s]+)\s+from\s+([^\s]+)\s+port\s+\d+"
)

RE_SYSLOG_ACCEPTED = re.compile(
    r"^([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+([\w\.\-]+)\s+([\w\-]+)(?:\[\d+\])?:\s+"
    r"Accepted\s+(?:password|publickey|none)\s+for\s+([^\s]+)\s+from\s+([^\s]+)\s+port\s+\d+"
)

RE_SYSLOG_INVALID_USER = re.compile(
    r"^([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+([\w\.\-]+)\s+([\w\-]+)(?:\[\d+\])?:\s+"
    r"Invalid\s+user\s+([^\s]+)\s+from\s+([^\s]+)"
)

# Standard KV regex: TIMESTAMP [STATUS] ... or TIMESTAMP STATUS ...
RE_STANDARD_HEADER = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"\[?([A-Za-z]+)\]?\s+(.*)$"
)

# Key=value token matcher
RE_KV_PAIR = re.compile(r'([a-zA-Z_]+)=(?:"([^"]*)"|(\S+))')


class LogParser:
    """Parses raw log files or streams into structured LogEvents."""

    def __init__(self, default_year: Optional[int] = None):
        self.default_year = default_year

    def parse_line(self, line: str, line_number: int) -> Tuple[Optional[LogEvent], Optional[ParseError]]:
        """Parse a single line. Returns (LogEvent, None) or (None, ParseError) or (None, None) for empty lines."""
        raw = line.rstrip("\r\n")
        stripped = raw.strip()
        if not stripped:
            return None, None  # Skip empty lines

        # 1. Try parsing as JSON
        if stripped.startswith("{") and stripped.endswith("}"):
            return self._parse_json(stripped, line_number, raw)

        # 2. Try parsing as Linux Syslog auth.log
        event, err = self._parse_syslog(stripped, line_number, raw)
        if event is not None or err is not None:
            return event, err

        # 3. Try parsing as Standard Key-Value format
        event, err = self._parse_standard_kv(stripped, line_number, raw)
        if event is not None or err is not None:
            return event, err

        return None, ParseError(
            line_number=line_number,
            raw_line=raw,
            reason="Unrecognized log format (expected JSON, Syslog auth.log, or Standard KV)",
        )

    def _parse_json(self, text: str, line_num: int, raw: str) -> Tuple[Optional[LogEvent], Optional[ParseError]]:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            return None, ParseError(line_number=line_num, raw_line=raw, reason=f"Malformed JSON: {exc.msg}")

        if not isinstance(data, dict):
            return None, ParseError(line_number=line_num, raw_line=raw, reason="JSON root must be an object")

        # Extract timestamp
        ts_raw = data.get("timestamp") or data.get("time") or data.get("ts") or data.get("date")
        if not ts_raw:
            return None, ParseError(line_number=line_num, raw_line=raw, reason="Missing timestamp in JSON log")
        ts = parse_timestamp(str(ts_raw), default_year=self.default_year)
        if ts is None:
            return None, ParseError(
                line_number=line_num, raw_line=raw, reason=f"Invalid timestamp format: '{ts_raw}'"
            )

        # Extract status
        status_raw = data.get("status") or data.get("action") or data.get("event") or data.get("result")
        if not status_raw:
            return None, ParseError(line_number=line_num, raw_line=raw, reason="Missing status in JSON log")
        status = AuthStatus.from_str(str(status_raw))
        if status == AuthStatus.UNKNOWN:
            return None, ParseError(
                line_number=line_num, raw_line=raw, reason=f"Unknown auth status: '{status_raw}'"
            )

        # Extract user
        user = data.get("user") or data.get("username") or data.get("account")
        if not user:
            return None, ParseError(line_number=line_num, raw_line=raw, reason="Missing user in JSON log")
        user = sanitize_string(str(user))

        # Extract IP
        ip_raw = data.get("ip") or data.get("src_ip") or data.get("source_ip") or data.get("client_ip")
        if not ip_raw:
            return None, ParseError(line_number=line_num, raw_line=raw, reason="Missing IP address in JSON log")
        valid_ip = validate_ip(str(ip_raw))
        if not valid_ip:
            return None, ParseError(
                line_number=line_num, raw_line=raw, reason=f"Invalid IP address: '{ip_raw}'"
            )

        service = sanitize_string(str(data.get("service", "auth")))
        extra = {k: v for k, v in data.items() if k not in ("timestamp", "status", "user", "ip", "service")}

        return LogEvent(
            timestamp=ts,
            status=status,
            user=user,
            ip=valid_ip,
            service=service,
            line_number=line_num,
            raw_line=raw,
            extra=extra,
        ), None

    def _parse_syslog(self, text: str, line_num: int, raw: str) -> Tuple[Optional[LogEvent], Optional[ParseError]]:
        # Match Syslog Failed
        m_failed = RE_SYSLOG_FAILED.match(text)
        if m_failed:
            ts_str, host, svc, user_str, ip_str = m_failed.groups()
            ts = parse_timestamp(ts_str, default_year=self.default_year)
            if not ts:
                return None, ParseError(line_number=line_num, raw_line=raw, reason="Invalid syslog timestamp")
            valid_ip = validate_ip(ip_str)
            if not valid_ip:
                return None, ParseError(line_number=line_num, raw_line=raw, reason=f"Invalid IP address: '{ip_str}'")
            return LogEvent(
                timestamp=ts,
                status=AuthStatus.FAILURE,
                user=sanitize_string(user_str),
                ip=valid_ip,
                service=sanitize_string(svc),
                line_number=line_num,
                raw_line=raw,
                extra={"host": host},
            ), None

        # Match Syslog Accepted
        m_acc = RE_SYSLOG_ACCEPTED.match(text)
        if m_acc:
            ts_str, host, svc, user_str, ip_str = m_acc.groups()
            ts = parse_timestamp(ts_str, default_year=self.default_year)
            if not ts:
                return None, ParseError(line_number=line_num, raw_line=raw, reason="Invalid syslog timestamp")
            valid_ip = validate_ip(ip_str)
            if not valid_ip:
                return None, ParseError(line_number=line_num, raw_line=raw, reason=f"Invalid IP address: '{ip_str}'")
            return LogEvent(
                timestamp=ts,
                status=AuthStatus.SUCCESS,
                user=sanitize_string(user_str),
                ip=valid_ip,
                service=sanitize_string(svc),
                line_number=line_num,
                raw_line=raw,
                extra={"host": host},
            ), None

        # Match Syslog Invalid User
        m_inv = RE_SYSLOG_INVALID_USER.match(text)
        if m_inv:
            ts_str, host, svc, user_str, ip_str = m_inv.groups()
            ts = parse_timestamp(ts_str, default_year=self.default_year)
            if not ts:
                return None, ParseError(line_number=line_num, raw_line=raw, reason="Invalid syslog timestamp")
            valid_ip = validate_ip(ip_str)
            if not valid_ip:
                return None, ParseError(line_number=line_num, raw_line=raw, reason=f"Invalid IP address: '{ip_str}'")
            return LogEvent(
                timestamp=ts,
                status=AuthStatus.FAILURE,
                user=sanitize_string(user_str),
                ip=valid_ip,
                service=sanitize_string(svc),
                line_number=line_num,
                raw_line=raw,
                extra={"host": host, "reason": "invalid user"},
            ), None

        return None, None

    def _parse_standard_kv(self, text: str, line_num: int, raw: str) -> Tuple[Optional[LogEvent], Optional[ParseError]]:
        m = RE_STANDARD_HEADER.match(text)
        if not m:
            # Check if it has key-value pairs formatted like timestamp=... status=...
            kv_dict = self._extract_key_values(text)
            if "timestamp" in kv_dict and "status" in kv_dict and "user" in kv_dict and "ip" in kv_dict:
                ts = parse_timestamp(kv_dict["timestamp"], default_year=self.default_year)
                if not ts:
                    return None, ParseError(line_number=line_num, raw_line=raw, reason="Invalid timestamp in KV")
                status = AuthStatus.from_str(kv_dict["status"])
                if status == AuthStatus.UNKNOWN:
                    return None, ParseError(line_number=line_num, raw_line=raw, reason="Unknown status in KV")
                valid_ip = validate_ip(kv_dict["ip"])
                if not valid_ip:
                    return None, ParseError(line_number=line_num, raw_line=raw, reason=f"Invalid IP: '{kv_dict['ip']}'")
                return LogEvent(
                    timestamp=ts,
                    status=status,
                    user=sanitize_string(kv_dict["user"]),
                    ip=valid_ip,
                    service=sanitize_string(kv_dict.get("service", "auth")),
                    line_number=line_num,
                    raw_line=raw,
                    extra={k: v for k, v in kv_dict.items() if k not in ("timestamp", "status", "user", "ip", "service")},
                ), None
            return None, None

        ts_str, status_str, rest = m.groups()
        ts = parse_timestamp(ts_str, default_year=self.default_year)
        if not ts:
            return None, ParseError(line_number=line_num, raw_line=raw, reason=f"Invalid timestamp: '{ts_str}'")

        status = AuthStatus.from_str(status_str)
        if status == AuthStatus.UNKNOWN:
            return None, ParseError(line_number=line_num, raw_line=raw, reason=f"Unknown status: '{status_str}'")

        kv_dict = self._extract_key_values(rest)
        if "user" not in kv_dict:
            return None, ParseError(line_number=line_num, raw_line=raw, reason="Missing 'user' field in log entry")
        if "ip" not in kv_dict:
            return None, ParseError(line_number=line_num, raw_line=raw, reason="Missing 'ip' field in log entry")

        valid_ip = validate_ip(kv_dict["ip"])
        if not valid_ip:
            return None, ParseError(line_number=line_num, raw_line=raw, reason=f"Invalid IP address: '{kv_dict['ip']}'")

        user = sanitize_string(kv_dict["user"])
        service = sanitize_string(kv_dict.get("service", "auth"))
        extra = {k: v for k, v in kv_dict.items() if k not in ("user", "ip", "service")}

        return LogEvent(
            timestamp=ts,
            status=status,
            user=user,
            ip=valid_ip,
            service=service,
            line_number=line_num,
            raw_line=raw,
            extra=extra,
        ), None

    @staticmethod
    def _extract_key_values(text: str) -> dict:
        pairs = {}
        for m in RE_KV_PAIR.finditer(text):
            k, v_quoted, v_unquoted = m.groups()
            val = v_quoted if v_quoted is not None else v_unquoted
            pairs[k.lower()] = val
        return pairs

    def parse_lines(self, lines: List[str]) -> Tuple[List[LogEvent], List[ParseError]]:
        """Parse a collection of lines, preserving line ordering and error reporting."""
        events: List[LogEvent] = []
        errors: List[ParseError] = []

        for idx, line in enumerate(lines, start=1):
            event, err = self.parse_line(line, idx)
            if event:
                events.append(event)
            elif err:
                errors.append(err)

        # Sort events chronologically to guarantee accurate time-series detection
        events.sort(key=lambda e: e.timestamp)
        return events, errors
