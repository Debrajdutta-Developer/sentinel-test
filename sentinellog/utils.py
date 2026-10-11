"""Utility helpers for validation, sanitization, parsing, and formatting."""

from datetime import datetime, timezone
import ipaddress
import os
import re
import sys
from typing import Optional


# Months mapping for syslog format
SYSLOG_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12
}


def sanitize_string(text: str, max_len: int = 128) -> str:
    """Sanitize strings to prevent terminal escape injection or log manipulation."""
    if not text:
        return ""
    # Strip non-printable ASCII / ANSI control codes
    clean = re.sub(r"[\x00-\x1f\x7f-\x9f]", "", text)
    clean = clean.strip()
    return clean[:max_len]


def validate_ip(ip_str: str) -> Optional[str]:
    """Validate an IPv4 or IPv6 address string. Returns normalized IP or None."""
    if not ip_str:
        return None
    cleaned = sanitize_string(ip_str)
    try:
        addr = ipaddress.ip_address(cleaned)
        return str(addr)
    except ValueError:
        return None


def parse_timestamp(ts_str: str, default_year: Optional[int] = None) -> Optional[datetime]:
    """Parse various timestamp formats safely without external libraries.

    Supported formats:
    - ISO 8601: 2026-10-11T08:00:00Z, 2026-10-11 08:00:00, 2026-10-11T08:00:00.123456+00:00
    - Syslog traditional: 'Oct 11 08:15:20' or 'Jan  5 12:00:00'
    - Unix epoch timestamps (seconds): '1760170800' or '1760170800.123'
    """
    if not ts_str:
        return None
    ts_str = ts_str.strip()

    # 1. Check numeric epoch timestamp
    if re.match(r"^\d{9,11}(\.\d+)?$", ts_str):
        try:
            return datetime.fromtimestamp(float(ts_str), tz=timezone.utc)
        except (ValueError, OverflowError, OSError):
            return None

    # 2. ISO 8601 attempt
    # Clean trailing 'Z' to '+00:00' for fromisoformat in Python 3.9/3.10
    iso_candidate = ts_str
    if iso_candidate.endswith("Z"):
        iso_candidate = iso_candidate[:-1] + "+00:00"
    elif iso_candidate.endswith("z"):
        iso_candidate = iso_candidate[:-1] + "+00:00"

    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        pass

    # 3. Standard strptime ISO fallback
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
    ):
        try:
            dt = datetime.strptime(ts_str, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue

    # 4. Syslog format: 'Oct 11 08:15:20'
    syslog_match = re.match(r"^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$", ts_str)
    if syslog_match:
        mon_str, day_str, hour_str, min_str, sec_str = syslog_match.groups()
        mon = SYSLOG_MONTHS.get(mon_str.capitalize())
        if mon:
            year = default_year or datetime.now(timezone.utc).year
            try:
                dt = datetime(
                    year=year,
                    month=mon,
                    day=int(day_str),
                    hour=int(hour_str),
                    minute=int(min_str),
                    second=int(sec_str),
                    tzinfo=timezone.utc,
                )
                return dt
            except ValueError:
                return None

    return None


class Colors:
    """Terminal ANSI colors with automatic TTY and NO_COLOR detection."""

    def __init__(self, enabled: bool = True):
        self.enabled = enabled and self._supports_color()

    @staticmethod
    def _supports_color() -> bool:
        if os.environ.get("NO_COLOR"):
            return False
        if not hasattr(sys.stdout, "isatty") or not sys.stdout.isatty():
            return False
        term = os.environ.get("TERM", "")
        if term == "dumb":
            return False
        return True

    def red(self, text: str) -> str:
        return f"\033[91m{text}\033[0m" if self.enabled else text

    def green(self, text: str) -> str:
        return f"\033[92m{text}\033[0m" if self.enabled else text

    def yellow(self, text: str) -> str:
        return f"\033[93m{text}\033[0m" if self.enabled else text

    def blue(self, text: str) -> str:
        return f"\033[94m{text}\033[0m" if self.enabled else text

    def cyan(self, text: str) -> str:
        return f"\033[96m{text}\033[0m" if self.enabled else text

    def bold(self, text: str) -> str:
        return f"\033[1m{text}\033[0m" if self.enabled else text

    def dim(self, text: str) -> str:
        return f"\033[2m{text}\033[0m" if self.enabled else text
