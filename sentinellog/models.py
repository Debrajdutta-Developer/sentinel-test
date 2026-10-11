"""Data models and type definitions for SentinelLog Mini."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


class AuthStatus(str, Enum):
    """Authentication attempt status."""
    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"
    UNKNOWN = "UNKNOWN"

    @classmethod
    def from_str(cls, val: str) -> "AuthStatus":
        v = val.strip().upper()
        if v in ("SUCCESS", "ACCEPTED", "OK", "PASS", "SUCCESSFUL"):
            return cls.SUCCESS
        if v in ("FAILURE", "FAILED", "FAIL", "INVALID", "REJECTED", "ERROR"):
            return cls.FAILURE
        return cls.UNKNOWN


class AlertSeverity(str, Enum):
    """Risk severity classifications."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AlertCategory(str, Enum):
    """Categories of detected security anomalies."""
    USER_BRUTE_FORCE = "USER_BRUTE_FORCE"
    IP_BRUTE_FORCE = "IP_BRUTE_FORCE"
    AUTH_BURST = "AUTH_BURST"
    PASSWORD_SPRAY = "PASSWORD_SPRAY"


@dataclass
class LogEvent:
    """Represents a successfully parsed authentication event."""
    timestamp: datetime
    status: AuthStatus
    user: str
    ip: str
    service: str = "auth"
    line_number: int = 0
    raw_line: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp.isoformat(),
            "status": self.status.value,
            "user": self.user,
            "ip": self.ip,
            "service": self.service,
            "line_number": self.line_number,
            "extra": self.extra,
        }


@dataclass
class ParseError:
    """Represents a line that failed parsing validation."""
    line_number: int
    raw_line: str
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "line_number": self.line_number,
            "raw_line": self.raw_line,
            "reason": self.reason,
        }


@dataclass
class Alert:
    """Security alert emitted by detection engines."""
    category: AlertCategory
    severity: AlertSeverity
    title: str
    description: str
    count: int
    threshold: int
    target_user: Optional[str] = None
    source_ip: Optional[str] = None
    time_start: Optional[datetime] = None
    time_end: Optional[datetime] = None
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    mitigation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "category": self.category.value,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "target_user": self.target_user,
            "source_ip": self.source_ip,
            "count": self.count,
            "threshold": self.threshold,
            "time_start": self.time_start.isoformat() if self.time_start else None,
            "time_end": self.time_end.isoformat() if self.time_end else None,
            "evidence": self.evidence,
            "mitigation": self.mitigation,
        }


@dataclass
class DetectionConfig:
    """Thresholds and sliding window configurations."""
    fail_user_threshold: int = 5
    fail_ip_threshold: int = 5
    burst_threshold: int = 10
    burst_window_seconds: int = 60
    spray_threshold: int = 3
    window_seconds: Optional[int] = None  # None means evaluate across full log stream or sliding


@dataclass
class AnalysisReport:
    """Complete summary of parsed logs and security findings."""
    tool_name: str
    version: str
    generated_at: datetime
    log_source: str
    total_lines: int
    valid_events_count: int
    malformed_lines_count: int
    success_count: int
    failure_count: int
    unique_users_count: int
    unique_ips_count: int
    time_start: Optional[datetime]
    time_end: Optional[datetime]
    alerts: List[Alert]
    malformed_errors: List[ParseError]
    config: DetectionConfig

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": {
                "name": self.tool_name,
                "version": self.version,
                "generated_at": self.generated_at.isoformat(),
                "log_source": self.log_source,
            },
            "summary": {
                "total_lines": self.total_lines,
                "valid_events": self.valid_events_count,
                "malformed_lines": self.malformed_lines_count,
                "successes": self.success_count,
                "failures": self.failure_count,
                "unique_users": self.unique_users_count,
                "unique_ips": self.unique_ips_count,
                "time_start": self.time_start.isoformat() if self.time_start else None,
                "time_end": self.time_end.isoformat() if self.time_end else None,
                "alert_counts": {
                    "total": len(self.alerts),
                    "critical": sum(1 for a in self.alerts if a.severity == AlertSeverity.CRITICAL),
                    "high": sum(1 for a in self.alerts if a.severity == AlertSeverity.HIGH),
                    "medium": sum(1 for a in self.alerts if a.severity == AlertSeverity.MEDIUM),
                    "low": sum(1 for a in self.alerts if a.severity == AlertSeverity.LOW),
                },
            },
            "config": {
                "fail_user_threshold": self.config.fail_user_threshold,
                "fail_ip_threshold": self.config.fail_ip_threshold,
                "burst_threshold": self.config.burst_threshold,
                "burst_window_seconds": self.config.burst_window_seconds,
                "spray_threshold": self.config.spray_threshold,
                "window_seconds": self.config.window_seconds,
            },
            "alerts": [a.to_dict() for a in self.alerts],
            "malformed_errors": [e.to_dict() for e in self.malformed_errors],
        }
