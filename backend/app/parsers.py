"""Parsers that turn raw log lines into normalized events.

Supported formats
-----------------
ssh: OpenSSH sshd lines from /var/log/auth.log, with either an ISO-8601 timestamp
     (rsyslog's high-precision format) or the classic "Dec  7 10:15:32" format.
web: Nginx / Apache "combined" access log format.

Parsers are pure functions (no DB access) so they are easy to unit test.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone

MAX_FIELD_LEN = 2048  # protect the DB from absurdly long attacker-controlled fields


@dataclass(frozen=True, slots=True)
class ParsedEvent:
    event_time: datetime
    event_type: str  # auth_success | auth_failure | invalid_user | http_request
    src_ip: str
    raw: str
    username: str | None = None
    http_method: str | None = None
    http_path: str | None = None
    http_status: int | None = None
    bytes_sent: int | None = None
    user_agent: str | None = None


# ---------------------------------------------------------------------------
# SSH
# ---------------------------------------------------------------------------
_SSH_LINE = re.compile(
    r"^(?:(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"|(?P<syslog>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}))"
    r"\s+\S+\s+sshd\[\d+\]:\s+(?P<msg>.*)$"
)
# Order matters: "invalid user" must be checked before the generic failure pattern.
_SSH_MESSAGES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^Failed \S+ for invalid user (?P<user>\S*) from (?P<ip>\S+) port \d+"), "invalid_user"),
    (re.compile(r"^Failed \S+ for (?P<user>\S+) from (?P<ip>\S+) port \d+"), "auth_failure"),
    (re.compile(r"^Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+) port \d+"), "auth_success"),
]
# Note: sshd also logs "Invalid user X from IP" right before "Failed password for
# invalid user X". We deliberately ignore the former so attempts aren't double counted.


def _parse_ssh_time(m: re.Match[str], default_year: int) -> datetime:
    if m["iso"]:
        ts = datetime.fromisoformat(m["iso"].replace("Z", "+00:00"))
        return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    # classic syslog has no year or timezone; assume UTC and the given year
    return datetime.strptime(f"{default_year} {m['syslog']}", "%Y %b %d %H:%M:%S").replace(
        tzinfo=timezone.utc
    )


def parse_ssh_line(line: str, default_year: int | None = None) -> ParsedEvent | None:
    line = line.rstrip("\r\n")
    m = _SSH_LINE.match(line)
    if not m:
        return None
    for pattern, event_type in _SSH_MESSAGES:
        mm = pattern.match(m["msg"])
        if mm:
            ip = _clean_ip(mm["ip"])
            if ip is None:
                return None
            return ParsedEvent(
                event_time=_parse_ssh_time(m, default_year or datetime.now(timezone.utc).year),
                event_type=event_type,
                src_ip=ip,
                username=_clip(mm["user"]) or None,
                raw=_clip(line),
            )
    return None


# ---------------------------------------------------------------------------
# Web (combined log format)
# ---------------------------------------------------------------------------
_WEB_LINE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]{3,10}) (?P<path>\S+)(?: [^"]*)?" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-)'
    r'(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)


def parse_web_line(line: str) -> ParsedEvent | None:
    line = line.rstrip("\r\n")
    m = _WEB_LINE.match(line)
    if not m:
        return None
    ip = _clean_ip(m["ip"])
    status = int(m["status"])
    if ip is None or not 100 <= status <= 599:
        return None
    try:
        ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    return ParsedEvent(
        event_time=ts,
        event_type="http_request",
        src_ip=ip,
        username=None if m["user"] == "-" else _clip(m["user"]),
        http_method=m["method"],
        http_path=_clip(m["path"]),
        http_status=status,
        bytes_sent=None if m["bytes"] == "-" else int(m["bytes"]),
        user_agent=_clip(m["ua"]) if m["ua"] else None,
        raw=_clip(line),
    )


# ---------------------------------------------------------------------------
def parse_line(source_type: str, line: str, default_year: int | None = None) -> ParsedEvent | None:
    if source_type == "ssh":
        return parse_ssh_line(line, default_year)
    if source_type == "web":
        return parse_web_line(line)
    raise ValueError(f"unknown source_type: {source_type!r}")


def _clean_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _clip(value: str | None) -> str | None:
    if value is None:
        return None
    # NUL bytes are not allowed in Postgres text columns
    return value.replace("\x00", "")[:MAX_FIELD_LEN]
