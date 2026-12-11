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
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone

MAX_FIELD_LEN = 2048  # protect the DB from absurdly long attacker-controlled fields


@dataclass(frozen=True, slots=True)
class ParsedEvent:
    event_time: datetime
    event_type: str  # auth_* | invalid_user | http_request | honeypot types (see _COWRIE_TYPES)
    src_ip: str
    raw: str
    username: str | None = None
    http_method: str | None = None
    http_path: str | None = None
    http_status: int | None = None
    bytes_sent: int | None = None
    user_agent: str | None = None
    repeat: int = 1  # >1 when rsyslog collapsed identical lines ("message repeated N times")
    command: str | None = None   # honeypot: command typed, or URL fetched
    password: str | None = None  # honeypot: password a bot tried (attacker input)
    session: str | None = None   # honeypot: Cowrie session id - ties one attack's events together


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

# rsyslog collapses identical consecutive messages into one line:
#   "message repeated 5 times: [ Failed password for root from 1.2.3.4 port 42393 ssh2]"
# In real logs these hide MORE failed attempts than the plain lines (see
# docs/REAL_DATA.md), so the inner message is parsed and counted N times.
_REPEATED = re.compile(r"^message repeated (?P<n>\d+) times: \[\s*(?P<inner>.*?)\s*\]$")
MAX_REPEAT = 10_000  # sanity cap on attacker-influenced input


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
    msg, repeat = m["msg"], 1
    rep = _REPEATED.match(msg)
    if rep:
        msg, repeat = rep["inner"], min(int(rep["n"]), MAX_REPEAT)
    for pattern, event_type in _SSH_MESSAGES:
        mm = pattern.match(msg)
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
                repeat=repeat,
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
# ---------------------------------------------------------------------------
# Honeypot (Cowrie JSON lines)
# ---------------------------------------------------------------------------
# Cowrie is a fake SSH server: it records every login attempt and, for bots it
# lets "in", every command they type in its fake shell. One JSON object per line.
_COWRIE_TYPES = {
    "cowrie.login.failed": "auth_failure",
    "cowrie.login.success": "honeypot_login",     # into the FAKE shell - not a real compromise
    "cowrie.command.input": "shell_command",
    "cowrie.command.failed": "shell_command",     # unknown command: still what the bot typed
    # file_download is refined in parse_cowrie_line: Cowrie uses this ONE eventid
    # both for real fetches (wget/curl/tftp - has a "url") and for files a bot
    # merely wrote in the fake shell ("printf ... > x" - no url, has "destfile")
    "cowrie.session.file_download": "file_download",
    "cowrie.session.file_download.failed": "file_download",
    "cowrie.session.file_upload": "file_upload",   # pushed in over SCP/SFTP
    # most bots only connect (port scanners) - without these they'd be invisible
    "cowrie.session.connect": "connection",
    "cowrie.client.version": "ssh_client",        # the bot's SSH software, e.g. SSH-2.0-Go
    # skipped on purpose: session.closed and client.kex add a line per
    # connection but no new information about the attacker
}


def parse_cowrie_line(line: str) -> ParsedEvent | None:
    line = line.strip()
    if not line.startswith("{"):
        return None
    try:
        rec = json.loads(line)
    except ValueError:
        return None
    if not isinstance(rec, dict):
        return None
    event_type = _COWRIE_TYPES.get(rec.get("eventid"))
    ip = _clean_ip(str(rec.get("src_ip", "")))
    ts = rec.get("timestamp")
    if event_type is None or ip is None or not isinstance(ts, str):
        return None
    # the honeypot faces the internet: a private/loopback source is the operator
    # testing from the VM itself (Docker bridge 172.17.0.1), never an attacker
    if not ipaddress.ip_address(ip).is_global:
        return None
    try:
        when = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)

    if event_type == "file_download" and not rec.get("url"):
        # no URL = nothing came from the network: the bot wrote a file in the
        # fake shell (Cowrie keeps a copy). Evidence, but not a download.
        event_type = "file_write"

    if event_type == "shell_command":
        command = rec.get("input")
    elif event_type == "file_download":
        command = rec.get("url")
    elif event_type == "file_write":
        command = rec.get("destfile") or rec.get("outfile")
    elif event_type == "file_upload":
        command = rec.get("filename") or rec.get("outfile")
    else:
        command = None
    username = rec.get("username") if event_type in ("auth_failure", "honeypot_login") else None
    password = rec.get("password") if event_type in ("auth_failure", "honeypot_login") else None
    # the SSH client banner plays the same role a browser's User-Agent does on the web
    client = rec.get("version") if event_type == "ssh_client" else None
    return ParsedEvent(
        event_time=when,
        event_type=event_type,
        src_ip=ip,
        username=_clip(str(username)) if username is not None else None,
        password=_clip(str(password)) if password is not None else None,
        command=_clip(str(command)) if command is not None else None,
        user_agent=_clip(str(client)) if client is not None else None,
        session=str(rec["session"])[:32] if isinstance(rec.get("session"), str) else None,
        raw=_clip(line),
    )


def parse_line(source_type: str, line: str, default_year: int | None = None) -> ParsedEvent | None:
    if source_type == "ssh":
        return parse_ssh_line(line, default_year)
    if source_type == "web":
        return parse_web_line(line)
    if source_type == "honeypot":
        return parse_cowrie_line(line)
    raise ValueError(f"unknown source_type: {source_type!r}")


_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


class LineParser:
    """Parses a whole file line by line, tracking the year for classic syslog.

    Classic syslog timestamps ("Dec 31 23:59:59") have no year. Files are in time
    order, so when the month jumps backwards (Dec -> Jan) the year must have
    rolled over. Found on the real Loghub dataset (Dec 10 - Jan 7): treating every
    line as the same year put January BEFORE December.
    """

    def __init__(self, source_type: str, start_year: int | None = None):
        if source_type not in ("ssh", "web", "honeypot"):
            raise ValueError(f"unknown source_type: {source_type!r}")
        self.source_type = source_type
        self.year = start_year or datetime.now(timezone.utc).year
        self._last_month: int | None = None

    def __call__(self, line: str) -> ParsedEvent | None:
        if self.source_type == "web":
            return parse_web_line(line)   # web timestamps include the year
        if self.source_type == "honeypot":
            return parse_cowrie_line(line)  # ISO timestamps
        month = _MONTHS.get(line[:3])
        if month is not None:             # classic syslog line
            if self._last_month is not None and month < self._last_month - 6:
                self.year += 1            # e.g. Dec (12) -> Jan (1)
            self._last_month = month
        return parse_ssh_line(line, self.year)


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
