"""Timestamp, IP and syslog helpers shared by all parsers."""
import ipaddress
import re
from datetime import datetime, timezone

UTC = timezone.utc

# Matches classic syslog ("Oct 12 10:16:04 host proc[123]: msg")
# and rsyslog ISO format ("2022-01-21T00:08:01.123456+00:00 host proc: msg").
SYSLOG_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)


def split_syslog_line(line):
    match = SYSLOG_RE.match(line)
    return match.groupdict() if match else None


def parse_apache_timestamp(text):
    """Returns (utc_datetime, tz_assumed)."""
    text = text.strip()
    try:
        return datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z").astimezone(UTC), False
    except ValueError:
        pass
    return datetime.strptime(text, "%d/%b/%Y:%H:%M:%S").replace(tzinfo=UTC), True


def parse_iso_timestamp(text):
    text = text.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC), True
    return dt.astimezone(UTC), False


def parse_syslog_timestamp(text, year):
    """Handles classic syslog (needs a year) and ISO timestamps."""
    text = text.strip()
    if text[:1].isdigit():
        return parse_iso_timestamp(text)
    month, day, clock = text.split()
    dt = datetime.strptime(f"{year} {month} {day} {clock}", "%Y %b %d %H:%M:%S")
    return dt.replace(tzinfo=UTC), True


def is_valid_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def none_if_dash(value):
    return None if value in (None, "", "-") else value