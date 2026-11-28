"""The common event structure every parser produces."""
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class NormalizedEvent:
    timestamp: datetime            # always timezone-aware, converted to UTC
    source_type: str               # apache | auth | dns | vpn
    event_type: str                # http_request, login_success, dns_query, ...
    description: str               # human-readable summary
    raw_evidence: str              # the original log line, untouched
    source_file: str               # file the line came from
    source_line: int               # line number in that file
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    username: Optional[str] = None
    host: Optional[str] = None
    tz_assumed: bool = False       # True if the log had no timezone and UTC was assumed
    extra: dict = field(default_factory=dict)  # source-specific fields (status code, domain, ...)
    event_id: Optional[int] = None  # assigned by the database