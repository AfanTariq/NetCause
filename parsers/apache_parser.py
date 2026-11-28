"""Apache access log parser (common/combined format, optional vhost prefix)."""
import re

from core.normalization import is_valid_ip, none_if_dash, parse_apache_timestamp
from core.schema import NormalizedEvent
from parsers.base import BaseParser

QUOTED = r'(?:[^"\\]|\\.)*'


class ApacheParser(BaseParser):
    source_type = "apache"

    LINE_RE = re.compile(
        r"^(?:(?P<vhost>\S+:\d+) )?(?P<ip>\S+) \S+ (?P<user>\S+) "
        r'\[(?P<time>[^\]]+)\] "(?P<request>' + QUOTED + r')" (?P<status>\d{3})'
        r"(?: (?P<size>\S+))?"
        r'(?: "(?P<referer>' + QUOTED + r')" "(?P<agent>' + QUOTED + r')")?'
    )

    def parse_line(self, line, source_file, line_no):
        match = self.LINE_RE.match(line)
        if not match:
            return None
        ip = match.group("ip")
        if not is_valid_ip(ip):
            return None
        try:
            timestamp, assumed = parse_apache_timestamp(match.group("time"))
        except ValueError:
            return None

        parts = match.group("request").split(" ")
        method = parts[0]
        url = parts[1] if len(parts) > 1 else ""
        status = int(match.group("status"))
        size = match.group("size")

        return NormalizedEvent(
            timestamp=timestamp,
            source_type=self.source_type,
            event_type="http_request",
            description=f"HTTP {method} {url} returned {status}",
            raw_evidence=line,
            source_file=source_file,
            source_line=line_no,
            source_ip=ip,
            username=none_if_dash(match.group("user")),
            host=self.path_host,
            tz_assumed=assumed,
            extra={
                "method": method,
                "url": url,
                "status": status,
                "bytes": int(size) if size and size.isdigit() else None,
                "user_agent": match.group("agent"),
                "referer": match.group("referer"),
                "vhost": match.group("vhost"),
            },
        )