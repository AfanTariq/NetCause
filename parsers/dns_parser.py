"""DNS query log parser: dnsmasq (with or without hostname) and BIND query logs."""
import re
from datetime import datetime

from core.normalization import UTC, is_valid_ip, parse_syslog_timestamp, split_syslog_line
from core.schema import NormalizedEvent
from parsers.base import BaseParser

DNSMASQ_RE = re.compile(r"^query\[(?P<qtype>[^\]]+)\] (?P<domain>\S+) from (?P<ip>\S+)")

# AIT dnsmasq lines have no hostname: "Jan 14 08:16:58 dnsmasq[14460]: query[A] ..."
DNSMASQ_HOSTLESS_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+dnsmasq\[\d+\]:\s+(?P<msg>.*)$"
)

BIND_FILE_RE = re.compile(
    r"^(?P<ts>\d{1,2}-\w{3}-\d{4} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(?:queries:\s+)?(?:info:\s+)?(?P<msg>client .*)$"
)
BIND_MSG_RE = re.compile(
    r"client (?:@0x[0-9a-fA-F]+ )?(?P<ip>[0-9a-fA-F\.:]+)#(?P<port>\d+) \((?P<qname>[^)]*)\): "
    r"(?:view \S+: )?query: (?P<domain>\S+) IN (?P<qtype>\S+)"
)


def _parse_bind_timestamp(text):
    for fmt in ("%d-%b-%Y %H:%M:%S.%f", "%d-%b-%Y %H:%M:%S"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    raise ValueError(text)


class DnsParser(BaseParser):
    source_type = "dns"

    def parse_line(self, line, source_file, line_no):
        bind = BIND_FILE_RE.match(line)
        if bind:
            m = BIND_MSG_RE.search(bind["msg"])
            if not m:
                return None
            return self._make(_parse_bind_timestamp(bind["ts"]), True, m["ip"], m["domain"],
                              m["qtype"], self.path_host, line, source_file, line_no)

        hostless = DNSMASQ_HOSTLESS_RE.match(line)
        if hostless:
            m = DNSMASQ_RE.match(hostless["msg"])
            if not m:
                return None
            ts, assumed = parse_syslog_timestamp(hostless["ts"], self.year)
            return self._make(ts, assumed, m["ip"], m["domain"], m["qtype"],
                              self.path_host, line, source_file, line_no)

        header = split_syslog_line(line)
        if not header:
            return None
        proc = header["proc"]
        if proc.startswith("dnsmasq"):
            m = DNSMASQ_RE.match(header["msg"])
        elif proc.startswith("named"):
            m = BIND_MSG_RE.search(header["msg"])
        else:
            return None
        if not m:
            return None
        timestamp, assumed = parse_syslog_timestamp(header["ts"], self.year)
        return self._make(timestamp, assumed, m["ip"], m["domain"], m["qtype"],
                          header["host"], line, source_file, line_no)

    def _make(self, timestamp, assumed, ip, domain, qtype, host, line, source_file, line_no):
        if not is_valid_ip(ip):
            return None
        domain = domain.lower().rstrip(".")
        return NormalizedEvent(
            timestamp=timestamp,
            source_type=self.source_type,
            event_type="dns_query",
            description=f"DNS {qtype} query for {domain[:100]}",
            raw_evidence=line,
            source_file=source_file,
            source_line=line_no,
            source_ip=ip,
            host=host,
            tz_assumed=assumed,
            extra={"domain": domain, "qtype": qtype},
        )