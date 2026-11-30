"""Firewall packet log parser: iptables LOG and UFW kernel messages (syslog format)."""
import re

from core.normalization import is_valid_ip, parse_syslog_timestamp, split_syslog_line
from core.schema import NormalizedEvent
from parsers.base import BaseParser

SRC_RE = re.compile(r"\bSRC=(?P<v>\S+)")
DST_RE = re.compile(r"\bDST=(?P<v>\S+)")
PROTO_RE = re.compile(r"\bPROTO=(?P<v>\S+)")
SPT_RE = re.compile(r"\bSPT=(?P<v>\d+)")
DPT_RE = re.compile(r"\bDPT=(?P<v>\d+)")


class FirewallParser(BaseParser):
    source_type = "firewall"

    def parse_line(self, line, source_file, line_no):
        if "SRC=" not in line or "DST=" not in line:
            return None
        header = split_syslog_line(line)
        if not header:
            return None
        msg = header["msg"]
        src, dst = SRC_RE.search(msg), DST_RE.search(msg)
        if not src or not dst:
            return None
        upper = msg.upper()
        if any(w in upper for w in ("DROP", "BLOCK", "REJECT", "DENY")):
            action, event_type = "block", "fw_block"
        elif any(w in upper for w in ("ACCEPT", "ALLOW")):
            action, event_type = "allow", "fw_allow"
        else:
            action, event_type = "log", "fw_log"
        proto = (PROTO_RE.search(msg) or [None, None])[1] if PROTO_RE.search(msg) else None
        dpt = DPT_RE.search(msg)
        timestamp, assumed = parse_syslog_timestamp(header["ts"], self.year)
        src_ip, dst_ip = src["v"], dst["v"]
        return NormalizedEvent(
            timestamp=timestamp,
            source_type=self.source_type,
            event_type=event_type,
            description=f"Firewall {action}: {src_ip} -> {dst_ip}"
                        f"{':' + dpt['v'] if dpt else ''} {proto or ''}".strip(),
            raw_evidence=line,
            source_file=source_file,
            source_line=line_no,
            source_ip=src_ip if is_valid_ip(src_ip) else None,
            destination_ip=dst_ip if is_valid_ip(dst_ip) else None,
            host=header["host"],
            tz_assumed=assumed,
            extra={"action": action, "proto": proto,
                   "src_port": int(SPT_RE.search(msg)["v"]) if SPT_RE.search(msg) else None,
                   "dst_port": int(dpt["v"]) if dpt else None},
        )