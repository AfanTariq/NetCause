"""OpenVPN log parser.

Handles these layouts:
  1. AIT style:   2022-01-15 06:26:40 user/1.2.3.4:5555 message
  2. AIT style:   2022-01-15 06:26:40 1.2.3.4:5555 [user] message
  3. Native:      Mon Oct 12 10:00:02 2026 user/1.2.3.4:5555 message
  4. Syslog:      Oct 12 10:00:02 host openvpn[12]: user/1.2.3.4:5555 message
"""
import re
from datetime import datetime

from core.normalization import UTC, parse_syslog_timestamp, split_syslog_line
from core.schema import NormalizedEvent
from parsers.base import BaseParser

AIT_TS_RE = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(?P<rest>.*)$")
OPENVPN_TS_RE = re.compile(
    r"^(?:\w{3}\s+)?(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<clock>\d{2}:\d{2}:\d{2})\s+(?P<year>\d{4})\s+(?P<rest>.*)$"
)
CLIENT_RE = re.compile(r"(?P<user>[^\s/\[\]]+)/(?P<ip>\d{1,3}(?:\.\d{1,3}){3}):(?P<port>\d+)")
BRACKET_RE = re.compile(r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3}):(?P<port>\d+) \[(?P<user>[^\]]+)\]")
LEARN_RE = re.compile(r"MULTI: Learn: (?P<vip>\S+) ->")
ANY_IP_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


def find_client(rest):
    """Return (user, ip) from either 'user/ip:port' or 'ip:port [user]'."""
    m = CLIENT_RE.search(rest)
    if m:
        return m["user"], m["ip"]
    m = BRACKET_RE.search(rest)
    if m:
        return m["user"], m["ip"]
    return None, None


class VpnParser(BaseParser):
    source_type = "vpn"

    def parse_line(self, line, source_file, line_no):
        ait = AIT_TS_RE.match(line)
        if ait:
            ts = datetime.strptime(ait["ts"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
            return self._from_rest(ait["rest"], ts, True, self.path_host, line, source_file, line_no)

        native = OPENVPN_TS_RE.match(line)
        if native:
            ts = datetime.strptime(
                f"{native['mon']} {native['day']} {native['clock']} {native['year']}", "%b %d %H:%M:%S %Y"
            ).replace(tzinfo=UTC)
            return self._from_rest(native["rest"], ts, True, self.path_host, line, source_file, line_no)

        header = split_syslog_line(line)
        if header and header["proc"].startswith("openvpn"):
            ts, assumed = parse_syslog_timestamp(header["ts"], self.year)
            return self._from_rest(header["msg"], ts, assumed, header["host"], line, source_file, line_no)
        return None

    def _from_rest(self, rest, timestamp, assumed, host, line, source_file, line_no):
        user, ip = find_client(rest)
        extra = {}

        if "Peer Connection Initiated" in rest and ip:
            event_type = "vpn_connect"
            description = f"VPN connection established for {user} from {ip}"
        elif "MULTI: Learn:" in rest and ip:
            learn = LEARN_RE.search(rest)
            if not learn:
                return None
            extra["vpn_ip"] = learn["vip"]
            event_type = "vpn_address_assigned"
            description = f"VPN address {learn['vip']} assigned to {user} (public {ip})"
        elif ("client-instance exiting" in rest or "SIGTERM" in rest or "Inactivity timeout" in rest) and ip:
            event_type = "vpn_disconnect"
            description = f"VPN session ended for {user} from {ip}"
        elif "AUTH_FAILED" in rest or "VERIFY ERROR" in rest or "TLS Error" in rest:
            if not ip:
                found = ANY_IP_RE.search(rest)
                ip = found.group(0) if found else None
            event_type = "vpn_auth_failure"
            description = f"VPN authentication failure from {ip or 'unknown address'}"
        else:
            return None

        return NormalizedEvent(
            timestamp=timestamp,
            source_type=self.source_type,
            event_type=event_type,
            description=description,
            raw_evidence=line,
            source_file=source_file,
            source_line=line_no,
            source_ip=ip,
            username=user if user and user != "UNDEF" else None,
            host=host,
            tz_assumed=assumed,
            extra=extra,
        )