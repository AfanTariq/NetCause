"""Suricata EVE JSON parser. Keeps IDS alerts only."""
import json
from datetime import datetime

from core.normalization import UTC, is_valid_ip
from core.schema import NormalizedEvent
from parsers.base import BaseParser


def _parse_ts(text):
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(text, fmt).astimezone(UTC)
        except ValueError:
            continue
    raise ValueError(text)


class SuricataParser(BaseParser):
    source_type = "suricata"

    def parse_line(self, line, source_file, line_no):
        if '"alert"' not in line:          # fast skip for stats, flow and dns lines
            return None
        rec = json.loads(line)
        if rec.get("event_type") != "alert":
            return None
        alert = rec.get("alert") or {}
        src, dst = rec.get("src_ip"), rec.get("dest_ip")
        signature = alert.get("signature", "unknown signature")
        severity = alert.get("severity")
        return NormalizedEvent(
            timestamp=_parse_ts(rec["timestamp"]),
            source_type=self.source_type,
            event_type="ids_alert",
            description=f"Suricata alert: {signature[:90]} (severity {severity})",
            raw_evidence=line,
            source_file=source_file,
            source_line=line_no,
            source_ip=src if src and is_valid_ip(src) else None,
            destination_ip=dst if dst and is_valid_ip(dst) else None,
            host=self.path_host,
            extra={"signature": signature, "signature_id": alert.get("signature_id"),
                   "category": alert.get("category"), "severity": severity,
                   "proto": rec.get("proto"), "dest_port": rec.get("dest_port"),
                   "action": alert.get("action")},
        )