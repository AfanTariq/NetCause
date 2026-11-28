"""Linux authentication log parser (sshd, sudo, su, login). Also reads logstash JSON wrappers."""
import json
import re

from core.normalization import is_valid_ip, parse_syslog_timestamp, split_syslog_line
from core.schema import NormalizedEvent
from parsers.base import BaseParser

AUTH_PROCS = {"sshd", "sudo", "su", "login", "systemd-logind"}

ACCEPTED_RE = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
FAILED_RE = re.compile(r"Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
INVALID_RE = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>\S+)")
SESSION_RE = re.compile(r"session (?P<state>opened|closed) for user (?P<user>[^\s(]+)")
SUDO_RE = re.compile(r"^\s*(?P<user>\S+)\s*:.*COMMAND=(?P<command>.*)$")


class AuthParser(BaseParser):
    source_type = "auth"

    def parse_line(self, line, source_file, line_no):
        text = line
        if line.lstrip().startswith("{"):  # logstash JSON wrapper
            try:
                text = json.loads(line).get("message")
            except ValueError:
                return None
            if not text:
                return None
        header = split_syslog_line(text)
        if not header or header["proc"] not in AUTH_PROCS:
            return None
        timestamp, assumed = parse_syslog_timestamp(header["ts"], self.year)
        proc, msg = header["proc"], header["msg"]

        def make(event_type, description, ip=None, user=None, **extra):
            if ip is not None and not is_valid_ip(ip):
                ip = None
            extra.update(process=proc, pid=header["pid"])
            return NormalizedEvent(
                timestamp=timestamp,
                source_type=self.source_type,
                event_type=event_type,
                description=description,
                raw_evidence=line,
                source_file=source_file,
                source_line=line_no,
                source_ip=ip,
                username=user,
                host=header["host"],
                tz_assumed=assumed,
                extra=extra,
            )

        if proc == "sshd":
            m = ACCEPTED_RE.search(msg)
            if m:
                return make("login_success",
                            f"Successful {m['method']} login for {m['user']} from {m['ip']}",
                            m["ip"], m["user"], method=m["method"], port=int(m["port"]))
            m = FAILED_RE.search(msg)
            if m:
                return make("login_failure",
                            f"Failed {m['method']} login for {m['user']} from {m['ip']}",
                            m["ip"], m["user"], method=m["method"], port=int(m["port"]))
            m = INVALID_RE.search(msg)
            if m:
                return make("invalid_user",
                            f"Login attempt with non-existent user '{m['user']}' from {m['ip']}",
                            m["ip"], m["user"] or None)

        if proc == "sudo":
            m = SUDO_RE.match(msg)
            if m:
                return make("sudo_command", f"{m['user']} ran sudo: {m['command'].strip()}",
                            user=m["user"], command=m["command"].strip())

        m = SESSION_RE.search(msg)
        if m:
            return make(f"session_{m['state']}", f"Session {m['state']} for {m['user']} ({proc})", user=m["user"])

        return None