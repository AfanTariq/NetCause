from parsers.apache_parser import ApacheParser
from parsers.auth_parser import AuthParser


def test_apache_combined_line():
    line = '10.10.5.20 - - [12/Oct/2026:10:03:05 +0000] "GET /admin HTTP/1.1" 200 1534 "-" "Mozilla/5.0"'
    ev = ApacheParser().parse_line(line, "a.log", 1)
    assert ev.source_ip == "10.10.5.20"
    assert ev.event_type == "http_request"
    assert ev.timestamp.isoformat() == "2026-10-12T10:03:05+00:00"
    assert ev.extra["status"] == 200
    assert ev.extra["url"] == "/admin"
    assert ev.tz_assumed is False
    assert ev.raw_evidence == line


def test_apache_line_without_timezone_or_size():
    line = '192.168.1.10 - - [12/Oct/2026:10:15:32] "GET /login HTTP/1.1" 200'
    ev = ApacheParser().parse_line(line, "a.log", 7)
    assert ev is not None
    assert ev.tz_assumed is True
    assert ev.extra["url"] == "/login"
    assert ev.source_line == 7


def test_apache_malformed_line_returns_none():
    assert ApacheParser().parse_line("this is not a log line", "a.log", 1) is None


def test_auth_accepted_login():
    line = "Oct 12 10:05:45 server sshd[1234]: Accepted password for john from 10.10.5.20 port 50412 ssh2"
    ev = AuthParser(year=2026).parse_line(line, "auth.log", 3)
    assert ev.event_type == "login_success"
    assert ev.username == "john"
    assert ev.source_ip == "10.10.5.20"
    assert ev.host == "server"
    assert ev.timestamp.isoformat() == "2026-10-12T10:05:45+00:00"
    assert ev.tz_assumed is True


def test_auth_failed_login_invalid_user():
    line = "Oct 12 10:06:10 server sshd[1301]: Failed password for invalid user admin from 203.0.113.9 port 40022 ssh2"
    ev = AuthParser(year=2026).parse_line(line, "auth.log", 4)
    assert ev.event_type == "login_failure"
    assert ev.username == "admin"
    assert ev.source_ip == "203.0.113.9"


def test_auth_ignores_cron_noise():
    line = "Oct 12 10:08:00 server CRON[2001]: pam_unix(cron:session): session opened for user root by (uid=0)"
    assert AuthParser(year=2026).parse_line(line, "auth.log", 5) is None