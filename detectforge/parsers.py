"""Turn raw log lines into flat event dictionaries."""
import json
import re
from datetime import datetime

SSH = re.compile(r"^(\w{3}\s+\d+ [\d:]{8}) \S+ sshd\[\d+\]: (Failed|Accepted) \S+ for (?:invalid user )?(\S+) from (\S+)")
WEB = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (.*?) HTTP/[\d.]+" (\d{3})')


def parse_auth(line, year=2026):
    m = SSH.match(line)
    if not m:
        return None
    ts = datetime.strptime(f"{year} {m[1]}", "%Y %b %d %H:%M:%S")
    return {"ts": ts.timestamp(), "action": m[2].lower(), "user": m[3], "src_ip": m[4]}


def parse_web(line):
    m = WEB.match(line)
    if not m:
        return None
    ts = datetime.strptime(m[2], "%d/%b/%Y:%H:%M:%S %z")
    return {"ts": ts.timestamp(), "src_ip": m[1], "method": m[3], "path": m[4], "status": m[5]}


def parse_windows(line):
    """Windows Security events exported as one JSON object per line."""
    try:
        e = json.loads(line)
        e["ts"] = datetime.fromisoformat(e.pop("time").replace("Z", "+00:00")).timestamp()
        e["event_id"] = str(e["event_id"])
        return e
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


PARSERS = {"auth": parse_auth, "web": parse_web, "windows": parse_windows}


def parse_lines(source, lines):
    parse = PARSERS[source]
    return [e for e in (parse(line.strip()) for line in lines) if e]
