"""Rule loading and evaluation."""
import json
import re
from collections import defaultdict, deque
from pathlib import Path

REQUIRED = {"id", "title", "level", "mitre", "source", "where", "tests"}


def load_rules(folder):
    rules = []
    for path in sorted(Path(folder).glob("*.json")):
        rule = json.loads(path.read_text(encoding="utf-8"))
        missing = REQUIRED - rule.keys()
        if missing:
            raise ValueError(f"{path.name}: missing {sorted(missing)}")
        rules.append(rule)
    return rules


def matches(where, event):
    """Every field must match its regular expression (case-insensitive)."""
    return all(re.search(rx, str(event.get(k, "")), re.I) for k, rx in where.items())


def evaluate(rule, events):
    """Sliding-window threshold per group; `after` requires earlier events first."""
    group_by = rule.get("group_by", "src_ip")
    need = rule.get("count", 1)
    window = rule.get("window", 60)
    distinct = rule.get("distinct")
    after = rule.get("after")
    seen, before, alerts = defaultdict(deque), defaultdict(deque), []

    for e in sorted(events, key=lambda x: x["ts"]):
        key = e.get(group_by, "?")
        if after:
            q = before[key]
            while q and e["ts"] - q[0] > window:
                q.popleft()
            if matches(after["where"], e):
                q.append(e["ts"])
        if not matches(rule["where"], e):
            continue
        if after and len(before[key]) < after["count"]:
            continue
        hits = seen[key]
        hits.append(e)
        while e["ts"] - hits[0]["ts"] > window:
            hits.popleft()
        size = len({h.get(distinct) for h in hits}) if distinct else len(hits)
        if size >= need:
            alerts.append({"rule_id": rule["id"], "title": rule["title"], "level": rule["level"],
                           "mitre": rule["mitre"], "entity": str(key), "ts": e["ts"], "events": len(hits)})
            hits.clear()
    return alerts
