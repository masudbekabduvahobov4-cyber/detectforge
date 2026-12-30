"""CLI: validate | scan | coverage | serve"""
import argparse
import sys
from pathlib import Path

from . import engine, parsers, store, web


def validate(rules):
    """Each rule must fire on its `match` sample and stay quiet on `no_match`."""
    failed = 0
    for r in rules:
        hit = engine.evaluate(r, parsers.parse_lines(r["source"], r["tests"]["match"]))
        quiet = engine.evaluate(r, parsers.parse_lines(r["source"], r["tests"]["no_match"]))
        ok = bool(hit) and not quiet
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {r['id']}  {r['title']}")
    return failed


def main():
    p = argparse.ArgumentParser(prog="detectforge")
    p.add_argument("command", choices=["validate", "scan", "coverage", "serve"])
    p.add_argument("--rules", default="rules")
    p.add_argument("--logs", default="samples", help="folder with auth.log, web.log, windows.log")
    p.add_argument("--db", default="alerts.db")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8000)
    a = p.parse_args()

    if a.command == "serve":
        return web.serve(a.db, a.host, a.port)
    rules = engine.load_rules(a.rules)
    if a.command == "validate":
        sys.exit(1 if validate(rules) else 0)
    if a.command == "coverage":
        print("| ATT&CK | Rule | Level |\n|---|---|---|")
        for r in sorted(rules, key=lambda r: r["mitre"]):
            print(f"| {r['mitre']} | {r['title']} | {r['level']} |")
        return

    alerts = []
    for r in rules:
        log = Path(a.logs) / f"{r['source']}.log"
        if log.exists():
            lines = log.read_text(encoding="utf-8", errors="replace").splitlines()
            alerts += engine.evaluate(r, parsers.parse_lines(r["source"], lines))
    store.save(store.connect(a.db), alerts)
    for x in sorted(alerts, key=lambda x: x["ts"]):
        print(f"[{x['level'].upper()}] {x['title']} ({x['mitre']}) entity={x['entity']}")
    print(f"{len(alerts)} alerts saved to {a.db}")


if __name__ == "__main__":
    main()
