"""Read-only dashboard built on the standard library."""
import json
from datetime import datetime, timezone
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import store

STYLE = ("body{font-family:system-ui;margin:2rem;background:#0d1117;color:#e6edf3}"
         "table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #30363d;padding:8px;text-align:left}"
         ".critical{color:#ff7b72}.high{color:#ffa657}.medium{color:#e3b341}")


def render(alerts):
    rows = ""
    for a in alerts:
        when = datetime.fromtimestamp(a["ts"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        rows += (f"<tr><td>{when}</td><td class='{escape(a['level'])}'>{escape(a['level'])}</td>"
                 f"<td>{escape(a['title'])}</td><td>{escape(a['mitre'])}</td><td>{escape(a['entity'])}</td></tr>")
    return (f"<!doctype html><meta charset='utf-8'><title>DetectForge</title><style>{STYLE}</style>"
            f"<h1>DetectForge: {len(alerts)} alerts</h1><table><tr><th>Time (UTC)</th><th>Level</th>"
            f"<th>Detection</th><th>ATT&amp;CK</th><th>Entity</th></tr>{rows}</table>")


def serve(db_path, host="127.0.0.1", port=8000):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            alerts = store.all_alerts(store.connect(db_path))
            if self.path == "/api/alerts":
                body, kind = json.dumps(alerts), "application/json"
            elif self.path == "/":
                body, kind = render(alerts), "text/html; charset=utf-8"
            else:
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.end_headers()
            self.wfile.write(body.encode())

    print(f"Dashboard: http://{host}:{port}")
    ThreadingHTTPServer((host, port), Handler).serve_forever()
