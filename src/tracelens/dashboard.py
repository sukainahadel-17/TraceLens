"""Generate an offline, self-contained HTML investigation report."""
from collections import Counter
from html import escape
from pathlib import Path


def render_dashboard(report: dict) -> str:
    """Escape all evidence-derived fields before embedding in HTML."""
    evidence = report["evidence"]
    events = report["timeline"]
    alerts = report["alerts"]
    counts = Counter(event["event_type"] for event in events)
    def safe(value):
        return escape(str(value), quote=True)
    rows = "\n".join(
        "<tr>" + "".join(f"<td>{safe(event.get(key, ''))}</td>"
        for key in ("timestamp", "host", "source_ip", "event_type")) + "</tr>"
        for event in events
    )
    alert_rows = "\n".join(
        "<tr>" + "".join(f"<td>{safe(alert.get(key, ''))}</td>"
        for key in ("rule", "host", "source_ip", "count", "reason")) + "</tr>"
        for alert in alerts
    ) or '<tr><td colspan="5">No alerts generated for this sample.</td></tr>'
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>TraceLens | Investigation Report</title>
<style>
:root{color-scheme:dark;font-family:Inter,system-ui,Arial,sans-serif}
*{box-sizing:border-box}body{margin:0;background:#0b1220;color:#e5edf8}
header{padding:40px max(24px,7vw);background:linear-gradient(120deg,#12283a,#102d36)}
h1{margin:4px 0;font-size:36px;letter-spacing:-1px}h2{font-size:19px}
.kicker{color:#55e3c3;font-size:12px;letter-spacing:3px;font-weight:700}
.subtitle{color:#a9bacd}main{max-width:1200px;margin:auto;padding:28px 22px}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px}
.metric,.panel{background:#142236;border:1px solid #293a50;border-radius:14px;padding:20px}
.metric strong{display:block;font-size:31px;margin-top:8px;color:#60e9cb}
.metric span{font-size:12px;color:#a9bacd}section{margin-top:24px}
table{width:100%;border-collapse:collapse;font-size:13px;text-align:left}
th,td{padding:12px;border-bottom:1px solid #304056;overflow-wrap:anywhere}
th{color:#a9bacd} .scroll{overflow-x:auto}.hash{overflow-wrap:anywhere;font-family:monospace}
.note{color:#f6d38c;font-size:13px}footer{color:#91a3b8;padding:24px 0;font-size:12px}
</style></head><body>
<header><div class="kicker">TRACELENS / DIGITAL FORENSICS</div><h1>Investigation overview</h1>
<div class="subtitle">Offline evidence integrity and explainable SOC triage</div></header>
<main><div class="metrics">
<div class="metric"><span>EVENTS ANALYZED</span><strong>""" + safe(len(events)) + """</strong></div>
<div class="metric"><span>ALERTS GENERATED</span><strong>""" + safe(len(alerts)) + """</strong></div>
<div class="metric"><span>FAILED LOGINS</span><strong>""" + safe(counts.get("login_failed", 0)) + """</strong></div>
<div class="metric"><span>HOSTS OBSERVED</span><strong>""" + safe(len({e["host"] for e in events})) + """</strong></div>
</div><section class="panel"><h2>Evidence integrity</h2><p>File: """ + safe(evidence["filename"]) + """</p>
<p>SHA-256:</p><p class="hash">""" + safe(evidence["sha256"]) + """</p></section>
<section class="panel"><h2>Detection findings</h2><div class="scroll"><table><thead>
<tr><th>Rule</th><th>Host</th><th>Source IP</th><th>Count</th><th>Reason</th></tr></thead>
<tbody>""" + alert_rows + """</tbody></table></div></section>
<section class="panel"><h2>Event timeline</h2><div class="scroll"><table><thead>
<tr><th>Timestamp (UTC)</th><th>Host</th><th>Source IP</th><th>Event</th></tr></thead>
<tbody>""" + rows + """</tbody></table></div></section>
<footer><p class="note">Detection alerts are indicators requiring analyst validation, not proof of compromise.</p>
Generated locally by TraceLens. Synthetic example data only.</footer></main></body></html>"""


def save_dashboard(report: dict, path: Path) -> None:
    path.write_text(render_dashboard(report), encoding="utf-8")
