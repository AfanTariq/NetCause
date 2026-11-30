"""NetCause dashboard (Flask).

Run:      python app.py
Open:     http://127.0.0.1:5000
Other DB: $env:NETCAUSE_DB="netcause_demo.db"; python app.py
"""
import json
import os
import time
import tempfile
from flask import send_file
from core.evidence_sufficiency import assess, summarize
from reports.report_generator import build_report, write_json, write_pdf
from flask import Flask, abort, g, redirect, render_template, request, url_for
from jinja2 import DictLoader
from werkzeug.utils import secure_filename

from core.config import DEFAULT_DB_PATH, DEFAULT_SYSLOG_YEAR, PROJECT_ROOT
from core.correlation import latest_run_id, list_runs, run_correlation
from core.graph_builder import build_graph
from core.importer import import_evidence_file
from core.timeline import (build_timeline, count_events, get_event, get_event_links,
                           query_events, timezone_note)
from core.timeutil import to_bound
from database import db
from parsers import PARSERS
from ui.graph_view import render_graph_html

DB_PATH = os.environ.get("NETCAUSE_DB", str(DEFAULT_DB_PATH))
MAX_SCOPE_WITHOUT_DATES = 400_000

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024 * 1024

_c = db.connect(DB_PATH)
db.init_db(_c)
_c.close()

TEMPLATES = {
"base.html": """<!doctype html>
<html><head><meta charset="utf-8"><title>NetCause</title>
<style>
body{font-family:system-ui,Segoe UI,sans-serif;margin:0;background:#f5f6f8;color:#1f2933}
header{background:#14213d;color:#fff;padding:10px 20px;display:flex;gap:24px;align-items:center;flex-wrap:wrap}
header a{color:#cfd8ff;text-decoration:none;margin-right:14px}
main{padding:20px;max-width:1400px;margin:auto}
table{border-collapse:collapse;width:100%;background:#fff}
th,td{border-bottom:1px solid #e3e6ea;padding:6px 8px;text-align:left;font-size:13px;vertical-align:top}
th{background:#eef1f5}
.badge{color:#fff;border-radius:4px;padding:1px 6px;font-size:12px}
.b-apache{background:#3b82f6}.b-auth{background:#10b981}.b-dns{background:#f59e0b}.b-vpn{background:#8b5cf6}
.b-suricata{background:#475569}.b-firewall{background:#0ea5e9}
.card{background:#fff;padding:14px;border-radius:6px;margin-bottom:16px}
.filters{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;align-items:center}
.filters input,.filters select{padding:5px}
pre{background:#101820;color:#e6edf3;padding:10px;border-radius:6px;white-space:pre-wrap;word-break:break-all}
.bar{background:#3b82f6;height:14px}
.note{background:#fff7e0;border:1px solid #f0d58a;padding:8px;border-radius:6px;margin-bottom:12px}
.mono{font-family:Consolas,monospace;font-size:12px}
</style></head><body>
<header><b>NetCause</b>
<nav>
<a href="{{ url_for('overview', inv=inv) }}">Overview</a>
<a href="{{ url_for('events', inv=inv) }}">Events</a>
<a href="{{ url_for('timeline', inv=inv) }}">Timeline</a>
<a href="{{ url_for('graph', inv=inv) }}">Graph</a>
<a href="{{ url_for('import_page', inv=inv) }}">Import</a>
<a href="{{ url_for('sufficiency', inv=inv) }}">Sufficiency</a>
<a href="{{ url_for('report_page', inv=inv) }}">Report</a>
</nav>
<form method="get" action="{{ request.path }}" style="margin-left:auto">
<select name="inv" onchange="this.form.submit()">
{% for i in invs %}<option {{ 'selected' if i['name'] == inv }}>{{ i['name'] }}</option>{% endfor %}
</select></form>
</header>
<main>{% block body %}{% endblock %}</main></body></html>

{% macro filter_form(action, f, sources, inv, runs=none) %}
<form method="get" action="{{ action }}" class="filters">
<input type="hidden" name="inv" value="{{ inv }}">
<select name="source"><option value="">all sources</option>
{% for s in sources %}<option {{ 'selected' if f.get('source') == s }}>{{ s }}</option>{% endfor %}</select>
<input name="ip" placeholder="IP" value="{{ f.get('ip', '') }}">
<input name="user" placeholder="username" value="{{ f.get('user', '') }}">
<input name="etype" placeholder="event type" value="{{ f.get('etype', '') }}">
<input name="q" placeholder="text in description" value="{{ f.get('q', '') }}">
<input name="start" placeholder="start 2022-01-15 06:00" value="{{ f.get('start', '') }}">
<input name="end" placeholder="end" value="{{ f.get('end', '') }}">
{% if runs is not none %}
<select name="run">{% for r in runs %}<option value="{{ r.id }}" {{ 'selected' if f.get('run') == r.id|string }}>run {{ r.id }} ({{ r.window_seconds }}s)</option>{% endfor %}</select>
<label><input type="checkbox" name="linked" value="1" {{ 'checked' if f.get('linked') }}> only linked events</label>
{% endif %}
<button>Filter</button></form>
{% endmacro %}""",

"overview.html": """{% extends "base.html" %}
{% block body %}
<h2>Investigation: {{ inv }}</h2>
{% if request.args.get('error') %}<div class="note">{{ request.args.get('error') }}</div>{% endif %}
<div class="card"><b>{{ stats['n'] }}</b> events &nbsp; from <span class="mono">{{ stats['first'] }}</span> to <span class="mono">{{ stats['last'] }}</span></div>
<div class="card"><h3>Events by source</h3>
<table>{% for s in by_source %}<tr><td style="width:100px"><span class="badge b-{{ s['source_type'] }}">{{ s['source_type'] }}</span></td>
<td style="width:100px">{{ s['n'] }}</td><td><div class="bar" style="width:{{ (s['n'] / maxn * 100)|round }}%"></div></td></tr>{% endfor %}</table></div>
<div class="card"><h3>Run correlation</h3>
<form method="post" action="{{ url_for('correlate_route') }}" class="filters">
<input type="hidden" name="inv" value="{{ inv }}">
Window <select name="window"><option value="60">1 min</option><option value="300" selected>5 min</option><option value="900">15 min</option><option value="1800">30 min</option></select>
<input name="start" placeholder="scope start 2022-01-15 06:00"><input name="end" placeholder="scope end">
{% for s in by_source %}<label><input type="checkbox" name="sources" value="{{ s['source_type'] }}" checked> {{ s['source_type'] }}</label>{% endfor %}
<button>Run</button></form>
<p>Large investigations need a start and end. Correlating hundreds of thousands of events at once is slow and produces too many links to read.</p>
{% if runs %}<table><tr><th>Run</th><th>Created</th><th>Window</th><th>Scope</th><th>Events</th><th>Relationships</th><th></th></tr>
{% for r in runs %}<tr><td>{{ r.id }}</td><td>{{ r.created_at }}</td><td>{{ r.window_seconds }}s</td>
<td class="mono">{{ r.scope_start or 'all' }} to {{ r.scope_end or 'all' }}</td><td>{{ r.events_in_scope }}</td><td>{{ r.relationships }}</td>
<td><a href="{{ url_for('timeline', inv=inv, run=r.id, linked=1) }}">timeline</a> | <a href="{{ url_for('graph', inv=inv, run=r.id) }}">graph</a></td></tr>{% endfor %}</table>{% endif %}</div>
<div class="card"><h3>Evidence files and integrity hashes</h3>
<table><tr><th>File</th><th>Source</th><th>SHA-256</th><th>Lines</th><th>Events</th><th>Unrecognized</th></tr>
{% for f in files %}<tr><td>{{ f['filename'] }}</td><td>{{ f['source_type'] }}</td><td class="mono" title="{{ f['sha256'] }}">{{ f['sha256'][:24] }}...</td>
<td>{{ f['lines_total'] }}</td><td>{{ f['events_parsed'] }}</td><td>{{ f['lines_unrecognized'] }}</td></tr>{% endfor %}</table></div>
{% endblock %}""",

"events.html": """{% extends "base.html" %}
{% from "base.html" import filter_form %}
{% block body %}
<h2>Event explorer</h2>
{{ filter_form(url_for('events'), args, sources, inv) }}
<p>{{ total }} matching events. Page {{ page }}.
{% if page > 1 %}<a href="{{ url_for('events', **dict(args, inv=inv, page=page - 1)) }}">previous</a>{% endif %}
{% if page * 100 < total %}<a href="{{ url_for('events', **dict(args, inv=inv, page=page + 1)) }}">next</a>{% endif %}</p>
<table><tr><th>ID</th><th>Time (UTC)</th><th>Source</th><th>Type</th><th>IP</th><th>User</th><th>Description</th></tr>
{% for e in events %}<tr>
<td><a href="{{ url_for('event_detail', event_id=e.id, inv=inv) }}">{{ e.id }}</a></td>
<td class="mono">{{ e.timestamp[:19].replace('T', ' ') }}{{ '*' if e.tz_assumed }}</td>
<td><span class="badge b-{{ e.source_type }}">{{ e.source_type }}</span></td><td>{{ e.event_type }}</td>
<td>{{ e.source_ip or '' }}</td><td>{{ e.username or '' }}</td><td>{{ e.description[:110] }}</td></tr>{% endfor %}</table>
<p>* no timezone in the source log, UTC assumed.</p>
{% endblock %}""",

"timeline.html": """{% extends "base.html" %}
{% from "base.html" import filter_form %}
{% block body %}
<h2>Incident timeline</h2>
{{ filter_form(url_for('timeline'), request.args, sources, inv, runs) }}
<p>{{ total }} matching events, showing the first {{ events|length }} in time order.
{% if not run_id %}No correlation run exists yet. Create one on the Overview page.{% else %}Relationships from run {{ run_id }}.{% endif %}</p>
{% if note %}<div class="note">{{ note }}</div>{% endif %}
<table><tr><th>Time (UTC)</th><th>Source</th><th>Type</th><th>IP</th><th>User</th><th>Description</th><th>Links</th></tr>
{% for e in events %}<tr>
<td class="mono"><a href="{{ url_for('event_detail', event_id=e.id, inv=inv, run=run_id) }}">{{ e.timestamp[:19].replace('T', ' ') }}{{ '*' if e.tz_assumed }}</a></td>
<td><span class="badge b-{{ e.source_type }}">{{ e.source_type }}</span></td><td>{{ e.event_type }}</td>
<td>{{ e.source_ip or '' }}</td><td>{{ e.username or '' }}</td><td>{{ e.description[:100] }}</td>
<td title="{{ e.links[0].reason if e.links }}">{{ e.links|length or '' }}</td></tr>{% endfor %}</table>
{% endblock %}""",

"event.html": """{% extends "base.html" %}
{% block body %}
<h2>Event {{ ev.id }}</h2>
<div class="card"><table>
<tr><th>Timestamp (UTC)</th><td class="mono">{{ ev.timestamp }}{% if ev.tz_assumed %} (no timezone in the source log, UTC assumed){% endif %}</td></tr>
<tr><th>Source</th><td>{{ ev.source_type }}</td></tr><tr><th>Event type</th><td>{{ ev.event_type }}</td></tr>
<tr><th>Source IP</th><td>{{ ev.source_ip or '' }}</td></tr><tr><th>Destination IP</th><td>{{ ev.destination_ip or '' }}</td></tr>
<tr><th>Username</th><td>{{ ev.username or '' }}</td></tr><tr><th>Host</th><td>{{ ev.host or '' }}</td></tr>
<tr><th>Description</th><td>{{ ev.description }}</td></tr>
<tr><th>Evidence file</th><td class="mono">{{ ev.source_file }} (line {{ ev.source_line }})</td></tr>
<tr><th>File SHA-256</th><td class="mono">{{ ev.file_sha256 }}</td></tr></table></div>
<h3>Original evidence</h3><pre>{{ ev.raw_evidence }}</pre>
{% if extra_text %}<h3>Parsed fields</h3><pre>{{ extra_text }}</pre>{% endif %}
<h3>Relationships{% if run_id %} (run {{ run_id }}){% endif %}</h3>
{% if links %}<table><tr><th>Direction</th><th>Other event</th><th>Category</th><th>Score</th><th>Gap</th><th>Why</th></tr>
{% for l in links %}<tr><td>{{ l.direction }}</td>
<td><a href="{{ url_for('event_detail', event_id=l.other_id, inv=inv, run=run_id) }}">{{ l.other_id }}</a>
<span class="badge b-{{ l.source_type }}">{{ l.source_type }}</span> {{ l.description[:70] }}</td>
<td>{{ l.category }}</td><td>{{ l.score }}</td><td>{{ l.time_diff_seconds|round|int }}s</td><td>{{ l.reason }}</td></tr>{% endfor %}</table>
{% else %}<p>No relationships recorded for this event.</p>{% endif %}
{% endblock %}""",

"graph.html": """{% extends "base.html" %}
{% block body %}
<h2>Relationship graph</h2>
<form method="get" class="filters">
<input type="hidden" name="inv" value="{{ inv }}">
<select name="run">{% for r in runs %}<option value="{{ r.id }}" {{ 'selected' if args.get('run') == r.id|string }}>run {{ r.id }} ({{ r.window_seconds }}s)</option>{% endfor %}</select>
min score <input name="min_score" size="4" value="{{ args.get('min_score', 0) }}">
IP <input name="ip" value="{{ args.get('ip', '') }}">
max links <input name="max" size="4" value="{{ args.get('max', 150) }}">
<button>Apply</button></form>
{% if runs %}<iframe src="{{ url_for('graph_frame', **args) }}" style="width:100%;height:75vh;border:1px solid #ccc;background:#fff"></iframe>
{% else %}<p>No correlation run yet. Create one on the Overview page.</p>{% endif %}
{% endblock %}""",

"import.html": """{% extends "base.html" %}
{% block body %}
<h2>Import evidence</h2>
<div class="card"><form method="post" enctype="multipart/form-data">
<p>Investigation name <input name="inv_name" value="{{ inv or 'Investigation-001' }}"> &nbsp;
Source <select name="source"><option value="">auto-detect</option>{% for p in parsers %}<option>{{ p }}</option>{% endfor %}</select> &nbsp;
Year for syslog timestamps <input name="year" size="5" value="{{ year }}"></p>
<p><input type="file" name="files" multiple> <button>Upload and import</button></p></form>
<p>Files are hashed with SHA-256 and kept under data/uploads. Re-importing identical content is skipped.</p></div>
{% if results %}<table><tr><th>File</th><th>Status</th><th>Source</th><th>Events</th><th>Lines</th><th>SHA-256</th></tr>
{% for r in results %}<tr><td>{{ r.path.split('\\\\')[-1] }}</td><td>{{ r.status }} {{ r.error or '' }}</td><td>{{ r.source_type or '' }}</td>
<td>{{ r.events or '' }}</td><td>{{ r.lines or '' }}</td><td class="mono">{{ (r.sha256 or '')[:20] }}</td></tr>{% endfor %}</table>{% endif %}
{% endblock %}""",
"sufficiency.html": """{% extends "base.html" %}
{% block body %}
<h2>Evidence sufficiency</h2>
<form method="get" class="filters"><input type="hidden" name="inv" value="{{ inv }}">
<select name="run">{% for r in runs %}<option value="{{ r.id }}" {{ 'selected' if run_id == r.id }}>run {{ r.id }}</option>{% endfor %}</select>
<input name="start" placeholder="start 2022-01-18 11:58" value="{{ request.args.get('start', '') }}">
<input name="end" placeholder="end" value="{{ request.args.get('end', '') }}"><button>Assess</button></form>
<div class="card">{{ summary }}</div>
<table><tr><th>Question</th><th>Result</th><th>Evidence</th><th>Limit</th></tr>
{% for i in items %}<tr><td>{{ i.question }}</td><td><b>{{ i.status }}</b></td><td>{{ i.evidence }}</td><td>{{ i.missing }}</td></tr>{% endfor %}</table>
<p>Unsupported means these logs cannot answer the question. It does not mean the event did not happen.</p>
{% endblock %}""",

"report.html": """{% extends "base.html" %}
{% block body %}
<h2>Forensic report</h2>
{% if request.args.get('error') %}<div class="note">{{ request.args.get('error') }}</div>{% endif %}
<div class="card"><form method="get" action="{{ url_for('report_download') }}" class="filters">
<input type="hidden" name="inv" value="{{ inv }}">
Run <select name="run">{% for r in runs %}<option value="{{ r.id }}">run {{ r.id }}</option>{% endfor %}</select>
<input name="start" placeholder="scope start 2022-01-18 11:58"><input name="end" placeholder="scope end">
Format <select name="fmt"><option value="pdf">PDF</option><option value="json">JSON</option></select>
<button>Generate and download</button></form>
<p>The report lists evidence files with SHA-256 hashes, relationships with reasons, the sufficiency assessment and the limitations. It uses the words correlated and associated, never proven.</p></div>
{% endblock %}""",
}
app.jinja_env.loader = DictLoader(TEMPLATES)


@app.before_request
def load_context():
    g.conn = db.connect(DB_PATH)
    g.invs = g.conn.execute("SELECT id, name FROM investigations ORDER BY id").fetchall()
    wanted = request.values.get("inv")
    chosen = next((r for r in g.invs if r["name"] == wanted), None) or (g.invs[0] if g.invs else None)
    g.inv_id = chosen["id"] if chosen else None
    g.inv_name = chosen["name"] if chosen else None


@app.teardown_appcontext
def close_conn(exc):
    conn = g.pop("conn", None)
    if conn:
        conn.close()


@app.context_processor
def inject():
    return {"inv": getattr(g, "inv_name", None), "invs": getattr(g, "invs", [])}


def need_inv():
    return redirect(url_for("import_page")) if g.inv_id is None else None


def bound(value):
    try:
        return to_bound(value)
    except (ValueError, TypeError):
        return None


def csv(key):
    raw = request.args.get(key, "").strip()
    return [x.strip() for x in raw.split(",") if x.strip()] or None


def filters_from_request():
    return dict(ips=csv("ip"), usernames=csv("user"), sources=csv("source"), event_types=csv("etype"),
                start=bound(request.args.get("start")), end=bound(request.args.get("end")),
                text=request.args.get("q", "").strip() or None)


def source_names():
    return [r["source_type"] for r in db.count_events_by_source(g.conn, g.inv_id)]


@app.route("/")
def overview():
    if (r := need_inv()):
        return r
    by_source = db.count_events_by_source(g.conn, g.inv_id)
    stats = g.conn.execute("SELECT COUNT(*) AS n, MIN(timestamp) AS first, MAX(timestamp) AS last "
                           "FROM events WHERE investigation_id = ?", (g.inv_id,)).fetchone()
    return render_template("overview.html", stats=stats, by_source=by_source,
                           maxn=max([s["n"] for s in by_source] or [1]),
                           files=db.list_evidence_files(g.conn, g.inv_id),
                           runs=list_runs(g.conn, g.inv_id))


@app.route("/events")
def events():
    if (r := need_inv()):
        return r
    page = max(request.args.get("page", 1, type=int), 1)
    f = filters_from_request()
    total = count_events(g.conn, g.inv_id, **f)
    rows = query_events(g.conn, g.inv_id, limit=100, offset=(page - 1) * 100, **f)
    return render_template("events.html", events=rows, total=total, page=page,
                           args=request.args.to_dict(), sources=source_names())


@app.route("/timeline")
def timeline():
    if (r := need_inv()):
        return r
    f = filters_from_request()
    run_id = request.args.get("run", type=int) or latest_run_id(g.conn, g.inv_id)
    if request.args.get("linked") and run_id:
        f["linked_run"] = run_id
    total = count_events(g.conn, g.inv_id, **f)
    rows = build_timeline(g.conn, g.inv_id, run_id=run_id, limit=300, **f)
    return render_template("timeline.html", events=rows, total=total, run_id=run_id,
                           runs=list_runs(g.conn, g.inv_id), note=timezone_note(rows),
                           sources=source_names())


@app.route("/event/<int:event_id>")
def event_detail(event_id):
    ev = get_event(g.conn, event_id)
    if not ev:
        abort(404)
    run_id = request.args.get("run", type=int) or (latest_run_id(g.conn, g.inv_id) if g.inv_id else None)
    extra_text = json.dumps(ev["extra"], indent=2) if ev["extra"] else ""
    return render_template("event.html", ev=ev, extra_text=extra_text, run_id=run_id,
                           links=get_event_links(g.conn, event_id, run_id))


@app.route("/graph")
def graph():
    if (r := need_inv()):
        return r
    return render_template("graph.html", runs=list_runs(g.conn, g.inv_id), args=request.args.to_dict())


@app.route("/graph/frame")
def graph_frame():
    run_id = request.args.get("run", type=int) or latest_run_id(g.conn, g.inv_id)
    if not run_id:
        return "No correlation run yet."
    data = build_graph(g.conn, g.inv_id, run_id, min_score=request.args.get("min_score", 0, type=int),
                       ip=request.args.get("ip") or None,
                       max_relationships=request.args.get("max", 150, type=int))
    return render_graph_html(data, f"NetCause graph, run {run_id}")


@app.route("/correlate", methods=["POST"])
def correlate_route():
    if (r := need_inv()):
        return r
    window = request.form.get("window", type=int) or 300
    start, end = bound(request.form.get("start")), bound(request.form.get("end"))
    sources = request.form.getlist("sources") or None
    size = count_events(g.conn, g.inv_id, sources=sources, start=start, end=end)
    if size > MAX_SCOPE_WITHOUT_DATES and not (start and end):
        return redirect(url_for("overview", inv=g.inv_name,
                                error=f"{size} events in scope. Set a start and end time first."))
    res = run_correlation(g.conn, g.inv_id, window, start, end, sources)
    return redirect(url_for("timeline", inv=g.inv_name, run=res["run_id"], linked=1,
                            start=request.form.get("start") or None, end=request.form.get("end") or None))


@app.route("/import", methods=["GET", "POST"])
def import_page():
    results = []
    if request.method == "POST":
        name = request.form.get("inv_name", "").strip() or "Investigation-001"
        source = request.form.get("source") or None
        year = request.form.get("year", type=int) or DEFAULT_SYSLOG_YEAR
        inv_id = db.get_or_create_investigation(g.conn, name)
        folder = PROJECT_ROOT / "data" / "uploads" / str(int(time.time()))
        folder.mkdir(parents=True, exist_ok=True)
        for f in request.files.getlist("files"):
            if not f.filename:
                continue
            dest = folder / secure_filename(f.filename)
            f.save(dest)
            results.append(import_evidence_file(g.conn, inv_id, dest, source_type=source, year=year))
        g.inv_name = name
    return render_template("import.html", results=results, parsers=sorted(PARSERS), year=DEFAULT_SYSLOG_YEAR)
@app.route("/sufficiency")
def sufficiency():
    if (r := need_inv()):
        return r
    run_id = request.args.get("run", type=int) or latest_run_id(g.conn, g.inv_id)
    items = assess(g.conn, g.inv_id, run_id, bound(request.args.get("start")), bound(request.args.get("end")))
    return render_template("sufficiency.html", items=items, summary=summarize(items), run_id=run_id,
                           runs=list_runs(g.conn, g.inv_id))


@app.route("/report/download")
def report_download():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    run_id = request.args.get("run", type=int)
    try:
        report = build_report(g.conn, g.inv_id, g.inv_name, run_id,
                              bound(request.args.get("start")), bound(request.args.get("end")))
        fmt = request.args.get("fmt", "pdf")
        path = os.path.join(tempfile.mkdtemp(), f"netcause_report.{fmt}")
        (write_json if fmt == "json" else write_pdf)(report, path)
        return send_file(path, as_attachment=True)
    except Exception as exc:
        return redirect(url_for("report_page", inv=g.inv_name, error=f"Report failed: {exc}"))


@app.route("/report")
def report_page():
    if (r := need_inv()):
        return r
    return render_template("report.html", runs=list_runs(g.conn, g.inv_id))

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)