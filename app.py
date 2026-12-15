"""NetCause dashboard (Flask).

Run:      python app.py
Open:     http://127.0.0.1:5000
Other DB: $env:NETCAUSE_DB="netcause_demo.db"; python app.py
"""
import json
import os
from io import BytesIO
from uuid import uuid4
from core import perf

from flask import (Flask, Response, abort, g, jsonify, redirect, render_template, request,
                   send_file, url_for)
from jinja2 import DictLoader
from werkzeug.utils import secure_filename

from core.config import DEFAULT_DB_PATH, DEFAULT_SYSLOG_YEAR, PROJECT_ROOT
from core.correlation import latest_run_id, list_runs
from core.correlation_jobs import CorrelationJobs
from core.evidence_sufficiency import assess, summarize
from core.evidence_views import experiment_rows, missing_evidence, missing_lines, visibility
from core.graph_builder import build_graph
from core.importer import import_evidence_file
from core.sufficiency_view import enrich
from core.timeline import (activity_buckets, annotate_order, build_timeline, count_events,
                           get_event, get_event_links, previous_event_gap, query_events,
                           timezone_note)
from core.timeutil import to_bound
from database import db
from parsers import PARSERS
from reports.report_generator import build_report, write_pdf
from ui.graph_view import render_graph_html
# imports: add
from core.shared import answerability as shared_answerability


DB_PATH = os.environ.get("NETCAUSE_DB", str(DEFAULT_DB_PATH))
MAX_SCOPE_WITHOUT_DATES = 400_000
correlations = CorrelationJobs(DB_PATH, MAX_SCOPE_WITHOUT_DATES)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024 * 1024

_c = db.connect(DB_PATH)
db.init_db(_c)
_c.close()

CAT_NOTES = {
    "direct_identifier": "A shared identifier, such as a VPN tunnel address, links the records.",
    "multi_field": "More than one attribute matches, for example IP and account.",
    "single_field": "One attribute matches, usually an IP address.",
    "temporal_association": "Timing only. No shared identifier, so the events may be unrelated.",
}

FORMAT_HELP = {
    "apache": "Apache or Nginx access log, common or combined format, optional virtual-host prefix.",
    "auth": "Linux auth.log (sshd, sudo, su and session records). Logstash JSON wrappers are accepted.",
    "dns": "dnsmasq and BIND query logs.",
    "vpn": "OpenVPN server logs.",
    "suricata": "Suricata EVE JSON. Alert records only. Choose this source manually, because the first lines are usually statistics.",
    "firewall": "iptables or UFW kernel log lines that contain SRC= and DST=.",
}

REPORT_SECTIONS = [("inventory", "Evidence inventory and hashes"), ("relationships", "Relationships"),
                   ("timeline", "Timeline of linked events"), ("answerability", "Answerability"),
                   ("missing", "Missing evidence")]

TEMPLATES = {
"base.html": """{% macro icon(n) %}<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
{% if n == 'home' %}<path d="M3 11l9-8 9 8v10a1 1 0 0 1-1 1h-5v-7H9v7H4a1 1 0 0 1-1-1z"/>
{% elif n == 'list' %}<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>
{% elif n == 'clock' %}<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>
{% elif n == 'graph' %}<circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="8" r="2.5"/><circle cx="12" cy="18" r="2.5"/><path d="M8 7l8 1M7 8l4 8M17 10l-4 6"/>
{% elif n == 'upload' %}<path d="M12 16V4M7 9l5-5 5 5M4 20h16"/>
{% elif n == 'check' %}<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/>
{% elif n == 'file' %}<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8zM14 3v5h5M9 13h6M9 17h6"/>
{% elif n == 'eye' %}<path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>
{% elif n == 'alert' %}<path d="M12 3l10 18H2z"/><path d="M12 10v5M12 18h.01"/>
{% endif %}</svg>{% endmacro %}
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetCause</title>
<link rel="stylesheet" href="{{ url_for('static', filename='netcause.css') }}">
</head><body>
<div class="shell">
<aside class="side">
<div class="brand">NetCause<small>Incident reconstruction</small></div>
<nav>
<div class="nav-group">Investigation</div>
<a class="nav-item {{ 'active' if request.endpoint == 'overview' }}" href="{{ url_for('overview', inv=inv) }}">{{ icon('home') }}Overview</a>
<div class="nav-group">Evidence</div>
<a class="nav-item {{ 'active' if request.endpoint in ('events', 'event_detail') }}" href="{{ url_for('events', inv=inv) }}">{{ icon('list') }}Events</a>
<a class="nav-item {{ 'active' if request.endpoint == 'timeline' }}" href="{{ url_for('timeline', inv=inv) }}">{{ icon('clock') }}Timeline</a>
<a class="nav-item {{ 'active' if request.endpoint == 'import_page' }}" href="{{ url_for('import_page', inv=inv) }}">{{ icon('upload') }}Import</a>
<div class="nav-group">Analysis</div>
<a class="nav-item {{ 'active' if request.endpoint in ('graph', 'graph_frame') }}" href="{{ url_for('graph', inv=inv) }}">{{ icon('graph') }}Graph</a>
<a class="nav-item {{ 'active' if request.endpoint == 'sufficiency' }}" href="{{ url_for('sufficiency', inv=inv) }}">{{ icon('check') }}Sufficiency</a>
<a class="nav-item {{ 'active' if request.endpoint in ('visibility_page', 'visibility_export') }}" href="{{ url_for('visibility_page', inv=inv) }}">{{ icon('eye') }}Visibility</a>
<a class="nav-item {{ 'active' if request.endpoint == 'missing_page' }}" href="{{ url_for('missing_page', inv=inv) }}">{{ icon('alert') }}Missing evidence</a>
<div class="nav-group">Output</div>
<a class="nav-item {{ 'active' if request.endpoint in ('report_page', 'report_download') }}" href="{{ url_for('report_page', inv=inv) }}">{{ icon('file') }}Report</a>
</nav>
</aside>
<div class="content">
<div class="topbar">
{% if inv %}
<span class="chip"><b>{{ inv }}</b></span>
<span class="chip">ID {{ inv_id }}</span>
<span class="chip">Run {{ ctx_run or 'none' }}</span>
{% for s in ctx_sources %}<span class="badge b-{{ s }}">{{ s }}</span>{% endfor %}
{% endif %}
<span class="grow"></span>
<form method="get" action="{{ request.path }}" style="margin:0">
<select name="inv" onchange="this.form.submit()" aria-label="Investigation">
{% for i in invs %}<option {{ 'selected' if i['name'] == inv }}>{{ i['name'] }}</option>{% endfor %}
</select></form>
</div>
<main>{% block body %}{% endblock %}</main>
</div></div></body></html>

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
{% endmacro %}

{% macro pager(endpoint, args, page, pages) %}
{% if pages > 1 %}<nav class="pager" aria-label="Pagination">
{% if page > 1 %}<a class="btn ghost" href="{{ url_for(endpoint, **dict(args, page=1)) }}">First</a>
<a class="btn ghost" href="{{ url_for(endpoint, **dict(args, page=page - 1)) }}">Previous</a>{% endif %}
<span class="muted">Page {{ page }} of {{ pages }}</span>
{% if page < pages %}<a class="btn ghost" href="{{ url_for(endpoint, **dict(args, page=page + 1)) }}">Next</a>
<a class="btn ghost" href="{{ url_for(endpoint, **dict(args, page=pages)) }}">Last</a>{% endif %}
</nav>{% endif %}
{% endmacro %}""",

"overview.html": """{% extends "base.html" %}
{% block body %}
<h1>Investigation overview</h1>
<p class="sub">{{ inv }}
{% if stats['n'] %} &middot; {{ stats['n'] }} events from <span class="mono">{{ (stats['first'] or '')[:19].replace('T', ' ') }}</span> to <span class="mono">{{ (stats['last'] or '')[:19].replace('T', ' ') }}</span> (UTC){% endif %}</p>
{% if request.args.get('error') %}<div class="note">{{ request.args.get('error') }}</div>{% endif %}

<div class="stats">
<div class="stat"><div class="k">Evidence files</div><div class="v">{{ files|length }}</div><div class="s">{{ unrecognized }} lines not parsed</div></div>
<div class="stat"><div class="k">Normalized events</div><div class="v">{{ stats['n'] }}</div><div class="s">{{ cov|length }} log sources</div></div>
<div class="stat"><div class="k">Relationships</div><div class="v">{{ rel_total }}</div><div class="s">{{ 'run ' ~ run_id if run_id else 'no run yet' }}</div></div>
<div class="stat"><div class="k">Questions evaluated</div><div class="v">{{ items|length }}</div><div class="s">{{ summary['Supported'] }} supported</div></div>
<div class="stat"><div class="k">Partially supported</div><div class="v">{{ summary['Partially supported'] }}</div><div class="s">key information missing</div></div>
<div class="stat"><div class="k">Unsupported</div><div class="v">{{ summary['Unsupported'] }}</div><div class="s">logs cannot answer</div></div>
</div>

<div class="links">
<a class="btn" href="{{ url_for('events', inv=inv) }}">Events</a>
<a class="btn ghost" href="{{ url_for('timeline', inv=inv) }}">Timeline</a>
<a class="btn ghost" href="{{ url_for('graph', inv=inv) }}">Graph</a>
<a class="btn ghost" href="{{ url_for('sufficiency', inv=inv) }}">Sufficiency</a>
<a class="btn ghost" href="{{ url_for('visibility_page', inv=inv) }}">Visibility</a>
<a class="btn ghost" href="{{ url_for('missing_page', inv=inv) }}">Missing evidence</a>
<a class="btn ghost" href="{{ url_for('report_page', inv=inv) }}">Report</a>
</div>

<div class="card"><h3>Event activity per {{ unit }} (UTC)</h3>
{% if hours %}<div class="chart">{% for h in hours %}<div class="col" title="{{ h.label }}: {{ h.n }} events" style="height:{{ h.pct }}%"></div>{% endfor %}</div>
<div class="axis"><span>{{ hours[0].label }}</span><span>{{ hours[-1].label }}</span></div>
<p class="muted" style="margin:8px 0 0;font-size:12px">Bar height is linear, so one very busy {{ unit }} (for example a directory scan) can flatten the rest.</p>
{% else %}<p class="muted">No events imported yet.</p>{% endif %}</div>

<div class="grid2">
<div class="card"><h3>Events by source</h3>
{% for c in cov %}<div class="row-bar"><span><span class="badge b-{{ c.source }}">{{ c.source }}</span></span><span>{{ c.events }}</span>
<div><div class="bar b-{{ c.source }}" style="width:{{ [(c.events / maxn * 100)|round, 1]|max }}%"></div></div></div>{% endfor %}</div>

<div class="card"><h3>Relationships{% if run_id %} (run {{ run_id }}){% endif %}</h3>
{% if rel_cats %}<table><tr><th>Category</th><th>Count</th><th>Meaning</th></tr>
{% for k, n in rel_cats.items() %}<tr><td>{{ k }}</td><td>{{ n }}</td><td>{{ cat_notes.get(k, '') }}</td></tr>{% endfor %}</table>
<p class="muted" style="font-size:12px;margin:8px 0 0">Scores rank relationships. They are not probabilities of causality.</p>
{% elif run_id %}<p class="muted">No relationships in this run. Check the selected dates and sources.</p>
{% else %}<p class="muted">No correlation run yet. Use the form below.</p>{% endif %}</div>
</div>

<div class="card"><h3>Evidence coverage</h3>
<table><tr><th>Source</th><th>Files</th><th>Events</th><th>First event (UTC)</th><th>Last event (UTC)</th><th>Events with assumed timezone</th></tr>
{% for c in cov %}<tr><td><span class="badge b-{{ c.source }}">{{ c.source }}</span></td><td>{{ c.files }}</td><td>{{ c.events }}</td>
<td class="mono">{{ (c.first or '')[:19].replace('T', ' ') }}</td><td class="mono">{{ (c.last or '')[:19].replace('T', ' ') }}</td><td>{{ c.tz }}</td></tr>{% endfor %}</table></div>

<div class="card"><h3>Evidence gaps (from the answerability rules)</h3>
{% set gaps = items|rejectattr('status', 'equalto', 'Supported')|list %}
{% if gaps %}<table><tr><th>Question</th><th>Result</th><th>Why</th></tr>
{% for i in gaps %}<tr><td>{{ i.question }}</td><td><span class="pill {{ 'part' if i.status == 'Partially supported' else 'no' }}">{{ i.status }}</span></td><td>{{ i.missing }}</td></tr>{% endfor %}</table>
{% else %}<p class="muted">Every evaluated question is supported.</p>{% endif %}
<p style="margin:10px 0 0"><a href="{{ url_for('sufficiency', inv=inv, run=run_id) }}">Open the full assessment</a> &middot; <a href="{{ url_for('missing_page', inv=inv, run=run_id) }}">Missing evidence analysis</a></p></div>

<div class="card"><h3>Run correlation</h3>
{% if active_job %}<p class="note">Correlation in progress. <a href="{{ url_for('correlation_progress', inv=inv, token=active_job) }}">View progress or cancel</a></p>{% endif %}
<form method="post" action="{{ url_for('correlate_route') }}" class="filters">
<input type="hidden" name="inv" value="{{ inv }}">
<input type="hidden" name="select_sources" value="1">
Window <select name="window"><option value="60">1 min</option><option value="300" selected>5 min</option><option value="900">15 min</option><option value="1800">30 min</option></select>
<input name="start" placeholder="scope start 2022-01-18 11:58"><input name="end" placeholder="scope end 2022-01-18 12:10">
{% for c in cov %}<label><input type="checkbox" name="sources" value="{{ c.source }}" checked> {{ c.source }}</label>{% endfor %}
<label><input type="checkbox" name="fresh" value="1"> Force a new run</label>
<button>Run</button></form>
<p class="muted" style="margin:0">Matching completed runs are reused unless you force a new run. Large investigations need a start and end. Type full times such as 2022-01-18 12:10 in both boxes.</p>
{% if runs %}<table style="margin-top:12px"><tr><th>Run</th><th>Created</th><th>Window</th><th>Scope</th><th>Events</th><th>Relationships</th><th></th></tr>
{% for r in runs %}<tr><td>{{ r.id }}</td><td>{{ r.created_at }}</td><td>{{ r.window_seconds }}s</td>
<td class="mono">{{ r.scope_start or 'all' }} to {{ r.scope_end or 'all' }}</td><td>{{ r.events_in_scope }}</td><td>{{ r.relationships }}</td>
<td><a href="{{ url_for('timeline', inv=inv, run=r.id, linked=1) }}">timeline</a> &middot; <a href="{{ url_for('graph', inv=inv, run=r.id) }}">graph</a></td></tr>{% endfor %}</table>{% endif %}</div>

<div class="card"><details><summary>Evidence files and integrity hashes ({{ files|length }})</summary>
<table style="margin-top:10px"><tr><th>File</th><th>Source</th><th>SHA-256</th><th>Lines</th><th>Events</th><th>Unrecognized</th></tr>
{% for f in files %}<tr><td>{{ f['filename'] }}</td><td>{{ f['source_type'] }}</td><td class="mono" title="{{ f['sha256'] }}">{{ f['sha256'][:24] }}...</td>
<td>{{ f['lines_total'] }}</td><td>{{ f['events_parsed'] }}</td><td>{{ f['lines_unrecognized'] }}</td></tr>{% endfor %}</table></details></div>
{% endblock %}""",

"correlation.html": """{% extends "base.html" %}
{% block body %}
<h1>Correlation</h1>
<p class="sub">{{ inv }} &middot; {{ job.options.window_seconds }} second window</p>
<div class="card" id="correlation-job" data-status="{{ status_url }}">
<h2 id="stage" role="status">{{ job.stage }}</h2>
<progress id="bar" aria-label="Estimated progress" style="width:100%;accent-color:var(--accent)" max="100" value="{{ job.percent }}"></progress>
<p id="details">{{ job.percent }}% &middot; {{ job.elapsed }}s elapsed</p>
<form action="{{ cancel_url }}" method="post" id="cancel-job" {% if job.state != 'running' or job.percent >= 99 %}hidden{% endif %}>
<button>Cancel</button></form>
<p class="muted" id="connection"></p>
<a href="{{ url_for('overview', inv=inv) }}">Return to overview</a>
<noscript><p>Refresh this page for the latest progress.</p></noscript>
</div>
{% if job.state == 'running' %}<script src="{{ url_for('static', filename='correlation.js') }}"></script>{% endif %}
{% endblock %}""",

"events.html": """{% extends "base.html" %}
{% from "base.html" import pager %}
{% block body %}
<h1>Events</h1>
<p class="sub">{{ total }} matching events{% if total %}, showing {{ (page - 1) * size + 1 }} to {{ [page * size, total]|min }}{% endif %}. Select a row to inspect the original record.</p>
<form method="get" class="card filterbox">
<input type="hidden" name="inv" value="{{ inv }}">
<div class="fgrid">
<label>Search description<input name="q" value="{{ request.args.get('q', '') }}" placeholder="text in description"></label>
<label>Event type<select name="etype"><option value="">all</option>{% for t in etypes %}<option {{ 'selected' if request.args.get('etype') == t }}>{{ t }}</option>{% endfor %}</select></label>
<label>IP address<input name="ip" value="{{ request.args.get('ip', '') }}" placeholder="source or destination"></label>
<label>Username<input name="user" value="{{ request.args.get('user', '') }}"></label>
<label>From (UTC)<input name="start" value="{{ request.args.get('start', '') }}" placeholder="2022-01-18 11:58"></label>
<label>To (UTC)<input name="end" value="{{ request.args.get('end', '') }}" placeholder="2022-01-18 12:10"></label>
<label>Correlation run<select name="run">{% for r in runs %}<option value="{{ r.id }}" {{ 'selected' if run_id == r.id }}>run {{ r.id }} ({{ r.window_seconds }}s)</option>{% endfor %}</select></label>
<label>Rows per page<select name="size">{% for s in (25, 50, 100, 200) %}<option {{ 'selected' if size == s }}>{{ s }}</option>{% endfor %}</select></label>
</div>
<div class="filters"><b>Sources</b>
{% for s in sources %}<label class="opt"><input type="checkbox" name="source" value="{{ s }}" {{ 'checked' if s in sel_sources }}><span class="badge b-{{ s }}">{{ s }}</span></label>{% endfor %}
<label class="opt"><input type="checkbox" name="linked" value="1" {{ 'checked' if request.args.get('linked') }}> only events with relationships (selected run)</label>
<button>Apply</button><a class="btn ghost" href="{{ url_for('events', inv=inv) }}">Reset</a></div>
</form>
{% if events %}
<div class="split"><div>
<table><thead><tr><th>Time (UTC)</th><th>Source</th><th>Type</th><th>IP</th><th>User</th><th>Description</th></tr></thead><tbody>
{% for e in events %}<tr data-id="{{ e.id }}" tabindex="0">
<td class="mono">{{ e.timestamp[:19].replace('T', ' ') }}{% if e.tz_assumed %}<span class="flag" title="No timezone in the source log. UTC assumed.">TZ</span>{% endif %}</td>
<td><span class="badge b-{{ e.source_type }}">{{ e.source_type }}</span></td><td>{{ e.event_type }}</td>
<td>{{ e.source_ip or '' }}</td><td>{{ e.username or '' }}</td><td title="{{ e.description }}">{{ e.description[:100] }}</td></tr>{% endfor %}
</tbody></table>
{{ pager('events', args, page, pages) }}
</div>
<aside id="panel" class="panel" data-inv="{{ inv }}" data-run="{{ run_id or '' }}"><p class="muted">Select an event to see its normalized fields, original record, provenance and relationships.</p></aside></div>
{% else %}<div class="card empty"><b>No events match these filters.</b><p>Widen the time range, clear a filter, or <a href="{{ url_for('events', inv=inv) }}">reset</a>.</p></div>{% endif %}
<script src="{{ url_for('static', filename='netcause.js') }}"></script>
{% endblock %}""",

"timeline.html": """{% extends "base.html" %}
{% from "base.html" import pager %}
{% block body %}
<h1>Timeline</h1>
<p class="sub">{{ total }} events in scope, in time order. Click a bar to zoom into that period, or click a row to inspect it.</p>
<form method="get" class="card filterbox">
<input type="hidden" name="inv" value="{{ inv }}">
<div class="fgrid">
<label>From (UTC)<input name="start" value="{{ request.args.get('start', '') }}" placeholder="2022-01-18 11:58"></label>
<label>To (UTC)<input name="end" value="{{ request.args.get('end', '') }}" placeholder="2022-01-18 12:10"></label>
<label>Search description<input name="q" value="{{ request.args.get('q', '') }}"></label>
<label>IP address<input name="ip" value="{{ request.args.get('ip', '') }}"></label>
<label>Username<input name="user" value="{{ request.args.get('user', '') }}"></label>
<label>Event type<select name="etype"><option value="">all</option>{% for t in etypes %}<option {{ 'selected' if request.args.get('etype') == t }}>{{ t }}</option>{% endfor %}</select></label>
<label>Correlation run<select name="run">{% for r in runs %}<option value="{{ r.id }}" {{ 'selected' if run_id == r.id }}>run {{ r.id }} ({{ r.window_seconds }}s)</option>{% endfor %}</select></label>
</div>
<div class="filters"><b>Sources</b>
{% for s in sources %}<label class="opt"><input type="checkbox" name="source" value="{{ s }}" {{ 'checked' if s in sel_sources }}><span class="badge b-{{ s }}">{{ s }}</span></label>{% endfor %}
<label class="opt"><input type="checkbox" name="linked" value="1" {{ 'checked' if request.args.get('linked') }}> only events with relationships</label>
<button>Apply</button><a class="btn ghost" href="{{ url_for('timeline', inv=inv, run=run_id) }}">Reset</a></div>
</form>

{% if chart %}
<div class="card"><h3>Activity per {{ chart.unit }} (UTC)</h3>
<div class="tl-chart">{% for b in chart.bars %}<a class="tl-col" href="{{ b.url }}" title="{{ b.label }}: {{ b.total }} events">{% if b.total %}<div class="tl-stack" style="height:{{ b.pct }}%">{% for p in b.parts %}<div class="seg b-{{ p.source }}" style="height:{{ p.share }}%"></div>{% endfor %}</div>{% endif %}</a>{% endfor %}</div>
<div class="axis"><span>{{ chart.bars[0].label }}</span><span>{{ chart.bars[-1].label }}</span></div>
<p class="muted" style="margin:8px 0 0;font-size:12px">{% for s in chart.sources %}<span class="badge b-{{ s }}">{{ s }}</span> {% endfor %}
&middot; Scale: {% if request.args.get('scale') == 'log' %}logarithmic. <a href="{{ url_for('timeline', **dict(args, scale='linear')) }}">Switch to linear</a>{% else %}linear (one very busy {{ chart.unit }} flattens the rest). <a href="{{ url_for('timeline', **dict(args, scale='log')) }}">Switch to logarithmic</a>{% endif %}</p></div>
<details class="card"><summary>How to read the markers</summary>
<p><span class="flag">TZ</span> The source log has no timezone, so UTC was assumed. Its position against other sources is uncertain.</p>
<p><span class="flag warn">ORDER</span> The record is earlier than the previous parsed record in the same file. Some services log the request start time or buffer writes, so this can be normal. NetCause does not change timestamps and does not estimate corrected ones.</p></details>
<p class="muted">On this page: {{ tz_count }} events with an assumed timezone, {{ order_count }} out of order within their file.{% if note %} {{ note }}{% endif %}</p>
{% endif %}

{% if events %}
<div class="split"><div>
<table><thead><tr><th>Time (UTC)</th><th>Source</th><th>Type</th><th>IP</th><th>User</th><th>Description</th><th>Links</th></tr></thead><tbody>
{% for e in events %}<tr data-id="{{ e.id }}" tabindex="0" class="{{ 'anomaly' if e.order_anomaly }}">
<td class="mono">{{ e.timestamp[:19].replace('T', ' ') }}{% if e.tz_assumed %}<span class="flag" title="No timezone in the log. UTC assumed.">TZ</span>{% endif %}{% if e.order_anomaly %}<span class="flag warn" title="Earlier than the previous record in the same file by {{ (-e.order_gap)|round(1) }} s">ORDER</span>{% endif %}</td>
<td><span class="badge b-{{ e.source_type }}">{{ e.source_type }}</span></td><td>{{ e.event_type }}</td>
<td>{{ e.source_ip or '' }}</td><td>{{ e.username or '' }}</td><td title="{{ e.description }}">{{ e.description[:90] }}</td>
<td title="{{ e.links[0].reason if e.links }}">{{ e.links|length or '' }}</td></tr>{% endfor %}
</tbody></table>
{{ pager('timeline', args, page, pages) }}
</div>
<aside id="panel" class="panel" data-inv="{{ inv }}" data-run="{{ run_id or '' }}"><p class="muted">Select an event to see its record, provenance and related evidence. Related events open in this panel.</p></aside></div>
{% else %}<div class="card empty"><b>No events in this time range or filter.</b><p><a href="{{ url_for('timeline', inv=inv, run=run_id) }}">Reset the timeline</a></p></div>{% endif %}
<script src="{{ url_for('static', filename='netcause.js') }}"></script>
{% endblock %}""",

"event.html": """{% extends "base.html" %}
{% block body %}
<h1>Event {{ ev.id }}</h1>
<p class="sub"><a href="javascript:history.back()">Back</a></p>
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
<h1>Relationship graph</h1>
<p class="sub">Choose a correlation run. The server loads the highest-scoring relationships up to the limit. Enter an IP to load every relationship for that address.</p>
<form method="get" class="filters">
<input type="hidden" name="inv" value="{{ inv }}">
<label>Run <select name="run">{% for r in runs %}<option value="{{ r.id }}" {{ 'selected' if args.get('run') == r.id|string }}>run {{ r.id }} ({{ r.window_seconds }}s, {{ r.relationships }} links)</option>{% endfor %}</select></label>
<label>Min score <input name="min_score" size="4" value="{{ args.get('min_score', 0) }}"></label>
<label>IP <input name="ip" value="{{ args.get('ip', '') }}" placeholder="optional"></label>
<label>Max links <input name="max" size="5" value="{{ args.get('max', 150) }}"></label>
<button>Load</button></form>
{% if runs %}<iframe src="{{ url_for('graph_frame', **args) }}" title="Relationship graph" style="width:100%;height:calc(100vh - 250px);min-height:560px;border:1px solid #e2e8f0;border-radius:6px;background:#fff"></iframe>
{% else %}<div class="card"><p>No correlation run yet. Create one on the Overview page.</p></div>{% endif %}
{% endblock %}""",

"import.html": """{% extends "base.html" %}
{% block body %}
<h1>Import evidence</h1>
<p class="sub">Each file is hashed with SHA-256, checked for duplicates, identified, parsed and stored. The files you select are never modified.</p>

<div class="card"><h3>Processing stages</h3>
<ol class="stage">
<li><b>Upload</b><br>The browser sends the file to the server. Progress is real.</li>
<li><b>Hash</b><br>SHA-256 of the full file, kept as the integrity record.</li>
<li><b>Duplicate check</b><br>Identical content in this investigation is skipped.</li>
<li><b>Identify</b><br>The chosen parser, or auto-detection on the first 2,000 lines.</li>
<li><b>Parse and store</b><br>Events are saved with file, line number and original text.</li></ol></div>

<form id="impform" method="post" action="{{ url_for('import_page') }}" enctype="multipart/form-data" data-api="{{ url_for('api_import') }}" class="card">
<div class="fgrid">
<label>Investigation name<input name="inv_name" id="inv_name" value="{{ inv or 'Investigation-001' }}"></label>
<label>Log source<select name="source" id="source"><option value="">auto-detect</option>{% for p in parsers %}<option>{{ p }}</option>{% endfor %}</select></label>
<label>Year for syslog timestamps<input name="year" id="year" value="{{ year }}"></label>
</div>
<div id="drop" class="drop" tabindex="0" role="button" aria-label="Choose log files"><b>Drop log files here</b> or click to choose<br><small>Several files at once are fine. Files over 100 MB take a while to hash and parse.</small></div>
<input type="file" id="files" multiple hidden>
<ul id="flist" class="plain"></ul>
<div class="filters"><button id="go" disabled>Import selected files</button><button type="button" class="btn ghost" id="clear">Clear list</button></div>
<div id="pwrap" hidden><div class="progress" id="pbar"><div></div></div><div id="pstatus" class="muted"></div></div>
<div id="results"></div>
</form>
<dialog id="confirm"><form method="dialog"><h3>Import evidence?</h3><p id="ctext"></p>
<div class="filters"><button value="yes">Import</button><button class="btn ghost" value="no">Cancel</button></div></form></dialog>

<div class="grid2">
<div class="card"><h3>Supported formats</h3><table><tr><th>Source</th><th>What is read</th></tr>
{% for p in parsers %}<tr><td><span class="badge b-{{ p }}">{{ p }}</span></td><td>{{ fmt_help.get(p, '') }}</td></tr>{% endfor %}</table>
<p class="muted" style="font-size:12px;margin:8px 0 0">If auto-detect reports an unsupported format, choose the source manually. Auto-detect only inspects the first 2,000 lines.</p></div>
<div class="card"><h3>Result meanings</h3><table>
<tr><td>imported</td><td>Parsed and stored.</td></tr><tr><td>skipped duplicate</td><td>Same SHA-256 already stored for this investigation.</td></tr>
<tr><td>unsupported</td><td>No parser recognised any line. Nothing stored.</td></tr><tr><td>empty</td><td>Zero-byte file.</td></tr>
<tr><td>error</td><td>Parsing failed. The file's data is rolled back, so nothing partial is kept.</td></tr></table></div>
</div>

<div class="card"><h3>Evidence inventory and import history ({{ inventory|length }})</h3>
{% if inventory %}<div class="scroll"><table><tr><th>Imported (UTC)</th><th>File</th><th>Source</th><th>Size</th><th>Lines</th><th>Events</th><th>Not parsed</th><th>SHA-256</th></tr>
{% for f in inventory %}<tr><td class="mono">{{ f.imported_at }}</td><td title="{{ f.path }}">{{ f.filename }}</td><td><span class="badge b-{{ f.source_type }}">{{ f.source_type }}</span></td>
<td>{{ (f.size_bytes / 1048576)|round(1) }} MB</td><td>{{ f.lines_total }}</td><td>{{ f.events_parsed }}</td><td>{{ f.lines_unrecognized }}</td><td class="mono" title="{{ f.sha256 }}">{{ f.sha256[:20] }}...</td></tr>{% endfor %}</table></div>
{% else %}<p class="muted">Nothing imported into this investigation yet.</p>{% endif %}</div>

{% if results %}<div class="card"><h3>Result of the last form upload</h3><table><tr><th>File</th><th>Status</th><th>Source</th><th>Events</th><th>Lines</th></tr>
{% for r in results %}<tr><td>{{ r.path.replace('\\\\', '/').split('/')[-1] }}</td><td>{{ r.status }} {{ r.error or '' }}</td><td>{{ r.source_type or '' }}</td><td>{{ r.events or '' }}</td><td>{{ r.lines or '' }}</td></tr>{% endfor %}</table></div>{% endif %}
<script src="{{ url_for('static', filename='import.js') }}"></script>
{% endblock %}""",

"sufficiency.html": """{% extends "base.html" %}
{% block body %}
{% set cls = {'Supported': 'ok', 'Partially supported': 'part', 'Unsupported': 'no'} %}
<h1>Forensic question answerability</h1>
<p class="sub">Which investigative questions the imported logs can answer. The rules are fixed and shown for each question. Unsupported means these logs cannot answer it. It never means the event did not happen.</p>
<form method="get" class="card filterbox"><input type="hidden" name="inv" value="{{ inv }}">
<div class="fgrid">
<label>Correlation run<select name="run">{% for r in runs %}<option value="{{ r.id }}" {{ 'selected' if run_id == r.id }}>run {{ r.id }} ({{ r.window_seconds }}s, {{ r.relationships }} links)</option>{% endfor %}</select></label>
<label>From (UTC)<input name="start" value="{{ request.args.get('start', '') }}" placeholder="2022-01-18 11:58"></label>
<label>To (UTC)<input name="end" value="{{ request.args.get('end', '') }}" placeholder="2022-01-18 12:10"></label>
</div><button>Assess</button></form>

<div class="stats">
<div class="stat"><div class="k">Questions evaluated</div><div class="v">{{ items|length }}</div></div>
<div class="stat"><div class="k">Supported</div><div class="v">{{ summary['Supported'] }}</div></div>
<div class="stat"><div class="k">Partially supported</div><div class="v">{{ summary['Partially supported'] }}</div></div>
<div class="stat"><div class="k">Unsupported</div><div class="v">{{ summary['Unsupported'] }}</div></div>
</div>
<div class="sbar" title="Supported / partial / unsupported">
<div style="width:{{ summary['Supported'] / items|length * 100 }}%;background:#16a34a"></div>
<div style="width:{{ summary['Partially supported'] / items|length * 100 }}%;background:#d97706"></div>
<div style="width:{{ summary['Unsupported'] / items|length * 100 }}%;background:#dc2626"></div></div>

<div class="card" style="margin-top:16px"><h3>Evidence in scope</h3>
{% if coverage %}<table><tr><th>Source</th><th>Events</th></tr>{% for c in coverage %}<tr><td><span class="badge b-{{ c.source_type }}">{{ c.source_type }}</span></td><td>{{ c.n }}</td></tr>{% endfor %}</table>
{% else %}<p class="muted">No events in this scope.</p>{% endif %}</div>

<div class="filters">
<input id="qsearch" placeholder="Search questions" aria-label="Search questions">
<select id="qcat" aria-label="Category"><option value="">all categories</option>{% for c in cats %}<option>{{ c }}</option>{% endfor %}</select>
<button class="btn ghost qstatus on" data-status="">All</button>
<button class="btn ghost qstatus" data-status="Supported">Supported</button>
<button class="btn ghost qstatus" data-status="Partially supported">Partial</button>
<button class="btn ghost qstatus" data-status="Unsupported">Unsupported</button>
<span id="qcount" class="muted"></span></div>

<div id="qlist">
{% for i in items %}<details class="qitem" data-status="{{ i.status }}" data-cat="{{ i.category }}" data-text="{{ (i.question ~ ' ' ~ i.evidence ~ ' ' ~ i.missing)|lower }}">
<summary><span class="pill {{ cls[i.status] }}">{{ i.status }}</span> <b>{{ i.question }}</b> <span class="tag">{{ i.category }}</span></summary>
<div class="qbody"><table>
<tr><th>Evidence found</th><td>{{ i.evidence }}</td></tr>
<tr><th>Missing or limiting</th><td>{{ i.missing or 'The rules found nothing limiting.' }}</td></tr>
<tr><th>Evidence needed</th><td>{{ i.requires }}</td></tr>
<tr><th>Rule applied</th><td>{{ i.rule }}</td></tr></table>
{% if i.refs %}<h3 style="margin-top:12px">Sample matching events (first three stored)</h3><ul style="list-style:none;padding:0;margin:0">
{% for r in i.refs %}<li><a href="{{ url_for('event_detail', event_id=r.id, inv=inv, run=run_id) }}">#{{ r.id }}</a> <span class="badge b-{{ r.source_type }}">{{ r.source_type }}</span> <span class="mono">{{ r.timestamp[:19].replace('T', ' ') }}</span> {{ r.description[:90] }}</li>{% endfor %}</ul>{% endif %}
{% if i.rel_refs %}<h3 style="margin-top:12px">Strongest relationships in the selected run</h3><ul style="list-style:none;padding:0;margin:0">
{% for r in i.rel_refs %}<li>{{ r.category }} (score {{ r.score }}): <a href="{{ url_for('event_detail', event_id=r.event_a_id, inv=inv, run=run_id) }}">#{{ r.event_a_id }}</a> {{ r.a[:50] }} &rarr; <a href="{{ url_for('event_detail', event_id=r.event_b_id, inv=inv, run=run_id) }}">#{{ r.event_b_id }}</a> {{ r.b[:50] }}</li>{% endfor %}</ul>{% endif %}
</div></details>{% endfor %}</div>

<details class="card"><summary>Methodology</summary>
<p>Each question has a fixed rule over the events in scope (shown above). There is no numeric score and no probability. The status comes from which sources, event types and relationship categories exist.</p>
<p>The rules look at what each log type actually records. For example, web logs record URLs and byte counts, so the file-download question can never be fully Supported from them.</p>
<p>A missing log is a limit of the evidence, not proof that nothing happened. Relationship-based questions depend on the correlation run you select.</p></details>
<script src="{{ url_for('static', filename='netcause.js') }}"></script>
{% endblock %}""",

"visibility.html": """{% extends "base.html" %}
{% block body %}
{% macro cell(p) %}<span class="pill {{ 'ok' if p >= 95 else ('part' if p > 0 else 'no') }}">{{ p|round(1) }}%</span>{% endmacro %}
<h1>Evidence visibility</h1>
<p class="sub">What each log source exposes to an investigator, measured on the stored events. A 0% cell means the stored events carry no value for that attribute. That can mean the log type does not record it, or that the parser does not extract it. It does not show the original log hides anything.</p>
<form method="get" class="card filterbox"><input type="hidden" name="inv" value="{{ inv }}">
<div class="fgrid"><label>From (UTC)<input name="start" value="{{ request.args.get('start', '') }}" placeholder="2022-01-18 11:58"></label>
<label>To (UTC)<input name="end" value="{{ request.args.get('end', '') }}" placeholder="2022-01-18 12:10"></label></div>
<div class="filters"><button>Apply</button>
<a class="btn ghost" href="{{ url_for('visibility_export', inv=inv, start=request.args.get('start'), end=request.args.get('end')) }}">Export JSON</a></div></form>
{% if not vis.sources %}<div class="card empty"><b>No events in this scope.</b></div>{% else %}

<div class="card"><h3>Coverage comparison</h3>
<table><tr><th>Source</th><th>Events</th><th>First event (UTC)</th><th>Last event (UTC)</th><th>Timezone stated in log</th></tr>
{% for s in vis.sources %}<tr><td><span class="badge b-{{ s }}">{{ s }}</span></td><td>{{ vis.stats[s].n }}</td>
<td class="mono">{{ vis.stats[s].first[:19].replace('T', ' ') }}</td><td class="mono">{{ vis.stats[s].last[:19].replace('T', ' ') }}</td>
<td>{{ cell(vis.matrix[4].cells[s]) }}</td></tr>{% endfor %}</table></div>

<div class="card"><h3>Forensic visibility matrix</h3>
<p class="muted" style="margin-top:0">Share of stored events that carry each attribute. Green is 95% or more, amber is partial, red is none.</p>
<div class="cap"><table class="mx"><tr><th>Capability</th>{% for s in vis.sources %}<th><span class="badge b-{{ s }}">{{ s }}</span></th>{% endfor %}</tr>
{% for m in vis.matrix %}<tr><td>{{ m.label }}</td>{% for s in vis.sources %}<td>{{ cell(m.cells[s]) }}</td>{% endfor %}</tr>{% endfor %}</table></div></div>

<div class="card"><h3>Missing attributes</h3>
<table><tr><th>Source</th><th>Attributes with no value in the stored events</th></tr>
{% for s in vis.sources %}<tr><td><span class="badge b-{{ s }}">{{ s }}</span></td><td>{{ vis.missing[s]|join(', ') if vis.missing[s] else 'None. Every listed attribute appears in at least some events.' }}</td></tr>{% endfor %}</table>
<p class="muted" style="font-size:12px;margin:8px 0 0">For example, no web log event carries an account name or a session identifier, so a web request cannot be tied directly to a login.</p></div>

<div class="card"><h3>Evidence representation</h3>
<p class="muted" style="margin-top:0">Event types each source is turned into.</p>
{% for s in vis.sources %}<details><summary><span class="badge b-{{ s }}">{{ s }}</span> {{ vis.etypes[s]|length }} event type(s)</summary>
<table style="margin:8px 0"><tr><th>Event type</th><th>Events</th></tr>{% for t in vis.etypes[s] %}<tr><td>{{ t.type }}</td><td>{{ t.n }}</td></tr>{% endfor %}</table></details>{% endfor %}</div>

<div class="card"><h3>Attribute inventory (parsed fields)</h3>
<p class="muted" style="margin-top:0">Source-specific fields kept in each event beside the normalized ones. Shares are measured on up to 2,000 stored events per source.</p>
{% for s in vis.sources %}<details><summary><span class="badge b-{{ s }}">{{ s }}</span> {{ vis.extra[s].fields|length }} field(s), sample of {{ vis.extra[s].sample }}</summary>
{% if vis.extra[s].fields %}<table style="margin:8px 0"><tr><th>Field</th><th>Populated</th></tr>{% for k, p in vis.extra[s].fields.items() %}<tr><td>{{ k }}</td><td>{{ cell(p) }}</td></tr>{% endfor %}</table>
{% else %}<p class="muted">No parsed fields stored.</p>{% endif %}</details>{% endfor %}</div>

<div class="card"><h3>Experiment comparison</h3>
{% if exp %}<p class="muted" style="margin-top:0">From <span class="mono">docs/experiments.json</span>, written the last time you ran <span class="mono">tools.experiments</span> (scope {{ exp.scope[0] }} to {{ exp.scope[1] }}, {{ exp.events }} events, {{ exp.truth_pairs }} reference pairs). It is not recomputed for the scope above.</p>
<table><tr><th>Scenario</th><th>Relationships</th><th>True positives</th><th>Missed</th><th>Recall</th><th>Supported</th><th>Partial</th><th>Unsupported</th></tr>
{% for r in exp.rows %}<tr><td>{{ r.scenario }}</td><td>{{ r.relationships }}</td><td>{{ r.tp }}</td><td>{{ r.fn }}</td><td>{{ r.recall }}</td><td>{{ r.supported }}</td><td>{{ r.partial }}</td><td>{{ r.unsupported }}</td></tr>{% endfor %}</table>
{% else %}<p class="muted">No experiment results found. Run <span class="mono">python -m tools.experiments --investigation {{ inv }} --start "..." --end "..."</span> to create them.</p>{% endif %}</div>
{% endif %}
{% endblock %}""",

"missing.html": """{% extends "base.html" %}
{% block body %}
{% set kind_label = {'present': ['ok', 'Present'], 'none_in_scope': ['part', 'No events in scope'], 'not_imported': ['no', 'Not imported']} %}
<h1>Missing evidence</h1>
<p class="sub">What this investigation does not contain and what that does to the analysis. <b>Known limitations</b> have a cause the data shows. <b>Unexplained gaps</b> are silences with no recorded cause. A gap is not evidence of deletion or tampering, because logs go quiet for ordinary reasons.</p>
<form method="get" class="card filterbox"><input type="hidden" name="inv" value="{{ inv }}">
<div class="fgrid">
<label>Correlation run<select name="run">{% for r in runs %}<option value="{{ r.id }}" {{ 'selected' if run_id == r.id }}>run {{ r.id }} ({{ r.window_seconds }}s)</option>{% endfor %}</select></label>
<label>From (UTC)<input name="start" value="{{ request.args.get('start', '') }}" placeholder="2022-01-18 11:58"></label>
<label>To (UTC)<input name="end" value="{{ request.args.get('end', '') }}" placeholder="2022-01-18 12:10"></label>
<label>Report gaps longer than (minutes)<input name="gap" type="number" min="5" max="720" value="{{ gap }}"></label></div>
<button>Analyse</button> <span class="muted">Without a scope this takes a few seconds on large investigations.</span></form>

<div class="stats">
<div class="stat"><div class="k">Sources not imported</div><div class="v">{{ d.sources|selectattr('status', 'equalto', 'not_imported')|list|length }}</div><div class="s">of {{ d.sources|length }} known source types</div></div>
<div class="stat"><div class="k">Known limitations</div><div class="v">{{ d.counts.known }}</div></div>
<div class="stat"><div class="k">Unexplained gaps</div><div class="v">{{ d.counts.unexplained }}</div><div class="s">over {{ gap }} minutes</div></div>
<div class="stat"><div class="k">Questions not fully supported</div><div class="v">{{ d.baseline|length }}</div></div>
</div>

<div class="card"><h3>Source availability</h3>
<table><tr><th>Source</th><th>Status</th><th>Files</th><th>Events</th><th>First (UTC)</th><th>Last (UTC)</th><th>Lines not parsed</th></tr>
{% for s in d.sources %}<tr><td><span class="badge b-{{ s.source }}">{{ s.source }}</span></td>
<td><span class="pill {{ kind_label[s.status][0] }}">{{ kind_label[s.status][1] }}</span></td><td>{{ s.files }}</td><td>{{ s.events }}</td>
<td class="mono">{{ (s.first or '')[:19].replace('T', ' ') }}</td><td class="mono">{{ (s.last or '')[:19].replace('T', ' ') }}</td><td>{{ s.unparsed }}</td></tr>{% endfor %}</table></div>

<div class="card"><h3>Evidence gap classification</h3>
{% if d.limits %}<table><tr><th>Class</th><th>Source</th><th>Description</th></tr>
{% for l in d.limits %}<tr><td><span class="pill {{ 'known' if l.kind == 'known' else 'unx' }}">{{ 'Known limitation' if l.kind == 'known' else 'Unexplained gap' }}</span></td>
<td><span class="badge b-{{ l.source }}">{{ l.source }}</span></td><td>{{ l.text }}</td></tr>{% endfor %}</table>
{% else %}<p class="muted">No limitations found in this scope.</p>{% endif %}</div>

<div class="card"><h3>Timeline gaps per source</h3>
<p class="muted" style="margin-top:0">Periods longer than {{ gap }} minutes between two consecutive events of the same source, inside the source's own first and last event.</p>
{% for s, gp in d.gaps.items() %}<details {{ 'open' if gp.total }}><summary><span class="badge b-{{ s }}">{{ s }}</span> {{ gp.total }} gap(s)</summary>
{% if gp.top %}<table style="margin:8px 0"><tr><th>From (UTC)</th><th>To (UTC)</th><th>Silent for</th></tr>
{% for x in gp.top %}<tr><td class="mono">{{ x.from }}</td><td class="mono">{{ x.to }}</td><td>{{ x.minutes }} min</td></tr>{% endfor %}</table>
{% if gp.total > gp.top|length %}<p class="muted">Showing the {{ gp.top|length }} longest of {{ gp.total }}.</p>{% endif %}
{% else %}<p class="muted">No gap over the threshold.</p>{% endif %}</details>{% endfor %}
{% if d.coverage %}<h3 style="margin-top:14px">Sources that cover a different period</h3>
<table><tr><th>Source</th><th>Starts after the earliest source by</th><th>Ends before the latest source by</th></tr>
{% for c in d.coverage %}<tr><td><span class="badge b-{{ c.source }}">{{ c.source }}</span></td><td>{{ c.starts_after }} min</td><td>{{ c.ends_before }} min</td></tr>{% endfor %}</table>
<p class="muted" style="font-size:12px">Sources often cover different periods. Events in the uncovered period can't be cross-checked against that source.</p>{% endif %}</div>

<div class="card"><h3>Impact on forensic questions</h3>
{% if d.baseline %}<table><tr><th>Question not fully supported now</th><th>Result</th><th>Why</th></tr>
{% for b in d.baseline %}<tr><td>{{ b.question }}</td><td><span class="pill {{ 'part' if b.status == 'Partially supported' else 'no' }}">{{ b.status }}</span></td><td>{{ b.missing }}</td></tr>{% endfor %}</table>
{% else %}<p class="muted">Every question is currently supported.</p>{% endif %}
<h3 style="margin-top:14px">If one present source were absent</h3>
<table><tr><th>Source removed</th><th>Questions that would change</th></tr>
{% for i in d.impact %}<tr><td><span class="badge b-{{ i.source }}">{{ i.source }}</span></td><td>
{% if i.changes %}{% for c in i.changes %}<div>{{ c.question }}: {{ c.before }} &rarr; <b>{{ c.after }}</b></div>{% endfor %}{% else %}No question changes status.{% endif %}</td></tr>{% endfor %}</table></div>

<div class="card"><h3>Impact on relationships{% if run_id %} (run {{ run_id }}){% endif %}</h3>
{% if d.rel.total %}<table><tr><th>Source pair</th><th>Relationships</th></tr>
{% for p in d.rel.pairs %}<tr><td><span class="badge b-{{ p.a }}">{{ p.a }}</span> &rarr; <span class="badge b-{{ p.b }}">{{ p.b }}</span></td><td>{{ p.n }}</td></tr>{% endfor %}</table>
<p class="muted">Relationships that would not exist without a source: {% for s, n in d.rel.per_source.items() %}<span class="badge b-{{ s }}">{{ s }}</span> {{ n }} of {{ d.rel.total }}&nbsp; {% endfor %}</p>
{% else %}<p class="muted">No relationships in this run, or no run selected.</p>{% endif %}</div>
{% endblock %}""",

"report.html": """{% extends "base.html" %}
{% block body %}
<h1>Forensic report</h1>
<p class="sub">Choose a scope and sections, preview the report, then export it. The preview and the exports are built by the same code from the same data.</p>
{% if request.args.get('error') %}<div class="errbox">{{ request.args.get('error') }}</div>{% endif %}
<form method="get" class="card filterbox"><input type="hidden" name="inv" value="{{ inv }}"><input type="hidden" name="cfg" value="1">
<div class="fgrid">
<label>Correlation run<select name="run">{% for r in runs %}<option value="{{ r.id }}" {{ 'selected' if run_id == r.id }}>run {{ r.id }} ({{ r.window_seconds }}s, {{ r.relationships }} links)</option>{% endfor %}</select></label>
<label>Scope from (UTC)<input name="start" value="{{ request.args.get('start', '') }}" placeholder="2022-01-18 11:58"></label>
<label>Scope to (UTC)<input name="end" value="{{ request.args.get('end', '') }}" placeholder="2022-01-18 12:10"></label></div>
<div class="filters"><b>Sections</b>
{% for key, label in sections %}<label class="opt"><input type="checkbox" name="sec" value="{{ key }}" {{ 'checked' if key in sel }}> {{ label }}</label>{% endfor %}
<span class="muted">Header, summary and limitations are always included.</span></div>
<div class="filters">
<button name="preview" value="1" formaction="{{ url_for('report_page') }}">Preview</button>
<button class="btn ghost" name="fmt" value="pdf" formaction="{{ url_for('report_download') }}">Download PDF</button>
<button class="btn ghost" name="fmt" value="json" formaction="{{ url_for('report_download') }}">Download JSON</button></div>
<p class="muted" style="margin:0">Scope times limit the timeline and the answerability. The relationship list comes from the selected run. The report uses the words correlated and associated, never proven.</p>
</form>

{% if report %}<div class="preview">
<h1>NetCause forensic report</h1>
<table>
<tr><th>Investigation</th><td>{{ report.investigation }} (ID {{ report.investigation_id }})</td></tr>
<tr><th>Generated (UTC)</th><td>{{ report.generated_at_utc }}</td></tr>
<tr><th>Scope</th><td class="mono">{{ report.scope.start or 'all' }} to {{ report.scope.end or 'all' }}</td></tr>
<tr><th>Events processed</th><td>{{ report.events_total }} ({% for s, n in report.events_by_source.items() %}{{ s }} {{ n }}{{ ', ' if not loop.last }}{% endfor %})</td></tr>
{% if report.correlation_run %}<tr><th>Correlation run</th><td>Run {{ report.correlation_run.id }}: window {{ report.correlation_run.window_seconds }} s, {{ report.correlation_run.events_in_scope }} events in scope, {{ report.correlation_run.relationships }} relationships ({% for c, n in report.relationships_by_category.items() %}{{ c }} {{ n }}{{ ', ' if not loop.last }}{% endfor %})</td></tr>{% endif %}
</table>

{% if 'answerability' in sel %}<h2>Answerability</h2>
<p>{{ report.sufficiency_summary['Supported'] }} supported, {{ report.sufficiency_summary['Partially supported'] }} partially supported, {{ report.sufficiency_summary['Unsupported'] }} unsupported.</p>
<table><tr><th>Question</th><th>Result</th><th>Evidence</th><th>Limit</th></tr>
{% for i in report.sufficiency %}<tr><td>{{ i.question }}</td><td>{{ i.status }}</td><td>{{ i.evidence }}</td><td>{{ i.missing }}</td></tr>{% endfor %}</table>{% endif %}

{% if 'relationships' in sel %}<h2>Relationships (highest scores first)</h2>
{% if report.top_relationships %}<table><tr><th>Category</th><th>Score</th><th>Gap</th><th>From</th><th>To</th><th>Reason</th></tr>
{% for r in report.top_relationships %}<tr><td>{{ r.category }}</td><td>{{ r.score }}</td><td>{{ r.time_diff_seconds|round|int }}s</td>
<td><a href="{{ url_for('event_detail', event_id=r.event_a_id, inv=inv, run=run_id) }}">#{{ r.event_a_id }}</a> {{ r.a_desc[:50] }}</td>
<td><a href="{{ url_for('event_detail', event_id=r.event_b_id, inv=inv, run=run_id) }}">#{{ r.event_b_id }}</a> {{ r.b_desc[:50] }}</td><td>{{ r.reason }}</td></tr>{% endfor %}</table>
{% else %}<p class="muted">No relationships for the selected run.</p>{% endif %}{% endif %}

{% if 'timeline' in sel %}<h2>Timeline of linked events</h2>
{% if report.timeline %}<table><tr><th>Time (UTC)</th><th>Source</th><th>Event</th><th>Provenance</th></tr>
{% for e in report.timeline %}<tr><td class="mono">{{ e.timestamp_utc[:19].replace('T', ' ') }}</td><td>{{ e.source }}</td>
<td><a href="{{ url_for('event_detail', event_id=e.event_id, inv=inv, run=run_id) }}">#{{ e.event_id }}</a> {{ e.description[:80] }}</td>
<td class="mono">{{ e.evidence_file }} line {{ e.line }}<br>sha256 {{ e.file_sha256[:16] }}...</td></tr>{% endfor %}</table>
{% else %}<p class="muted">No linked events in this scope.</p>{% endif %}{% endif %}

{% if 'missing' in sel %}<h2>Missing evidence</h2>
{% if report.missing_evidence %}<ul>{% for l in report.missing_evidence %}<li>{{ l }}</li>{% endfor %}</ul>{% else %}<p class="muted">No limitations found in this scope.</p>{% endif %}{% endif %}

{% if 'inventory' in sel %}<h2>Evidence inventory and integrity hashes</h2>
<details><summary>{{ report.evidence_files|length }} file(s)</summary>
<table><tr><th>File</th><th>Source</th><th>SHA-256</th><th>Events</th></tr>
{% for f in report.evidence_files %}<tr><td>{{ f.filename }}</td><td>{{ f.source_type }}</td><td class="mono">{{ f.sha256 }}</td><td>{{ f.events_parsed }}</td></tr>{% endfor %}</table></details>{% endif %}

<h2>Limitations</h2><ul>{% for l in report.limitations %}<li>{{ l }}</li>{% endfor %}</ul>
<h2>Provenance</h2><p>Every event keeps its original log line, source file, line number and the SHA-256 of the file it came from. Open any linked event to see them.</p>
</div>{% endif %}
{% endblock %}""",
}
app.jinja_env.loader = DictLoader(TEMPLATES)


# ---------------------------------------------------------------- request setup

@app.before_request
def load_context():
    if request.endpoint == "static":
        return
    g.conn = db.connect(DB_PATH)
    g.invs = g.conn.execute("SELECT id, name FROM investigations ORDER BY id").fetchall()
    wanted = request.values.get("inv")
    chosen = next((r for r in g.invs if r["name"] == wanted), None)
    creating = (request.method == "POST" and request.endpoint in {"api_import", "import_page"}
                and wanted == request.form.get("inv_name", "").strip())
    if wanted and chosen is None and not creating:
        abort(404)
    if chosen is None and g.invs:
        chosen = g.invs[0]
    g.inv_id = chosen["id"] if chosen else None
    g.inv_name = chosen["name"] if chosen else None
    # Check the parent record before any view uses a run ID, including exports.
    for arg, table in (("run", "correlation_runs"), ("irun", "integrity_runs")):
        if request.args.get(arg):
            rid = request.args.get(arg, type=int)
            if not g.conn.execute(f"SELECT 1 FROM {table} WHERE id=? AND investigation_id=?",
                                  (rid, g.inv_id)).fetchone():
                abort(404)


@app.teardown_appcontext
def close_conn(exc):
    conn = g.pop("conn", None)
    if conn:
        conn.close()


@app.context_processor
def inject():
    ctx = {"inv": getattr(g, "inv_name", None), "invs": getattr(g, "invs", []),
           "inv_id": getattr(g, "inv_id", None), "ctx_run": None, "ctx_sources": []}
    if ctx["inv_id"] is not None and getattr(g, "conn", None) is not None:
        ctx["ctx_run"] = request.args.get("run", type=int) or latest_run_id(g.conn, g.inv_id)
        ctx["ctx_sources"] = [r["source_type"] for r in g.conn.execute(
            "SELECT DISTINCT source_type FROM evidence_files WHERE investigation_id = ? ORDER BY source_type",
            (g.inv_id,))]
    return ctx


# ---------------------------------------------------------------- helpers

def need_inv():
    return redirect(url_for("import_page")) if g.inv_id is None else None


def bound(value):
    try:
        return to_bound(value)
    except (ValueError, TypeError):
        return None


def csv(key):
    raw = ",".join(request.args.getlist(key))
    return [x.strip() for x in raw.split(",") if x.strip()] or None


def filters_from_request():
    return dict(ips=csv("ip"), usernames=csv("user"), sources=csv("source"), event_types=csv("etype"),
                start=bound(request.args.get("start")), end=bound(request.args.get("end")),
                text=request.args.get("q", "").strip() or None)


def source_names():
    return [s["source"] for s in perf.summary(g.conn, g.inv_id)["sources"]]


def event_type_names():
    return perf.summary(g.conn, g.inv_id)["event_types"]

def page_args():
    a = request.args.to_dict(flat=False)
    a["inv"] = [g.inv_name]
    return a


def report_selection():
    if request.args.get("cfg"):
        return [k for k, _ in REPORT_SECTIONS if k in request.args.getlist("sec")]
    return [k for k, _ in REPORT_SECTIONS]


def make_report(sel):
    run_id = request.args.get("run", type=int) or latest_run_id(g.conn, g.inv_id)
    start, end = to_bound(request.args.get("start")), to_bound(request.args.get("end"))
    if start and end and start > end:
        raise ValueError("Report start must be before or equal to end.")
    import copy
    report = copy.deepcopy(build_report(g.conn, g.inv_id, g.inv_name, run_id, start, end, verify_hashes=bool(request.args.get("verify"))))
    report["include"] = list(sel)
    if "inventory" not in sel:
        report["evidence_files"] = []
    if "relationships" not in sel:
        report["top_relationships"] = []
        report["hub_events"] = []
        report["basis_counts"] = {}
    if "timeline" not in sel:
        report["timeline"] = []
        report["ordering"] = {}
        report["timeline_timestamps"] = {}
    if "answerability" not in sel:
        report["sufficiency"] = []
        report["answerability"]["questions"] = []
    if "missing" not in sel:
        report["missing"] = []
        report["missing_lines"] = []
    report["missing_evidence"] = report["missing_lines"] if "missing" in sel else []
    return report, run_id


# ---------------------------------------------------------------- routes

@app.route("/")
def overview():
    if (r := need_inv()):
        return r
    sm = perf.summary(g.conn, g.inv_id)
    files = db.list_evidence_files(g.conn, g.inv_id)
    cov = sm["sources"]
    stats = {"n": sm["total"], "first": sm["first"], "last": sm["last"]}

    buckets = [(h, n) for h, n in sm["hours"]]
    unit = "hour"
    if len(buckets) > 300:
        daily = {}
        for h, n in buckets:
            daily[h[:10]] = daily.get(h[:10], 0) + n
        buckets, unit = sorted(daily.items()), "day"
    hmax = max([n for _, n in buckets], default=1)
    hours = [dict(label=h.replace("T", " ") + (":00" if unit == "hour" else ""), n=n,
                  pct=max(2, round(n / hmax * 100))) for h, n in buckets]

    run_id = latest_run_id(g.conn, g.inv_id)
    rel_cats = {}
    if run_id:
        rel_cats = {r["category"]: r["n"] for r in g.conn.execute(
            "SELECT category, COUNT(*) AS n FROM relationships WHERE run_id = ? GROUP BY category", (run_id,))}

    res = shared_answerability(g.conn, g.inv_id, run_id, None, None)

    return render_template(
        "overview.html", active_job=correlations.active(g.inv_id), stats=stats, cov=cov, maxn=max([c["events"] for c in cov] or [1]),
        files=files, runs=list_runs(g.conn, g.inv_id), hours=hours, unit=unit, run_id=run_id,
        rel_cats=rel_cats, rel_total=sum(rel_cats.values()), cat_notes=CAT_NOTES,
        items=res["questions"], summary=res["summary"],
        unrecognized=sum(f["lines_unrecognized"] for f in files))

@app.route("/events")
def events():
    if (r := need_inv()):
        return r
    page = max(request.args.get("page", 1, type=int), 1)
    size = request.args.get("size", 50, type=int)
    size = size if size in (25, 50, 100, 200) else 50
    f = filters_from_request()
    run_id = request.args.get("run", type=int) or latest_run_id(g.conn, g.inv_id)
    if request.args.get("linked") and run_id:
        f["linked_run"] = run_id
    total = count_events(g.conn, g.inv_id, **f)
    rows = query_events(g.conn, g.inv_id, limit=size, offset=(page - 1) * size, **f)
    return render_template("events.html", events=rows, total=total, page=page, size=size,
                           pages=max(1, -(-total // size)), args=page_args(), sources=source_names(),
                           sel_sources=csv("source") or [], etypes=event_type_names(), run_id=run_id,
                           runs=list_runs(g.conn, g.inv_id))


@app.route("/timeline")
def timeline():
    if (r := need_inv()):
        return r
    f = filters_from_request()
    run_id = request.args.get("run", type=int) or latest_run_id(g.conn, g.inv_id)
    if request.args.get("linked") and run_id:
        f["linked_run"] = run_id
    page = max(request.args.get("page", 1, type=int), 1)
    size = 200
    total = count_events(g.conn, g.inv_id, **f)
    rows = annotate_order(g.conn, build_timeline(g.conn, g.inv_id, run_id=run_id, limit=size,
                                                 offset=(page - 1) * size, **f))
    chart = activity_buckets(g.conn, g.inv_id, scale=request.args.get("scale", "linear"), **f)
    base = page_args()
    base["page"] = ["1"]
    if chart:
        for b in chart["bars"]:
            b["url"] = url_for("timeline", **dict(base, start=[b["start"]], end=[b["end"]]))
    return render_template("timeline.html", events=rows, total=total, page=page, size=size,
                           pages=max(1, -(-total // size)), args=page_args(), run_id=run_id,
                           runs=list_runs(g.conn, g.inv_id), note=timezone_note(rows), chart=chart,
                           sources=source_names(), sel_sources=csv("source") or [], etypes=event_type_names(),
                           tz_count=sum(1 for e in rows if e["tz_assumed"]),
                           order_count=sum(1 for e in rows if e["order_anomaly"]))


@app.route("/event/<int:event_id>")
def event_detail(event_id):
    ev = get_event(g.conn, event_id)
    if not ev or ev["investigation_id"] != g.inv_id:
        abort(404)
    run_id = request.args.get("run", type=int) or (latest_run_id(g.conn, g.inv_id) if g.inv_id else None)
    extra_text = json.dumps(ev["extra"], indent=2) if ev["extra"] else ""
    return render_template("event.html", ev=ev, extra_text=extra_text, run_id=run_id,
                           links=get_event_links(g.conn, event_id, run_id))


@app.route("/api/event/<int:event_id>")
def api_event(event_id):
    ev = get_event(g.conn, event_id)
    if not ev or ev["investigation_id"] != g.inv_id:
        return jsonify(error="event not found"), 404
    run_id = request.args.get("run", type=int) or latest_run_id(g.conn, ev["investigation_id"])
    return jsonify(event=ev, links=get_event_links(g.conn, event_id, run_id, limit=30),
                   order_gap=previous_event_gap(g.conn, event_id), run=run_id)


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
                       max_relationships=max(1, request.args.get("max", 150, type=int)))
    return render_graph_html(data, f"Run {run_id}", {"inv": g.inv_name, "run": run_id})


@app.route("/correlate", methods=["POST"])
def correlate_route():
    if (r := need_inv()):
        return r
    if request.form.get("inv") != g.inv_name:
        abort(400)
    try:
        start, end = (to_bound(request.form.get(k)) for k in ("start", "end"))
    except (ValueError, OverflowError):
        return redirect(url_for("overview", inv=g.inv_name, error="Enter valid start and end times in UTC."))
    if start and end and start > end:
        return redirect(url_for("overview", inv=g.inv_name, error="Start must be before or equal to end."))
    window = request.form.get("window", 300, type=int)
    if window <= 0:
        abort(400)
    sources = sorted(set(request.form.getlist("sources")))
    if not sources and request.form.get("select_sources"):
        return redirect(url_for("overview", inv=g.inv_name, error="Select at least one source."))
    options = dict(window_seconds=window, start=start, end=end, sources=sources or None,
                   fresh=request.form.get("fresh") == "1")
    try:
        token = correlations.start(g.inv_id, options)
    except ValueError as exc:
        return redirect(url_for("overview", inv=g.inv_name, error=str(exc)))
    return redirect(url_for("correlation_progress", inv=g.inv_name, token=token), code=303)


@app.route("/correlation/<token>", methods=["GET", "POST"])
def correlation_progress(token):
    if request.args.get("inv") != g.inv_name:
        abort(404)
    job = correlations.status(token, g.inv_id, cancel=request.method == "POST")
    if not job:
        abort(404)
    params = dict(inv=g.inv_name, token=token)
    page = url_for("correlation_progress", **params)
    if request.method == "POST":
        return redirect(page, code=303)
    target = None
    if job["state"] == "done":
        opts, result = job["options"], job["result"]
        target = url_for("timeline", inv=g.inv_name, run=result["run_id"], linked=1,
                         start=opts["start"], end=opts["end"], reused=1 if result.get("reused") else None,
                         truncated=1 if result["truncated"] else None)
    if request.args.get("status"):
        response = jsonify(dict(job, target=target))
        response.cache_control.no_store = True
        return response
    if target:
        return redirect(target)
    return render_template("correlation.html", job=job, cancel_url=page,
                           status_url=url_for("correlation_progress", status=1, **params))


@app.route("/sufficiency")
def sufficiency():
    if (r := need_inv()):
        return r
    run_id = request.args.get("run", type=int) or latest_run_id(g.conn, g.inv_id)
    start, end = bound(request.args.get("start")), bound(request.args.get("end"))
    items = enrich(g.conn, g.inv_id, assess(g.conn, g.inv_id, run_id, start, end), run_id, start, end)
    sql, params = "SELECT source_type, COUNT(*) AS n FROM events WHERE investigation_id = ?", [g.inv_id]
    if start:
        sql, params = sql + " AND timestamp >= ?", params + [start]
    if end:
        sql, params = sql + " AND timestamp <= ?", params + [end]
    coverage = [dict(r) for r in g.conn.execute(sql + " GROUP BY source_type ORDER BY n DESC", params)]
    return render_template("sufficiency.html", items=items, summary=summarize(items), run_id=run_id,
                           runs=list_runs(g.conn, g.inv_id), coverage=coverage,
                           cats=sorted({i["category"] for i in items}))


@app.route("/visibility")
def visibility_page():
    if (r := need_inv()):
        return r
    start, end = bound(request.args.get("start")), bound(request.args.get("end"))
    return render_template("visibility.html", vis=visibility(g.conn, g.inv_id, start, end), exp=experiment_rows())


@app.route("/visibility/export")
def visibility_export():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    start, end = bound(request.args.get("start")), bound(request.args.get("end"))
    data = visibility(g.conn, g.inv_id, start, end)
    data["scope"] = {"start": start, "end": end}
    data["investigation"] = g.inv_name
    data["experiments"] = experiment_rows()
    return Response(json.dumps(data, indent=2), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=netcause_visibility.json"})


@app.route("/missing")
def missing_page():
    if (r := need_inv()):
        return r
    run_id = request.args.get("run", type=int) or latest_run_id(g.conn, g.inv_id)
    start, end = bound(request.args.get("start")), bound(request.args.get("end"))
    gap = min(max(request.args.get("gap", 30, type=int), 5), 720)
    return render_template("missing.html", d=missing_evidence(g.conn, g.inv_id, run_id, start, end, gap),
                           runs=list_runs(g.conn, g.inv_id), run_id=run_id, gap=gap)


@app.route("/report")
def report_page():
    if (r := need_inv()):
        return r
    sel = report_selection()
    report, run_id = None, request.args.get("run", type=int) or latest_run_id(g.conn, g.inv_id)
    if request.args.get("preview"):
        try:
            report, run_id = make_report(sel)
        except Exception as exc:
            return redirect(url_for("report_page", inv=g.inv_name, error=f"Preview failed: {exc}"))
    return render_template("report.html", runs=list_runs(g.conn, g.inv_id), run_id=run_id, sel=sel,
                           sections=REPORT_SECTIONS, report=report)


@app.route("/report/download")
def report_download():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    try:
        report, _ = make_report(report_selection())
        fmt = "json" if request.args.get("fmt") == "json" else "pdf"
        stream = BytesIO()
        if fmt == "json":
            stream.write(json.dumps(report, indent=2, default=str).encode("utf-8"))
        else:
            write_pdf(report, stream)
        stream.seek(0)
        return send_file(stream, as_attachment=True, download_name=f"netcause_report.{fmt}")
    except Exception as exc:
        return redirect(url_for("report_page", inv=g.inv_name, error=f"Report failed: {exc}"))


def _import_uploads(name, source, year):
    if source and source not in PARSERS:
        abort(400, "Unknown evidence source")
    inv_id = db.get_or_create_investigation(g.conn, name)
    folder = PROJECT_ROOT / "data" / "uploads" / uuid4().hex
    results = []
    for i, upload in enumerate(request.files.getlist("files")):
        if not upload.filename:
            continue
        sub = folder / str(i)
        sub.mkdir(parents=True, exist_ok=False)
        dest = sub / (secure_filename(upload.filename) or "evidence")
        with dest.open("xb") as target:
            upload.save(target)
        result = import_evidence_file(g.conn, inv_id, dest, source_type=source, year=year)
        result["filename"] = upload.filename
        results.append(result)
    g.imported = any(r["status"] == "imported" for r in results)
    return inv_id, results


@app.route("/import", methods=["GET", "POST"])
def import_page():
    results = []
    if request.method == "POST":
        name = request.form.get("inv_name", "").strip() or "Investigation-001"
        source = request.form.get("source") or None
        year = request.form.get("year", type=int) or DEFAULT_SYSLOG_YEAR
        inv_id, results = _import_uploads(name, source, year)
        g.inv_name, g.inv_id = name, inv_id
    inventory = []
    if g.inv_id is not None:
        inventory = [dict(r) for r in g.conn.execute(
            "SELECT id, filename, path, source_type, sha256, size_bytes, lines_total, events_parsed, "
            "lines_unrecognized, imported_at FROM evidence_files WHERE investigation_id = ? "
            "ORDER BY imported_at DESC, id DESC", (g.inv_id,))]
    return render_template("import.html", results=results, parsers=sorted(PARSERS), year=DEFAULT_SYSLOG_YEAR,
                           inventory=inventory, fmt_help=FORMAT_HELP)


@app.route("/api/import", methods=["POST"])
def api_import():
    name = request.form.get("inv_name", "").strip() or "Investigation-001"
    source = request.form.get("source") or None
    year = request.form.get("year", type=int) or DEFAULT_SYSLOG_YEAR
    if source and source not in PARSERS:
        return jsonify(error="Unknown evidence source"), 400
    try:
        _, out = _import_uploads(name, source, year)
        return jsonify(investigation=name, results=out)
    except Exception as exc:
        return jsonify(error=f"{type(exc).__name__}: {exc}"), 500

from ui.answerability_page import register as register_answerability  # noqa: E402
register_answerability(app, TEMPLATES)

from ui.timeline_integrity_page import register as register_integrity  # noqa: E402
register_integrity(app, TEMPLATES, DB_PATH)

from ui.visibility_page import register as register_visibility  # noqa: E402
register_visibility(app, TEMPLATES, DB_PATH)

from ui.missing_page import register as register_missing  # noqa: E402
register_missing(app, TEMPLATES, DB_PATH)
perf.install(app, DB_PATH)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)