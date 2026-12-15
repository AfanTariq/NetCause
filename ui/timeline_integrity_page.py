"""Upgraded Timeline page and the Timeline Integrity page. register() installs both."""
import json

from flask import g, jsonify, redirect, render_template, request, url_for

from core import perf, timeintegrity as ti
from core.correlation import latest_run_id, list_runs as list_corr_runs
from core.partial_order import build, render_svg
from core.time_experiments import run_experiment
from core.timeline import (EVENT_COLS, _where, activity_buckets, annotate_order, attach_links, get_event,
                           get_event_links, previous_event_gap, timezone_note)
from core.timeutil import to_bound
from database import db

TIMELINE = """{% extends "base.html" %}
{% from "base.html" import pager %}
{% block body %}
<style>.flag.est{background:#dcfce7;color:#166534}.flag.oo{background:#f1f5f9;color:#334155;border:1px dashed #64748b}
.flag.crit{background:#fee2e2;color:#991b1b}.est-line{font-size:11px;color:#166534}</style>
<h1>Timeline</h1>
{% if request.args.get('reused') %}<div class="note">Reused completed run {{ run_id }} for these settings and evidence.</div>{% endif %}
{% if request.args.get('truncated') %}<div class="note">This run reached the relationship limit. Narrow the time range to see more detail.</div>{% endif %}
<p class="sub">{{ total }} events in scope, in original-timestamp order. Markers come from the selected integrity run. Original timestamps are never changed, and estimated times are shown separately.</p>
{% if request.args.get('error') %}<div class="errbox">{{ request.args.get('error') }}</div>{% endif %}
{% if not irun %}<div class="note">No integrity run exists yet, so only basic markers are shown. <a href="{{ url_for('integrity_page', inv=inv) }}">Run the integrity analysis</a> for anomaly, offset and ordering-only information.</div>{% endif %}
<form method="get" class="card filterbox"><input type="hidden" name="inv" value="{{ inv }}">
<div class="fgrid">
<label>From (UTC)<input name="start" value="{{ request.args.get('start', '') }}" placeholder="2022-01-18 11:58"></label>
<label>To (UTC)<input name="end" value="{{ request.args.get('end', '') }}" placeholder="2022-01-18 12:10"></label>
<label>Search description<input name="q" value="{{ request.args.get('q', '') }}"></label>
<label>IP address<input name="ip" value="{{ request.args.get('ip', '') }}"></label>
<label>Username<input name="user" value="{{ request.args.get('user', '') }}"></label>
<label>Event type<select name="etype"><option value="">all</option>{% for t in etypes %}<option {{ 'selected' if request.args.get('etype') == t }}>{{ t }}</option>{% endfor %}</select></label>
<label>Correlation run<select name="run">{% for r in runs %}<option value="{{ r.id }}" {{ 'selected' if run_id == r.id }}>run {{ r.id }} ({{ r.window_seconds }}s)</option>{% endfor %}</select></label>
<label>Integrity run<select name="irun"><option value="">none</option>{% for r in iruns %}<option value="{{ r.id }}" {{ 'selected' if irun == r.id }}>run {{ r.id }} ({{ r.created_at[:16] }})</option>{% endfor %}</select></label>
<label>Anomaly type<select name="akind"><option value="">any</option>{% for k in akinds %}<option value="{{ k }}" {{ 'selected' if request.args.get('akind') == k }}>{{ kind_info[k].label if k in kind_info else k }}</option>{% endfor %}</select></label>
</div>
<div class="filters"><b>Sources</b>
{% for s in sources %}<label class="opt"><input type="checkbox" name="source" value="{{ s }}" {{ 'checked' if s in sel_sources }}><span class="badge b-{{ s }}">{{ s }}</span></label>{% endfor %}</div>
<div class="filters">
<label class="opt"><input type="checkbox" name="anom" value="1" {{ 'checked' if request.args.get('anom') }}> only events with temporal anomalies</label>
<label class="opt"><input type="checkbox" name="tzu" value="1" {{ 'checked' if request.args.get('tzu') }}> only uncertain timestamps (timezone assumed)</label>
<label class="opt"><input type="checkbox" name="oo" value="1" {{ 'checked' if request.args.get('oo') }}> only ordering-only events</label>
<label class="opt"><input type="checkbox" name="linked" value="1" {{ 'checked' if request.args.get('linked') }}> only events with relationships</label>
<label class="opt"><input type="checkbox" name="po" value="1" {{ 'checked' if request.args.get('po') }}> show partial order for this page</label>
<button>Apply</button><a class="btn ghost" href="{{ url_for('timeline', inv=inv) }}">Reset</a>
<a class="btn ghost" href="{{ url_for('integrity_page', inv=inv, irun=irun) }}">Integrity analysis</a></div>
</form>

{% if chart %}
<div class="card"><h3>Activity per {{ chart.unit }} (UTC)</h3>
<div class="tl-chart">{% for b in chart.bars %}<a class="tl-col" href="{{ b.url }}" title="{{ b.label }}: {{ b.total }} events">{% if b.total %}<div class="tl-stack" style="height:{{ b.pct }}%">{% for p in b.parts %}<div class="seg b-{{ p.source }}" style="height:{{ p.share }}%"></div>{% endfor %}</div>{% endif %}</a>{% endfor %}</div>
<div class="axis"><span>{{ chart.bars[0].label }}</span><span>{{ chart.bars[-1].label }}</span></div>
<p class="muted" style="margin:8px 0 0;font-size:12px">{% for s in chart.sources %}<span class="badge b-{{ s }}">{{ s }}</span> {% endfor %}&middot; The chart ignores the anomaly filters. Click a bar to zoom.
{% if request.args.get('scale') == 'log' %}<a href="{{ url_for('timeline', **dict(args, scale='linear')) }}">Linear scale</a>{% else %}<a href="{{ url_for('timeline', **dict(args, scale='log')) }}">Logarithmic scale</a>{% endif %}</p></div>
{% endif %}

<div class="card"><h3>Markers</h3>
<p><span class="flag">TZ</span> timezone assumed (uncertain absolute time) <span class="flag est">EST</span> an estimated time exists, shown below the original <span class="flag oo">ORDER-ONLY</span> the run treats this source as ordering-only
<span class="flag warn">REG</span> out-of-order record <span class="flag warn">STEP</span> clock step <span class="flag warn">GAP</span> next to a gap <span class="flag crit">OFFS</span> potential clock offset <span class="flag crit">TUN</span> traffic before tunnel assignment <span class="flag">NORM</span> normalization mismatch</p>
<p class="muted">On this page: {{ tz_count }} uncertain timestamps, {{ flagged }} events with anomalies. {% if note %}{{ note }}{% endif %}</p></div>

{% if present %}<details class="card" open><summary>Anomaly explanations for events on this page</summary>
{% for k in present %}<p><b>{{ kind_info[k].label }}.</b> {{ kind_info[k].what }} Select an event to read its specific explanation. An anomaly alone does not show that a clock or log was tampered with.</p>{% endfor %}</details>{% endif %}

{% if svg %}<div class="card"><h3>Partial order of this page's events</h3>
<p class="muted">{{ po.stats.events }} events, {{ po.stats.ordered_pairs }} ordered pairs, {{ po.stats.unknown_pairs }} pairs with unknown order, {{ po.stats.conflicting_events }} events in conflicts, {{ po.stats.ordering_only }} ordering-only. Left to right means earlier to later. Lines: grey file order, blue timestamps, purple derived, red contradictory. Hollow dashed circles are ordering-only events. Pairs with no path between them are unknown. <a href="{{ url_for('integrity_page', inv=inv, irun=irun) }}#partial">Open the full view</a></p>
<div style="overflow:auto">{{ svg|safe }}</div>
{% for c in po.conflicts[:5] %}<div class="note">Conflict: {{ c.explanation }}</div>{% endfor %}
{% for n in po.notes %}<p class="muted">{{ n }}</p>{% endfor %}</div>{% endif %}

{% if events %}
<div class="split"><div>
<table><thead><tr><th>Original time (UTC)</th><th>Source</th><th>Type</th><th>IP</th><th>User</th><th>Description</th><th>Links</th></tr></thead><tbody>
{% for e in events %}<tr data-id="{{ e.id }}" tabindex="0" class="{{ 'anomaly' if e.t_flags }}">
<td class="mono">{{ e.timestamp[:19].replace('T', ' ') }}{% if e.tz_assumed %}<span class="flag" title="No timezone in the source log. UTC assumed.">TZ</span>{% endif %}
{% if e.ordering_only %}<span class="flag oo" title="Analysed as ordering-only in this run">ORDER-ONLY</span>{% endif %}
{% for f in e.t_flags %}{% if f.kind != 'timezone_assumed' %}<span class="flag {{ 'crit' if f.kind in ('cross_source_offset', 'precedes_tunnel_assignment') else ('warn' if f.severity != 'info' else '') }}" title="{{ f.label }}">{{ f.short }}</span>{% endif %}{% endfor %}
{% if e.est %}<span class="flag est" title="Estimated on the clock of {{ e.est.reference_host }}">EST</span><div class="est-line">estimated {{ e.est.utc[:19].replace('T', ' ') }}</div>{% endif %}</td>
<td><span class="badge b-{{ e.source_type }}">{{ e.source_type }}</span></td><td>{{ e.event_type }}</td>
<td>{{ e.source_ip or '' }}</td><td>{{ e.username or '' }}</td><td title="{{ e.description }}">{{ e.description[:90] }}</td>
<td title="{{ e.links[0].reason if e.links }}">{{ e.links|length or '' }}</td></tr>{% endfor %}
</tbody></table>
{{ pager('timeline', args, page, pages) }}
</div>
<aside id="panel" class="panel" data-inv="{{ inv }}" data-run="{{ run_id or '' }}" data-irun="{{ irun or '' }}"><p class="muted">Select an event to see its original timestamp text, any estimated time, anomaly explanations, provenance and relationships.</p></aside></div>
{% else %}<div class="card empty"><b>No events match.</b><p><a href="{{ url_for('timeline', inv=inv) }}">Reset the timeline</a></p></div>{% endif %}
<script src="{{ url_for('static', filename='timeline.js') }}"></script>
{% endblock %}"""

INTEGRITY = """{% extends "base.html" %}
{% block body %}
{% set sev = {'warning': 'no', 'notice': 'part', 'info': 'known'} %}
<h1>Timeline integrity and partial order</h1>
<p class="sub">Checks whether timestamps agree, estimates clock offsets only where independent evidence supports it, and shows which orderings are established, unknown or contradictory. A timestamp anomaly is a reason to look closer. It is never, by itself, evidence that a clock or a log was tampered with. Stored timestamps are never changed.</p>
{% if request.args.get('error') %}<div class="errbox">{{ request.args.get('error') }}</div>{% endif %}

<form method="post" action="{{ url_for('integrity_run') }}" class="card filterbox"><input type="hidden" name="inv" value="{{ inv }}">
<h3>Run analysis</h3>
<div class="fgrid">
<label>From (UTC)<input name="start" placeholder="2022-01-18 11:58"></label>
<label>To (UTC)<input name="end" placeholder="2022-01-18 12:10"></label>
<label>Out-of-order tolerance (s)<input name="order_tolerance_s" value="{{ d.order_tolerance_s }}"></label>
<label>Report gaps longer than (min)<input name="gap_minutes" value="{{ d.gap_minutes }}"></label>
<label>Cross-source tolerance (s)<input name="cross_tolerance_s" value="{{ d.cross_tolerance_s }}"></label>
<label>Anchor: minimum matching pairs<input name="anchor_min_pairs" value="{{ d.anchor_min_pairs }}"></label>
<label>Raw-record check sample per source<input name="verify_sample" value="{{ d.verify_sample }}"></label></div>
<div class="filters"><b>Treat as ordering-only (clock not trusted)</b>
{% for s in sources %}<label class="opt"><input type="checkbox" name="untrusted_sources" value="{{ s }}"><span class="badge b-{{ s }}">{{ s }}</span></label>{% endfor %}
<button>Run</button></div>
<p class="muted" style="margin:0">Without a scope this reads every event and can take a minute on FOX-01. A start and end make it quick. Ordering-only mode shows what can still be said about a source if its clock is not trusted.</p></form>

{% if iruns %}<form method="get" class="filters"><input type="hidden" name="inv" value="{{ inv }}"><label>Integrity run <select name="irun" onchange="this.form.submit()">{% for r in iruns %}<option value="{{ r.id }}" {{ 'selected' if run and run.id == r.id }}>run {{ r.id }}, {{ r.created_at }}, scope {{ r.scope_start or 'all' }} to {{ r.scope_end or 'all' }}</option>{% endfor %}</select></label>
{% if run %}<a class="btn ghost" href="{{ url_for('integrity_export', inv=inv, irun=run.id) }}">Export JSON</a>{% endif %}</form>{% endif %}

{% if run %}{% set sm = run.summary %}
<div class="stats">
<div class="stat"><div class="k">Events analysed</div><div class="v">{{ sm.events }}</div><div class="s">{{ sm.sources|length }} sources</div></div>
<div class="stat"><div class="k">Anomalies found</div><div class="v">{{ sm.counts.values()|sum }}</div><div class="s">{{ sm.counts|length }} kinds</div></div>
<div class="stat"><div class="k">Files analysed</div><div class="v">{{ sm.files|length }}</div><div class="s">{{ sm.files.values()|rejectattr('reliable')|list|length }} with unreliable line order</div></div>
<div class="stat"><div class="k">Accepted clock offsets</div><div class="v">{{ offsets|selectattr('status', 'equalto', 'accepted')|list|length }}</div><div class="s">{{ offsets|length }} host pairs checked</div></div>
</div>

<div class="card"><h3>Anomalies by kind</h3>
{% if sm.counts %}<table><tr><th>Kind</th><th>Found</th><th>Stored</th><th>What it means</th></tr>
{% for k, n in sm.counts.items() %}<tr><td><a href="{{ url_for('integrity_page', inv=inv, irun=run.id, kind=k) }}">{{ kind_info[k].label if k in kind_info else k }}</a></td><td>{{ n }}</td><td>{{ sm.stored[k] }}{{ ' (largest only)' if sm.truncated[k] }}</td><td>{{ kind_info[k].what if k in kind_info else '' }}</td></tr>{% endfor %}</table>
{% else %}<p class="muted">No anomalies found in this scope with these settings.</p>{% endif %}</div>

<div class="card"><h3>Source-level timestamp analysis</h3>
<table><tr><th>Source</th><th>Events</th><th>Files</th><th>First (UTC)</th><th>Last (UTC)</th><th>Timezone assumed</th><th>Raw-record check</th><th>Missing timestamps</th></tr>
{% for s, v in sm.sources.items() %}<tr><td><span class="badge b-{{ s }}">{{ s }}</span></td><td>{{ v.events }}</td><td>{{ v.files }}</td><td class="mono">{{ v.first[:19].replace('T', ' ') }}</td><td class="mono">{{ v.last[:19].replace('T', ' ') }}</td>
<td>{{ v.tz_assumed }}</td><td>{% if s in sm.normalization %}{{ sm.normalization[s].match }} match, {{ sm.normalization[s].mismatch }} mismatch, {{ sm.normalization[s].unparsed }} unparsed of {{ sm.normalization[s].checked }}{% else %}not run{% endif %}</td><td>{{ sm.missing_timestamps.get(s, 0) }}</td></tr>{% endfor %}</table></div>

<div class="card"><h3>File line order</h3>
<p class="muted" style="margin-top:0">Line order is used as ordering evidence only for files whose timestamps rarely run backward (regression rate at most {{ run.params.file_order_max_regression_rate }} and no clock step). Small backward jumps up to {{ run.params.order_tolerance_s }} s are counted as ordinary reordering.</p>
<div class="scroll"><table><tr><th>File</th><th>Source</th><th>Events</th><th>Minor reorders</th><th>Out-of-order</th><th>Clock steps</th><th>Largest backward jump</th><th>Line order used</th></tr>
{% for fid, f in sm.files.items() %}<tr><td>{{ f.filename }}</td><td>{{ f.source }}</td><td>{{ f.events }}</td><td>{{ f.minor }}</td><td>{{ f.regressions }}</td><td>{{ f.steps }}</td><td>{{ f.max_seconds_back|round(1) }} s</td><td><span class="pill {{ 'ok' if f.reliable else 'no' }}">{{ 'yes' if f.reliable else 'no' }}</span></td></tr>{% endfor %}</table></div></div>

<div class="card"><h3>Anomalies{% if request.args.get('kind') %}: {{ kind_info[request.args.get('kind')].label if request.args.get('kind') in kind_info else request.args.get('kind') }}{% endif %} ({{ total }})</h3>
<form method="get" class="filters"><input type="hidden" name="inv" value="{{ inv }}"><input type="hidden" name="irun" value="{{ run.id }}">
<select name="kind"><option value="">all kinds</option>{% for k in sm.counts %}<option value="{{ k }}" {{ 'selected' if request.args.get('kind') == k }}>{{ kind_info[k].label if k in kind_info else k }}</option>{% endfor %}</select>
<select name="severity"><option value="">all severities</option>{% for s in ('warning', 'notice', 'info') %}<option {{ 'selected' if request.args.get('severity') == s }}>{{ s }}</option>{% endfor %}</select>
<select name="asrc"><option value="">all sources</option>{% for s in sm.sources %}<option {{ 'selected' if request.args.get('asrc') == s }}>{{ s }}</option>{% endfor %}</select>
<button>Filter</button></form>
{% if anomalies %}<div class="scroll"><table><tr><th>Severity</th><th>Kind</th><th>Source</th><th>Events</th><th>Explanation</th></tr>
{% for a in anomalies %}<tr><td><span class="pill {{ sev[a.severity] }}">{{ a.severity }}</span></td><td>{{ kind_info[a.kind].label if a.kind in kind_info else a.kind }}</td><td>{{ a.source_type or '' }}</td>
<td>{% if a.event_id %}<a href="{{ url_for('event_detail', event_id=a.event_id, inv=inv) }}">#{{ a.event_id }}</a>{% endif %}{% if a.event2_id %} and <a href="{{ url_for('event_detail', event_id=a.event2_id, inv=inv) }}">#{{ a.event2_id }}</a>{% endif %}</td>
<td>{{ a.explanation }}<details><summary>Details</summary><pre>{{ a.detail_text }}</pre></details></td></tr>{% endfor %}</table></div>
<p class="muted">Showing up to 100, highest severity first. Page {{ page }}.
{% if page > 1 %}<a href="{{ url_for('integrity_page', **dict(request.args.to_dict(), page=page - 1)) }}">previous</a>{% endif %}
{% if page * 100 < total %}<a href="{{ url_for('integrity_page', **dict(request.args.to_dict(), page=page + 1)) }}">next</a>{% endif %}</p>
{% else %}<p class="muted">Nothing matches.</p>{% endif %}</div>

<div class="card"><h3>Time-anchor analysis</h3>
<p class="muted" style="margin-top:0">Conditions an anchor must meet before NetCause uses it. Events are not assumed to be anchors.</p>
<ul>{% for c in conditions %}<li>{{ c }}</li>{% endfor %}</ul>
{% if offsets %}<table><tr><th>Reference host</th><th>Compared host</th><th>Status</th><th>Offset (compared minus reference)</th><th>Pairs</th><th>Spread</th><th>Reason</th></tr>
{% for o in offsets %}<tr><td>{{ o.reference_host }}</td><td>{{ o.host }}</td><td><span class="pill {{ 'ok' if o.status == 'accepted' else ('part' if o.status == 'insufficient' else 'no') }}">{{ o.status }}</span></td>
<td>{{ ('%+.1f s'|format(o.offset_seconds)) if o.offset_seconds is not none else 'none' }}{% if o.status == 'accepted' and not o.significant %} (within tolerance){% endif %}</td><td>{{ o.pairs }} of {{ o.candidates }}</td>
<td>{{ ('%.1f s'|format(o.spread_seconds)) if o.spread_seconds is not none else '' }}</td><td>{{ o.reason }}{% if o.examples %}<details><summary>Matched events</summary>{% for x in o.examples %}<div><a href="{{ url_for('event_detail', event_id=x.a, inv=inv) }}">#{{ x.a }}</a> and <a href="{{ url_for('event_detail', event_id=x.b, inv=inv) }}">#{{ x.b }}</a>: {{ x.delta }} s</div>{% endfor %}</details>{% endif %}</td></tr>{% endfor %}</table>
{% else %}<p class="muted">No host pair has corroborating events. Only the DNS rule exists, and it needs the same lookups logged by two hosts.</p>{% endif %}
<p class="muted">An accepted offset appears on the Timeline as a separate estimated time. The original timestamp is not replaced.</p></div>
{% endif %}

<div class="card" id="partial"><h3>Partial-order reconstruction</h3>
<form method="get" class="filterbox"><input type="hidden" name="inv" value="{{ inv }}">{% if run %}<input type="hidden" name="irun" value="{{ run.id }}">{% endif %}<input type="hidden" name="po" value="1">
<div class="fgrid"><label>From (UTC)<input name="po_start" value="{{ request.args.get('po_start', '') }}" placeholder="2022-01-18 11:58"></label>
<label>To (UTC)<input name="po_end" value="{{ request.args.get('po_end', '') }}" placeholder="2022-01-18 12:00"></label>
<label>Events (max 400)<input name="po_limit" value="{{ request.args.get('po_limit', 150) }}"></label></div>
<div class="filters"><b>Ordering-only sources</b>
{% for s in sources %}<label class="opt"><input type="checkbox" name="po_untrusted" value="{{ s }}" {{ 'checked' if s in po_untrusted }}><span class="badge b-{{ s }}">{{ s }}</span></label>{% endfor %}
<label class="opt"><input type="checkbox" name="po_est" value="1" {{ 'checked' if request.args.get('po_est') }}> use estimated clock offsets</label><button>Build</button></div></form>
{% if po %}<p>{{ po.stats.events }} events, {{ po.stats.ordered_pairs }} ordered pairs, <b>{{ po.stats.unknown_pairs }} pairs with unknown order</b>, {{ po.conflicts|length }} conflict group(s), {{ po.stats.ordering_only }} ordering-only events.</p>
{% if svg %}<div style="overflow:auto">{{ svg|safe }}</div>
<p class="muted">Left to right is earlier to later. Grey lines: file order. Blue: timestamps differing by more than the {{ tol }} s tolerance. Purple dashed: derived for ordering-only events from file neighbours. Red: contradictory evidence. Hollow dashed circles are ordering-only events, which have no timestamp in this analysis. Circles with no path between them have unknown order. Only the first 120 events are drawn.</p>{% endif %}
{% for n in po.notes %}<div class="note">{{ n }}</div>{% endfor %}
{% for c in po.conflicts %}<div class="errbox">Conflict between {% for i in c.events %}<a href="{{ url_for('event_detail', event_id=i, inv=inv) }}">#{{ i }}</a>{{ ', ' if not loop.last }}{% endfor %}. {{ c.explanation }}</div>{% endfor %}
{% if po.unknown_pairs %}<details><summary>Closest pairs with unknown order ({{ po.stats.unknown_pairs }} in total)</summary><table><tr><th>Event A</th><th>Event B</th><th>Why unknown</th></tr>
{% for u in po.unknown_pairs %}<tr><td><a href="{{ url_for('event_detail', event_id=u.a, inv=inv) }}">#{{ u.a }}</a></td><td><a href="{{ url_for('event_detail', event_id=u.b, inv=inv) }}">#{{ u.b }}</a></td><td>{{ u.reason }}</td></tr>{% endfor %}</table></details>{% endif %}
{% set oo = po.nodes|selectattr('ordering_only')|list %}
{% if oo %}<details><summary>Ordering-only events and their bounds ({{ oo|length }})</summary><table><tr><th>Event</th><th>Source</th><th>After</th><th>Before</th></tr>
{% for x in oo[:60] %}<tr><td><a href="{{ url_for('event_detail', event_id=x.id, inv=inv) }}">#{{ x.id }}</a></td><td>{{ x.source }}</td><td>{{ bound_text(x.lo) }}</td><td>{{ bound_text(x.hi) }}</td></tr>{% endfor %}</table>
<p class="muted">Bounds come from the nearest timestamped records before and after in the same file. No exact time is assigned.</p></details>{% endif %}
{% else %}<p class="muted">Choose a time range (or leave it empty for the earliest events) and press Build. Dozens to a few hundred events give a readable result.</p>{% endif %}</div>

<div class="card"><h3>Controlled experiments</h3>
<p class="muted" style="margin-top:0">Applies a timestamp offset or removes timestamps on an in-memory copy, then compares anomalies, offset recovery and event ordering with the unmodified copy. The original evidence is only read, and a fingerprint of it is compared before and after.</p>
<form method="post" action="{{ url_for('integrity_experiment') }}" class="filterbox"><input type="hidden" name="inv" value="{{ inv }}">
<div class="fgrid"><label>Experiment<select name="kind"><option value="offset">Timestamp offset</option><option value="missing">Missing timestamps</option></select></label>
<label>Source<select name="source">{% for s in sources %}<option>{{ s }}</option>{% endfor %}</select></label>
<label>Host (optional)<input name="host" placeholder="e.g. inet-dns"></label>
<label>Offset (s)<input name="seconds" value="120"></label><label>Fraction missing (0 to 1)<input name="fraction" value="0.3"></label><label>Seed<input name="seed" value="1"></label>
<label>From (UTC)<input name="start" placeholder="required for large scopes"></label><label>To (UTC)<input name="end"></label></div>
<button>Run experiment</button></form>
{% for x in experiments %}<details style="margin-top:10px"><summary><b>#{{ x.id }}</b> {{ x.kind }} on {{ x.source_type }}{{ ' / ' ~ x.host if x.host }}, {{ x.created_at }}, {{ x.affected.count }} events affected, original evidence {{ 'unchanged' if x.fingerprint.before == x.fingerprint.after else 'CHANGED' }}</summary>
<p class="muted">Parameters: {{ x.params.seconds if x.kind == 'offset' else x.params.fraction }}{{ ' s' if x.kind == 'offset' }}, seed {{ x.params.seed }}, scope {{ x.params.scope_start or 'all' }} to {{ x.params.scope_end or 'all' }}. Evidence fingerprint {{ x.fingerprint.before.sha256[:16] }}... ({{ x.fingerprint.before.events }} events). Affected event IDs (first 50): {{ x.affected.sample_ids|join(', ') }}</p>
<table><tr><th>Anomaly kind</th><th>Baseline</th><th>After</th></tr>{% for k, v in x.result.anomaly_delta.items() %}<tr><td>{{ kind_info[k].label if k in kind_info else k }}</td><td>{{ v.baseline }}</td><td>{{ v.after }}</td></tr>{% endfor %}</table>
{% if x.result.offset_recovery %}<table style="margin-top:8px"><tr><th>Hosts</th><th>Injected change</th><th>Baseline</th><th>After</th><th>Recovered change</th><th>Error</th></tr>
{% for r in x.result.offset_recovery %}<tr><td>{{ r.reference_host }} / {{ r.host }}</td><td>{{ r.expected_change }} s</td><td>{{ r.baseline_status }}{{ ' ' ~ r.baseline_offset if r.baseline_offset is not none }}</td><td>{{ r.after_status }}{{ ' ' ~ r.after_offset if r.after_offset is not none }}</td><td>{{ r.recovered_change if r.recovered_change is not none else 'not recovered' }}</td><td>{{ r.error if r.error is not none else '' }}</td></tr>{% endfor %}</table>{% endif %}
{% set o = x.result.order %}<p>Ordering ({{ o.events_compared }} events): baseline {{ o.baseline_ordered_pairs }} ordered pairs. After: {{ o.retained }} kept, <b>{{ o.reversed }} reversed</b>, {{ o.lost }} lost (now unknown), {{ o.new }} new. Unknown pairs {{ o.baseline_unknown_pairs }} to {{ o.after_unknown_pairs }}. Conflict groups {{ o.baseline_conflicts }} to {{ o.after_conflicts }}. Ordering-only events after: {{ o.after_ordering_only_events }}.</p></details>{% endfor %}
{% if not experiments %}<p class="muted">No experiments yet.</p>{% endif %}</div>

<details class="card"><summary>Methodology, assumptions and limits</summary>
<ul>
<li>Stored timestamps are the original values normalised to UTC. Logs without a timezone were read as UTC and flagged, so their absolute time is uncertain.</li>
<li>Out-of-order records are found by comparing each record with the previous parsed record of the same file. A regression larger than the tolerance is an out-of-order record if the next record returns to the earlier base, otherwise a clock step.</li>
<li>Gaps are measured per source on minute resolution. The explanation says whether other sources kept recording.</li>
<li>Offsets come only from corroborated pairs (see the anchor conditions). They are estimates relative to one host, not corrections to UTC.</li>
<li>Partial order uses only line order of reliable files, timestamp differences larger than the tolerance, and bounds derived from file neighbours. Everything else is unknown. Contradictory evidence is reported as a conflict, not resolved.</li>
<li>Raw-record check re-parses the timestamp text in the raw record and compares it to the stored value. A year cannot be checked for syslog lines, which carry none.</li>
<li>Limits: only one anchor rule (same DNS lookup across hosts); timestamps have one-second resolution; tolerances are analyst settings, not validated constants.</li></ul></details>
{% endblock %}"""


def _csv(key):
    raw = ",".join(request.args.getlist(key))
    return [x.strip() for x in raw.split(",") if x.strip()] or None


def _bound(v):
    try:
        return to_bound(v)
    except (ValueError, TypeError):
        return None


def _args():
    a = request.args.to_dict(flat=False)
    a.pop("reused", None)
    a.pop("truncated", None)
    a["inv"] = [g.inv_name]
    return a


def _sources():
    return [r[0] for r in g.conn.execute(
        "SELECT source_type FROM events WHERE investigation_id = ? GROUP BY source_type ORDER BY COUNT(*) DESC", (g.inv_id,))]


def timeline_view():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    ti.ensure_tables(g.conn)
    f = dict(ips=_csv("ip"), usernames=_csv("user"), sources=_csv("source"), event_types=_csv("etype"),
             start=_bound(request.args.get("start")), end=_bound(request.args.get("end")),
             text=request.args.get("q", "").strip() or None)
    run_id = request.args.get("run", type=int) or latest_run_id(g.conn, g.inv_id)
    if request.args.get("linked") and run_id:
        f["linked_run"] = run_id
    iruns = ti.list_runs(g.conn, g.inv_id)
    irun = request.args.get("irun", type=int) if request.args.get("irun") is not None else (iruns[0]["id"] if iruns else None)
    run = ti.get_run(g.conn, irun) if irun else None
    untrusted = set(run["params"].get("untrusted_sources", [])) if run else set()
    if request.args.get("oo"):
        pool = f["sources"] or sorted(untrusted)
        f["sources"] = [s for s in pool if s in untrusted] or ["__none__"]
    where, params = _where(g.inv_id, **f)
    if request.args.get("tzu"):
        where += " AND tz_assumed = 1"
    akind = request.args.get("akind") or None
    if irun and (request.args.get("anom") or akind):
        k = " AND kind = ?" if akind else ""
        kp = [irun] + ([akind] if akind else [])
        where += (" AND (id IN (SELECT event_id FROM temporal_anomalies WHERE run_id = ? AND event_id IS NOT NULL" + k + ")"
                  " OR id IN (SELECT event2_id FROM temporal_anomalies WHERE run_id = ? AND event2_id IS NOT NULL" + k + "))")
        params = params + kp + kp
    page, size = max(request.args.get("page", 1, type=int), 1), 200
    total = g.conn.execute(f"SELECT COUNT(*) FROM events WHERE {where}", params).fetchone()[0]
    rows = [dict(r) for r in g.conn.execute(
        f"SELECT {EVENT_COLS}, evidence_file_id FROM events WHERE {where} ORDER BY timestamp, id LIMIT ? OFFSET ?",
        params + [size, (page - 1) * size])]
    attach_links(g.conn, rows, run_id)
    ti.annotate_events(g.conn, rows, irun)
    if not irun:
        annotate_order(g.conn, rows)
    chart = activity_buckets(g.conn, g.inv_id, scale=request.args.get("scale", "linear"),
                             **{k: v for k, v in f.items() if k != "linked_run"})
    base = _args()
    base["page"] = ["1"]
    if chart:
        for b in chart["bars"]:
            b["url"] = url_for("timeline", **dict(base, start=[b["start"]], end=[b["end"]]))
    kinds = list(ti.KIND_INFO)
    present = [k for k in kinds if any(fl["kind"] == k for e in rows for fl in e["t_flags"])]
    po = svg = None
    if request.args.get("po") and rows:
        evs = [{"id": r["id"], "source_type": r["source_type"], "host": r["host"], "file": r["evidence_file_id"],
                "line": r["source_line"], "ts": ti.epoch(r["timestamp"]), "tz_assumed": r["tz_assumed"],
                "untrusted": r["ordering_only"],
                "label": r["timestamp"][:19].replace("T", " ") + " " + r["description"][:50]} for r in rows]
        tol = run["params"]["cross_tolerance_s"] if run else ti.DEFAULTS["cross_tolerance_s"]
        po = build(evs, tol=tol, file_reliable=ti.file_reliability(run), max_events=200)
        svg = render_svg(po, href=lambda i: url_for("event_detail", event_id=i, inv=g.inv_name))
    summary = perf.summary(g.conn, g.inv_id)
    return render_template(
        "timeline.html", events=rows, total=total, page=page, size=size, pages=max(1, -(-total // size)), args=_args(),
        run_id=run_id, runs=list_corr_runs(g.conn, g.inv_id), iruns=iruns, irun=irun, chart=chart, kind_info=ti.KIND_INFO,
        akinds=sorted(run["summary"]["counts"]) if run else [], present=present, po=po, svg=svg,
        sources=[r["source"] for r in summary["sources"]], sel_sources=_csv("source") or [],
        etypes=summary["event_types"],
        tz_count=sum(1 for e in rows if e["tz_assumed"]), flagged=sum(1 for e in rows if e["t_flags"] or e.get("order_anomaly")),
        note=timezone_note(rows))


def integrity_page():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    ti.ensure_tables(g.conn)
    iruns = ti.list_runs(g.conn, g.inv_id)
    irun = request.args.get("irun", type=int) or (iruns[0]["id"] if iruns else None)
    run = ti.get_run(g.conn, irun) if irun else None
    anomalies, total, offsets = [], 0, []
    page = max(request.args.get("page", 1, type=int), 1)
    if run:
        anomalies, total = ti.fetch_anomalies(g.conn, run["id"], request.args.get("kind") or None,
                                              request.args.get("asrc") or None, request.args.get("severity") or None,
                                              100, (page - 1) * 100)
        offsets = ti.run_offsets(g.conn, run["id"])
    po = svg = None
    po_untrusted = set(request.args.getlist("po_untrusted")) if request.args.get("po") else \
        (set(run["params"]["untrusted_sources"]) if run else set())
    tol = run["params"]["cross_tolerance_s"] if run else ti.DEFAULTS["cross_tolerance_s"]
    if request.args.get("po"):
        limit = min(max(request.args.get("po_limit", 150, type=int), 2), 400)
        evs = ti.po_events(g.conn, g.inv_id, _bound(request.args.get("po_start")), _bound(request.args.get("po_end")), limit)
        for e in evs:
            e["untrusted"] = e["source_type"] in po_untrusted
        shifts = {(o["source_type"], o["host"]): o["offset_seconds"] for o in offsets
                  if request.args.get("po_est") and o["status"] == "accepted" and o["significant"]}
        po = build(evs, tol=tol, file_reliable=ti.file_reliability(run), shifts=shifts, max_events=limit)
        svg = render_svg(po, href=lambda i: url_for("event_detail", event_id=i, inv=g.inv_name))

    def bound_text(t):
        from datetime import datetime, timezone
        return "no bound" if t is None else datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    return render_template("integrity.html", run=run, iruns=iruns, anomalies=anomalies, total=total, page=page,
                           offsets=offsets, po=po, svg=svg, po_untrusted=po_untrusted, tol=tol, sources=_sources(),
                           kind_info=ti.KIND_INFO, conditions=ti.ANCHOR_CONDITIONS, d=ti.DEFAULTS,
                           experiments=ti.list_experiments(g.conn, g.inv_id), bound_text=bound_text)


def integrity_run():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    f = request.form
    params = {k: f.get(k) for k in ("order_tolerance_s", "gap_minutes", "cross_tolerance_s", "anchor_min_pairs",
                                    "verify_sample")}
    params["untrusted_sources"] = f.getlist("untrusted_sources")
    try:
        res = ti.run_analysis(g.conn, g.inv_id, _bound(f.get("start")), _bound(f.get("end")), params)
    except Exception as exc:
        return redirect(url_for("integrity_page", inv=g.inv_name, error=f"Analysis failed: {exc}"))
    return redirect(url_for("integrity_page", inv=g.inv_name, irun=res["run_id"]))


def integrity_experiment():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    f = request.form
    try:
        run_experiment(g.conn, g.inv_id, f.get("kind", "offset"), f.get("source", ""), (f.get("host") or "").strip() or None,
                       float(f.get("seconds") or 0), float(f.get("fraction") or 0), int(f.get("seed") or 1),
                       _bound(f.get("start")), _bound(f.get("end")))
    except Exception as exc:
        return redirect(url_for("integrity_page", inv=g.inv_name, error=f"Experiment failed: {exc}"))
    return redirect(url_for("integrity_page", inv=g.inv_name) + "#experiments")


def integrity_export():
    from flask import Response
    run = ti.get_run(g.conn, request.args.get("irun", type=int) or 0)
    if not run:
        return jsonify(error="no such run"), 404
    anomalies, _ = ti.fetch_anomalies(g.conn, run["id"], limit=100000)
    run["anomalies"], run["offsets"] = anomalies, ti.run_offsets(g.conn, run["id"])
    return Response(json.dumps(run, indent=2, default=str), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=netcause_time_integrity.json"})


def api_time_event(event_id):
    ev = get_event(g.conn, event_id)
    if not ev or ev["investigation_id"] != g.inv_id:
        return jsonify(error="event not found"), 404
    run_id = request.args.get("run", type=int) or latest_run_id(g.conn, ev["investigation_id"])
    irun = request.args.get("irun", type=int)
    t = ti.event_temporal(g.conn, ev, irun)
    t["order_gap"] = previous_event_gap(g.conn, event_id)
    return jsonify(event=ev, links=get_event_links(g.conn, event_id, run_id, limit=30), temporal=t)


def register(app, templates, db_path):
    templates["timeline.html"] = TIMELINE
    templates["integrity.html"] = INTEGRITY
    marker = '<div class="nav-group">Output</div>'
    link = ("<a class=\"nav-item {{ 'active' if request.endpoint in ('integrity_page', 'integrity_run', 'integrity_export') }}\" "
            "href=\"{{ url_for('integrity_page', inv=inv) }}\">{{ icon('clock') }}Time integrity</a>\n")
    if marker in templates.get("base.html", "") and "integrity_page" not in templates["base.html"]:
        templates["base.html"] = templates["base.html"].replace(marker, link + marker, 1)
    app.view_functions["timeline"] = timeline_view
    app.add_url_rule("/integrity", "integrity_page", integrity_page)
    app.add_url_rule("/integrity/run", "integrity_run", integrity_run, methods=["POST"])
    app.add_url_rule("/integrity/experiment", "integrity_experiment", integrity_experiment, methods=["POST"])
    app.add_url_rule("/integrity/export", "integrity_export", integrity_export)
    app.add_url_rule("/api/time/event/<int:event_id>", "api_time_event", api_time_event)
    conn = db.connect(db_path)
    ti.ensure_tables(conn)
    conn.close()