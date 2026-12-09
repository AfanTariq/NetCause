"""Sufficiency page, rebuilt on the Forensic Question Answerability Engine."""
import json
from tracemalloc import start

from flask import Response, g, redirect, render_template, request, url_for

from core.answerability import evaluate_investigation
from core.correlation import latest_run_id, list_runs
from core.timeutil import to_bound
from core.shared import answerability
TEMPLATE = """{% extends "base.html" %}
{% block body %}
{% set cls = {'Supported': 'ok', 'Partially supported': 'part', 'Unsupported': 'no', 'met': 'ok', 'partial': 'part', 'missing': 'no'} %}
{% set sm = res.summary %}
<h1>Forensic question answerability engine</h1>
<p class="sub">Which investigative questions the imported evidence can answer. Each verdict comes from counting stored events, fields and relationships against fixed requirements. Unsupported means these logs cannot answer the question. It never means the activity did not happen.</p>
{% if scope_note %}<div class="note">{{ scope_note }}</div>{% endif %}
{% for w in res.catalog.warnings %}<div class="note">Catalog: {{ w }}</div>{% endfor %}

<form method="get" class="card filterbox"><input type="hidden" name="inv" value="{{ inv }}">
<div class="fgrid">
<label>Correlation run<select name="run"><option value="">none</option>{% for r in runs %}<option value="{{ r.id }}" {{ 'selected' if run_id == r.id }}>run {{ r.id }} ({{ r.window_seconds }}s, {{ r.relationships }} links)</option>{% endfor %}</select></label>
<label>From (UTC)<input name="start" value="{{ request.args.get('start', '') }}" placeholder="2022-01-18 11:58"></label>
<label>To (UTC)<input name="end" value="{{ request.args.get('end', '') }}" placeholder="2022-01-18 12:10"></label>
</div>
<div class="filters"><button>Assess</button>
<a class="btn ghost" href="{{ url_for('sufficiency_export', inv=inv, run=run_id, start=request.args.get('start'), end=request.args.get('end')) }}">Export JSON</a>
<span class="muted">{{ res.scope.events_in_scope }} events in scope, evaluated in {{ res.elapsed_seconds }} s. A start and end make this faster on large investigations.</span></div></form>

<div class="stats">
<div class="stat"><div class="k">Questions evaluated</div><div class="v">{{ sm.total }}</div></div>
<div class="stat"><div class="k">Supported</div><div class="v">{{ sm['Supported'] }}</div></div>
<div class="stat"><div class="k">Partially supported</div><div class="v">{{ sm['Partially supported'] }}</div></div>
<div class="stat"><div class="k">Unsupported</div><div class="v">{{ sm['Unsupported'] }}</div></div>
<div class="stat"><div class="k">Answerability index</div><div class="v">{{ res.index }}</div><div class="s">0 to 100, not a probability</div></div>
<div class="stat"><div class="k">Relevant answerability index</div><div class="v">{{ res.index_relevant }}</div><div class="s">0 to 100, not a probability</div></div>
<div class="stat"><div class="k">Requirement coverage</div><div class="v">{{ res.coverage.percent }}%</div><div class="s">{{ res.coverage.met }} of {{ res.coverage.total }} fully met</div></div>
</div>
{% if sm.total %}<div class="sbar" title="Supported / partial / unsupported">
<div style="width:{{ sm['Supported'] / sm.total * 100 }}%;background:#16a34a"></div>
<div style="width:{{ sm['Partially supported'] / sm.total * 100 }}%;background:#d97706"></div>
<div style="width:{{ sm['Unsupported'] / sm.total * 100 }}%;background:#dc2626"></div></div>{% endif %}

<div class="card" style="margin-top:16px"><h3>Evidence in scope</h3>
{% if res.scope.sources %}<table><tr><th>Source</th><th>Events</th></tr>{% for s, n in res.scope.sources.items() %}<tr><td><span class="badge b-{{ s }}">{{ s }}</span></td><td>{{ n }}</td></tr>{% endfor %}</table>
{% else %}<p class="muted">No events in this scope.</p>{% endif %}</div>

<div class="card"><h3>Missing evidence summary</h3>
{% if res.missing_summary %}<p class="muted" style="margin-top:0">Requirements that are not fully met, most widely needed first.</p>
<div class="scroll"><table><tr><th>Evidence needed</th><th>State</th><th>Required for</th><th>Why</th></tr>
{% for m in res.missing_summary %}<tr><td>{{ m.need }}{% if not m.mandatory %} <span class="tag">optional</span>{% endif %}</td><td><span class="pill {{ cls[m.state] }}">{{ m.state }}</span></td><td>{{ m.questions|join(', ') }}</td><td>{{ m.why }}</td></tr>{% endfor %}</table></div>
{% else %}<p class="muted">Every requirement is met.</p>{% endif %}</div>

<div class="filters">
<input id="qsearch" placeholder="Search questions" aria-label="Search questions">
<select id="qcat" aria-label="Category"><option value="">all categories</option>{% for c in cats %}<option>{{ c }}</option>{% endfor %}</select>
<button class="btn ghost qstatus on" data-status="">All</button>
<button class="btn ghost qstatus" data-status="Supported">Supported</button>
<button class="btn ghost qstatus" data-status="Partially supported">Partial</button>
<button class="btn ghost qstatus" data-status="Unsupported">Unsupported</button>
<span id="qcount" class="muted"></span></div>

<div id="qlist">
{% for q in res.questions %}<details class="qitem" data-status="{{ q.status }}" data-cat="{{ q.category }}" data-text="{{ (q.id ~ ' ' ~ q.question ~ ' ' ~ q.description ~ ' ' ~ q.explanation ~ ' ' ~ (q.missing_evidence|join(' ')))|lower }}">
<summary><span class="pill {{ cls[q.status] }}">{{ q.status }}</span> <b>{{ q.question }}</b> <span class="tag">{{ q.category }}</span> <span class="tag">{{ q.id }}</span> <span class="tag">score {{ '%.2f'|format(q.score) }}</span></summary>
<div class="qbody">
{% if q.description %}<p class="muted">{{ q.description }}</p>{% endif %}
<p><b>Explanation.</b> {{ q.explanation }}</p>
<table><tr><th>Requirement</th><th>Result</th><th>Required evidence</th><th>Available evidence</th><th>Missing evidence</th></tr>
{% for r in q.requirements %}<tr><td>{{ r.kind }} <span class="tag">{{ 'required' if r.mandatory else 'optional' }}</span>{% if r.weight != 1 %} <span class="tag">weight {{ r.weight }}</span>{% endif %}</td>
<td><span class="pill {{ cls[r.state] }}">{{ r.state }}</span></td>
<td>{{ r.required }}{% if r.options %}<ul class="plain">{% for o in r.options %}<li><span class="pill {{ cls[o.state] }}">{{ o.state }}</span> credit {{ '%g'|format(o.credit) }}: {{ o.required }}</li>{% endfor %}</ul>{% endif %}</td>
<td>{{ r.available }}</td><td>{{ r.missing }}</td></tr>{% endfor %}</table>

<h3 style="margin-top:12px">Supporting event IDs</h3>
{% if q.supporting_events %}<p>{% for s in q.supporting_events %}<a href="{{ url_for('event_detail', event_id=s.id, inv=inv, run=run_id) }}">#{{ s.id }}</a>{{ ', ' if not loop.last }}{% endfor %} <span class="muted">(a sample of matching events, at most {{ q.supporting_events|length }} shown per question)</span></p>
<div class="scroll"><table><tr><th>Event</th><th>Time (UTC)</th><th>Source</th><th>Type</th><th>File and line</th><th>Description</th></tr>
{% for s in q.supporting_events %}<tr><td><a href="{{ url_for('event_detail', event_id=s.id, inv=inv, run=run_id) }}">#{{ s.id }}</a></td><td class="mono">{{ s.timestamp[:19].replace('T', ' ') }}</td>
<td><span class="badge b-{{ s.source }}">{{ s.source }}</span></td><td>{{ s.event_type }}</td><td class="mono" title="{{ s.path }}">{{ s.filename }}:{{ s.line }}</td><td>{{ s.description }}</td></tr>{% endfor %}</table></div>
{% else %}<p class="muted">No supporting events found.</p>{% endif %}

<h3 style="margin-top:12px">Source files</h3>
{% if q.source_files %}<ul class="plain">{% for f in q.source_files %}<li><span class="badge b-{{ f.source }}">{{ f.source }}</span> <span class="mono" title="{{ f.path }}">{{ f.filename }}</span>{% if f.events %} <span class="muted">{{ f.events }} matching-type events</span>{% endif %}</li>{% endfor %}</ul>
{% else %}<p class="muted">None.</p>{% endif %}

{% if q.limitations %}<h3 style="margin-top:12px">Evidence limitations</h3><ul>{% for l in q.limitations %}<li>{{ l }}</li>{% endfor %}</ul>{% endif %}
</div></details>{% endfor %}</div>

<details class="card"><summary>Scoring methodology</summary>
<ul>{% for m in res.method %}<li>{{ m }}</li>{% endfor %}</ul>
<p>This run: index {{ res.index }} from {{ sm.total }} questions. Coverage {{ res.coverage.met }} of {{ res.coverage.total }} requirements.</p></details>

<details class="card"><summary>Question catalog ({{ res.catalog.count }} questions, {{ res.catalog.custom }} custom)</summary>
<p>Questions are data, not code. The core catalog is in <span class="mono">core/question_catalog.py</span>. Add your own in <span class="mono">config/custom_questions.json</span> (copy <span class="mono">config/custom_questions.example.json</span>) and reload this page. See <span class="mono">docs/answerability_engine.md</span>.</p>
<table><tr><th>ID</th><th>Question</th><th>Category</th><th>Origin</th><th>Requirements</th><th>Weight</th></tr>
{% for q in res.questions %}<tr><td>{{ q.id }}</td><td>{{ q.question }}</td><td>{{ q.category }}</td><td>{{ q.origin }}</td><td>{{ q.requirements|length }}</td><td>{{ q.weight }}</td></tr>{% endfor %}</table></details>
<script src="{{ url_for('static', filename='netcause.js') }}"></script>
{% endblock %}"""


def _bounds():
    raw = {k: request.args.get(k, "").strip() for k in ("start", "end")}
    out, bad = {}, []
    for k, v in raw.items():
        try:
            out[k] = to_bound(v)
        except (ValueError, TypeError):
            out[k] = None
            bad.append(k)
    note = None
    if bad:
        note = "Could not read the " + " and ".join(bad) + " time, so it was ignored. Use a form such as 2022-01-18 12:10."
    return out["start"], out["end"], note


def _run_id():
    return request.args.get("run", type=int) or (latest_run_id(g.conn, g.inv_id) if request.args.get("run") is None else None)


def page():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    run_id = _run_id()
    start, end, note = _bounds()
    res = answerability(g.conn, g.inv_id, run_id, start, end)          # in page()
    res = dict(answerability(g.conn, g.inv_id, _run_id(), start, end))  # in export(), before adding 'investigation'
    return render_template("sufficiency.html", res=res, run_id=run_id, runs=list_runs(g.conn, g.inv_id),
                           cats=sorted({q["category"] for q in res["questions"]}), scope_note=note)


def export():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    start, end, _ = _bounds()
    res = answerability(g.conn, g.inv_id, run_id, start, end)          # in page()
    res = dict(answerability(g.conn, g.inv_id, _run_id(), start, end))  # in export(), before adding 'investigation'
    res["investigation"] = g.inv_name
    return Response(json.dumps(res, indent=2, default=str), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=netcause_answerability.json"})


def register(app, templates):
    templates["sufficiency.html"] = TEMPLATE
    app.view_functions["sufficiency"] = page
    app.add_url_rule("/sufficiency/export", endpoint="sufficiency_export", view_func=export)