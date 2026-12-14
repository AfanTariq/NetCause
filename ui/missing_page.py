"""Missing Evidence page. register() replaces the earlier Missing evidence page."""
import json

from flask import Response, g, jsonify, redirect, render_template, request, url_for

from core import missing_experiments as mx
from core.correlation import latest_run_id, list_runs
from core.missing_context import analyze, to_markdown
from core.timeutil import to_bound
from database import db
# ui/missing_page.py: replace "from core.missing_context import analyze, to_markdown" with
from core.findings import analyze
from core.missing_context import to_markdown
# core/missing_experiments.py: replace "from core.missing_context import analyze" with
#from core.findings import analyze
from core import perf

TEMPLATE = """{% extends "base.html" %}
{% block body %}
{% set cs = {'Supported': 'ok', 'Partially supported': 'part', 'Unsupported': 'no'} %}
<h1>Missing evidence context</h1>
<p class="sub">What this investigation lacks and what that means for the analysis. Each gap separates <b>verified</b> findings (counted from stored events), <b>assumptions</b> (documentation NetCause cannot check) and <b>unknowns</b>. A gap is never evidence of deletion or tampering.</p>
{% if request.args.get('error') %}<div class="errbox">{{ request.args.get('error') }}</div>{% endif %}
{% for w in a.catalog_warnings + a.limitations_file.warnings %}<div class="note">{{ w }}</div>{% endfor %}
<form method="get" class="card filterbox"><input type="hidden" name="inv" value="{{ inv }}">
<div class="fgrid">
<label>Correlation run<select name="run"><option value="">none</option>{% for r in runs %}<option value="{{ r.id }}" {{ 'selected' if run_id == r.id }}>run {{ r.id }} ({{ r.window_seconds }}s, {{ r.relationships }} links)</option>{% endfor %}</select></label>
<label>From (UTC)<input name="start" value="{{ request.args.get('start', '') }}" placeholder="2022-01-18 11:58"></label>
<label>To (UTC)<input name="end" value="{{ request.args.get('end', '') }}" placeholder="2022-01-18 12:10"></label>
<label>Report silences longer than (min)<input name="gap" type="number" min="5" value="{{ a.params.gap_minutes }}"></label></div>
<div class="filters"><label class="opt"><input type="checkbox" name="verify" value="1" {{ 'checked' if a.params.verify_hashes }}> re-verify evidence file hashes (slow for large files)</label>
<button>Analyse</button>
<a class="btn ghost" href="{{ url_for('missing_export', inv=inv, run=run_id, start=request.args.get('start'), end=request.args.get('end'), gap=a.params.gap_minutes, fmt='json') }}">Export JSON</a>
<a class="btn ghost" href="{{ url_for('missing_export', inv=inv, run=run_id, start=request.args.get('start'), end=request.args.get('end'), gap=a.params.gap_minutes, fmt='md') }}">Export Markdown</a>
<span class="muted">{{ a.scope.events }} events in scope, {{ a.elapsed_seconds }} s.</span></div></form>

<div class="stats">
{% for k, c in a.categories.items() %}<div class="stat"><div class="k" style="color:{{ c.color }}">{{ c.label }}</div><div class="v">{{ a.counts[k] }}</div></div>{% endfor %}
<div class="stat"><div class="k">Questions not fully supported</div><div class="v">{{ a.answerability.summary['Partially supported'] + a.answerability.summary['Unsupported'] }}</div><div class="s">of {{ a.answerability.summary.total }}</div></div></div>

<details class="card"><summary>Gap categories (NetCause-defined)</summary><table><tr><th>Category</th><th>Definition</th></tr>
{% for k, c in a.categories.items() %}<tr><td><span class="tag" style="border-color:{{ c.color }};color:{{ c.color }}">{{ c.label }}</span></td><td>{{ c.definition }}</td></tr>{% endfor %}</table></details>

<div class="card"><h3>Evidence source inventory</h3>
<div class="scroll"><table><tr><th>Source</th><th>Status</th><th>Files</th><th>Events</th><th>First (UTC)</th><th>Last (UTC)</th><th>Lines not parsed</th><th>Expected by</th><th>Attributes missing or partial</th><th>Known limitation</th></tr>
{% for s in a.inventory %}<tr><td><span class="badge b-{{ s.source }}">{{ s.source }}</span></td>
<td><span class="pill {{ {'present': 'ok', 'files_no_events': 'part', 'not_supplied': 'no'}[s.status] }}">{{ {'present': 'Present', 'files_no_events': 'Files, no events in scope', 'not_supplied': 'Not supplied'}[s.status] }}</span></td>
<td>{{ s.files }}</td><td>{{ s.events }}</td><td class="mono">{{ (s.first or '')[:19].replace('T', ' ') }}</td><td class="mono">{{ (s.last or '')[:19].replace('T', ' ') }}</td><td>{{ s.unparsed }}</td>
<td>{{ s.expected_by }} question(s){{ ' (required)' if s.required }}</td><td>{{ s.insufficient|join(', ') }}</td><td>{{ s.note }}</td></tr>{% endfor %}</table></div>
{% if a.hash_check.enabled %}<p class="muted">Hash re-verification: {{ a.hash_check.checked }} checked, {{ a.hash_check.matched }} matched, {{ a.hash_check.mismatched }} differ, {{ a.hash_check.not_found }} not found on disk (cannot be verified), {{ a.hash_check.skipped_large }} skipped as too large.</p>{% endif %}</div>

<div class="card"><h3>Missing source summary</h3>
<table><tr><th>Source expected by questions</th><th>Status</th><th>Questions</th><th>Required</th></tr>
{% for e in a.expected %}<tr><td><span class="badge b-{{ e.source }}">{{ e.source }}</span></td><td><span class="pill {{ 'ok' if e.present else 'no' }}">{{ 'Present' if e.present else 'Not supplied' }}</span></td><td>{{ e.questions|join(', ') }}</td><td>{{ 'yes' if e.required else 'alternative or optional' }}</td></tr>{% endfor %}</table></div>

<div class="card"><h3>Gap timeline</h3>
{% if a.timeline.lanes %}<p class="muted" style="margin-top:0">{{ a.timeline.from[:19].replace('T', ' ') }} to {{ a.timeline.to[:19].replace('T', ' ') }} UTC. Pale bar: the span a source covers. Coloured blocks: gaps, in the category colours above.</p>
{% for l in a.timeline.lanes %}<div style="display:grid;grid-template-columns:90px 1fr;gap:8px;align-items:center;margin:4px 0"><span class="badge b-{{ l.source }}" style="justify-self:start">{{ l.source }}</span>
<div style="position:relative;height:20px;background:#f1f5f9;border-radius:3px">
{% if l.cover %}<div style="position:absolute;left:{{ l.cover.left }}%;width:{{ l.cover.width }}%;top:7px;height:6px;background:#93c5fd"></div>{% endif %}
{% for s in l.segments %}<div title="{{ s.gap }}: {{ s.text }}" style="position:absolute;left:{{ s.left }}%;width:{{ s.width }}%;top:2px;height:16px;background:{{ a.categories[s.category].color }};opacity:.75"></div>{% endfor %}</div></div>{% endfor %}
{% else %}<p class="muted">No events in this scope.</p>{% endif %}</div>

<div class="card"><h3>Gap classification and impact ({{ gaps|length }}{{ ' shown' if cat }})</h3>
<form method="get" class="filters"><input type="hidden" name="inv" value="{{ inv }}"><input type="hidden" name="run" value="{{ run_id or '' }}"><input type="hidden" name="start" value="{{ request.args.get('start', '') }}"><input type="hidden" name="end" value="{{ request.args.get('end', '') }}"><input type="hidden" name="gap" value="{{ a.params.gap_minutes }}">
<select name="cat"><option value="">all categories</option>{% for k, c in a.categories.items() %}<option value="{{ k }}" {{ 'selected' if cat == k }}>{{ c.label }}</option>{% endfor %}</select><button>Filter</button></form>
{% for g in gaps %}<details class="qitem"><summary><span class="tag" style="border-color:{{ a.categories[g.category].color }};color:{{ a.categories[g.category].color }}">{{ a.categories[g.category].label }}</span> <b>{{ g.id }}</b> {{ g.title }} {% if not g.required %}<span class="tag">optional</span>{% endif %}</summary>
<div class="qbody"><table>
<tr><th>Missing evidence</th><td>{{ g.missing }}</td></tr>
<tr><th>Verified</th><td>{{ g.verified }}</td></tr><tr><th>Assumed</th><td>{{ g.assumed }}</td></tr><tr><th>Unknown</th><td>{{ g.unknown }}</td></tr>
<tr><th>Affected questions</th><td>{% for q in g.questions %}<div><span class="pill {{ cs[q.status] }}">{{ q.status }}</span> {{ q.id }}: {{ q.question }}</div>{% else %}No configured question requires this.{% endfor %}</td></tr>
<tr><th>Affected relationships</th><td>{{ g.relationships.text }}</td></tr>
<tr><th>Affected timeline segment</th><td>{{ g.segment.text if g.segment else 'Not tied to a period' }}</td></tr>
<tr><th>Could resolve it</th><td>{% for r in g.resolvers %}<div><span class="badge b-{{ r.source }}">{{ r.source }}</span> {{ 'imported' if r.imported else 'not imported' }}: {{ r.note }}</div>{% else %}Nothing listed.{% endfor %}</td></tr>
<tr><th>What can and cannot be established</th><td>Can: what the verified finding states. Cannot: why the evidence is missing, whether anything happened in the missing part, or any conclusion that depends on it.</td></tr></table></div></details>
{% else %}<p class="muted">No gaps found with these settings.</p>{% endfor %}
{% for s, n in a.gap_totals.items() if n > 8 %}<p class="muted">{{ s }} has {{ n }} silences over the threshold. The 8 longest are listed.</p>{% endfor %}</div>

<div class="card"><h3>Missing attributes</h3>
{% set attrs = a.gaps|selectattr('category', 'equalto', 'attribute_unavailable')|list %}
{% if attrs %}<table><tr><th>Gap</th><th>Attribute</th><th>Coverage</th><th>Required</th><th>Questions</th></tr>
{% for g in attrs %}<tr><td>{{ g.id }}</td><td>{{ g.title }}</td><td>{{ ((g.coverage * 100)|round(1)) ~ '%' if g.coverage is defined else 'n/a' }}</td><td>{{ 'yes' if g.required else 'optional' }}</td><td>{{ g.questions|map(attribute='id')|join(', ') }}</td></tr>{% endfor %}</table>
{% else %}<p class="muted">Every attribute the configured questions require is sufficiently populated.</p>{% endif %}</div>

<div class="card"><h3>Impact on investigative questions</h3>
<table><tr><th>Question</th><th>Status</th><th>Gaps involved</th><th>Missing evidence (answerability engine)</th></tr>
{% for q in a.questions %}<tr><td>{{ q.id }} {{ q.question }}</td><td><span class="pill {{ cs[q.status] }}">{{ q.status }}</span></td><td>{% for x in q.gaps %}{{ x.id }}{{ ', ' if not loop.last }}{% endfor %}</td><td>{{ q.missing|join('; ') }}</td></tr>{% endfor %}</table>
<p class="muted">Index {{ a.answerability.index }} (0 to 100, not a probability). <a href="{{ url_for('sufficiency', inv=inv, run=run_id) }}">Open the answerability engine</a></p></div>

<div class="card"><h3>Impact on correlation</h3>
{% if run_id %}<p>Run {{ run_id }}: {{ a.relationships.total }} relationships{% for k, n in a.relationships.by_category.items() %}, {{ k }} {{ n }}{% endfor %}.</p>
<table><tr><th>Gap</th><th>Effect on relationships</th></tr>{% for g in a.gaps if g.relationships.count %}<tr><td>{{ g.id }} {{ g.title }}</td><td>{{ g.relationships.text }}</td></tr>{% endfor %}</table>
{% else %}<p class="muted">Select a correlation run to see relationship impact.</p>{% endif %}</div>

<div class="card" id="experiments"><h3>Controlled experiments</h3>
<p class="muted" style="margin-top:0">Modifies an in-memory copy and compares baseline and modified analyses. Baseline ignores the limitations file, so results are reproducible. Simulated limitations are labelled as simulated. The original evidence is fingerprinted before and after. Nothing is simulated for a source that has no events.</p>
<form method="post" action="{{ url_for('missing_experiment') }}" class="filterbox"><input type="hidden" name="inv" value="{{ inv }}">
<div class="fgrid"><label>Experiment<select name="kind"><option value="remove_source">Remove one log source</option><option value="remove_records">Remove selected records</option><option value="remove_attribute">Remove an attribute</option><option value="collection_limit">Simulate a collection limitation</option><option value="retention_limit">Simulate a retention limitation</option></select></label>
<label>Source<select name="source">{% for s in a.inventory if s.status == 'present' %}<option>{{ s.source }}</option>{% endfor %}</select></label>
<label>Attribute (remove attribute)<input name="field" placeholder="extra.domain or username"></label>
<label>Event types to keep (collection)<input name="etypes" placeholder="e.g. dns_query"></label>
<label>Retention hours (retention)<input name="hours" value="1"></label>
<label>Fraction to remove (records)<input name="fraction" value="1"></label><label>Seed<input name="seed" value="1"></label>
<label>Records from (UTC)<input name="win_from"></label><label>Records to (UTC)<input name="win_to"></label>
<label>Scope from (UTC)<input name="scope_start" value="{{ request.args.get('start', '') }}"></label><label>Scope to (UTC)<input name="scope_end" value="{{ request.args.get('end', '') }}"></label>
<label>Correlation window (s)<input name="window" value="300"></label></div><button>Run experiment</button></form>
{% for x in experiments %}{% set r = x.result %}<details style="margin-top:12px" {{ 'open' if loop.first }}><summary><b>#{{ x.id }}</b> {{ x.kind }} on {{ x.source_type }}, {{ x.created_at }}, {{ r.affected.count }} records affected, original evidence {{ 'unchanged' if r.original_unchanged else 'CHANGED' }}</summary>
<p class="muted">Parameters: {{ r.params }}. Fingerprint {{ x.fingerprint.before.sha256[:16] }}... over {{ x.fingerprint.before.events }} events. Affected IDs (first 50): {{ r.affected.sample_ids|join(', ') }}</p>
<p><a class="btn ghost" href="{{ url_for('missing_experiment_export', xid=x.id, inv=inv) }}">Export this experiment (JSON)</a></p>
<table><tr><th>Measure</th><th>Before</th><th>After</th></tr>
<tr><td>Events</td><td>{{ r.baseline.events }}</td><td>{{ r.after.events }}</td></tr>
<tr><td>Questions supported / partial / unsupported</td><td>{{ r.baseline.answerability.summary['Supported'] }} / {{ r.baseline.answerability.summary['Partially supported'] }} / {{ r.baseline.answerability.summary['Unsupported'] }}</td><td>{{ r.after.answerability.summary['Supported'] }} / {{ r.after.answerability.summary['Partially supported'] }} / {{ r.after.answerability.summary['Unsupported'] }}</td></tr>
<tr><td>Answerability index</td><td>{{ r.baseline.answerability.index }}</td><td>{{ r.after.answerability.index }}</td></tr>
<tr><td>Relationships</td><td>{{ r.baseline.relationships.total }}</td><td>{{ r.after.relationships.total }}</td></tr>
{% for k, c in a.categories.items() %}<tr><td>{{ c.label }}</td><td>{{ r.baseline.gap_counts[k] }}</td><td>{{ r.after.gap_counts[k] }}</td></tr>{% endfor %}</table>
{% if r.comparison.questions_changed %}<p><b>Questions that changed:</b></p><ul>{% for q in r.comparison.questions_changed %}<li>{{ q.id }}: {{ q.before }} &rarr; <b>{{ q.after }}</b></li>{% endfor %}</ul>{% else %}<p>No question changed status.</p>{% endif %}
{% if r.comparison.new_gaps %}<p><b>New gaps:</b></p><ul>{% for g in r.comparison.new_gaps %}<li>{{ a.categories[g.category].label }}: {{ g.title }}</li>{% endfor %}</ul>{% endif %}
{% if r.simulated_limitation %}<p class="muted">Simulated limitation added to the modified analysis: {{ r.simulated_limitation.description }}</p>{% endif %}</details>{% endfor %}
{% if not experiments %}<p class="muted" style="margin-top:10px">No experiments yet.</p>{% endif %}</div>

<details class="card"><summary>Methodology, assumptions and limits</summary><ul>
<li>Research connection: the DFRWS 2025 SoK on timeline-based reconstruction discusses evidence persistence and missing artifacts. This page operationalizes that concern on stored evidence. It does not reproduce a method from the paper.</li>
<li>Expected sources and attributes come from the question catalog, so changing the catalog changes what counts as missing.</li>
<li>Silences are measured per source at minute resolution, and incomplete coverage compares each source's span with the others. Both are classified unexplained unless a documented limitation overlaps.</li>
<li>Documented limitations come only from <span class="mono">config/evidence_limitations.json</span> (see the example file). NetCause records them as assumptions and cannot verify them.</li>
<li>Integrity discrepancies are limited to a re-computed hash differing from the import hash and the time-integrity findings. They do not identify a cause.</li>
<li>Impact counts are descriptive. A gap lists the questions whose requirements name the source or attribute, so a listed question may not actually need the missing part.</li>
<li>Limits: absent attributes may be a parser limit, scope filters change what counts as missing, and experiments apply to the stored events, not to the original systems.</li></ul></details>
{% endblock %}"""


def _bounds():
    out = {}
    for k in ("start", "end"):
        try:
            out[k] = to_bound(request.values.get(k, "").strip())
        except (ValueError, TypeError):
            out[k] = None
    return out["start"], out["end"]


def _analysis():
    start, end = _bounds()
    run_id = request.args.get("run", type=int) if request.args.get("run") is not None else latest_run_id(g.conn, g.inv_id)
    gap = min(max(request.args.get("gap", 30, type=int), 5), 10080)
    # Hash re-verification reads every evidence file. It only runs for a scoped request, never for the whole investigation.
    verify = bool(request.args.get("verify")) and bool(start or end)
    if verify:
        return analyze(g.conn, g.inv_id, run_id, start, end, gap, True), run_id
    a = perf.cached(g.conn, g.inv_id, "missing", {"run": run_id, "start": start, "end": end, "gap": gap},
                    lambda: analyze(g.conn, g.inv_id, run_id, start, end, gap, False))
    return dict(a), run_id
def page():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    a, run_id = _analysis()
    cat = request.args.get("cat") or None
    gaps = [x for x in a["gaps"] if not cat or x["category"] == cat]
    return render_template("missing.html", a=a, run_id=run_id, runs=list_runs(g.conn, g.inv_id), gaps=gaps, cat=cat,
                           experiments=mx.list_experiments(g.conn, g.inv_id))


def export():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    a, _ = _analysis()
    if request.args.get("fmt") == "md":
        return Response(to_markdown(a), mimetype="text/markdown", headers={"Content-Disposition": "attachment; filename=netcause_missing_evidence.md"})
    a["investigation"], a["experiments"] = g.inv_name, mx.list_experiments(g.conn, g.inv_id)
    return Response(json.dumps(a, indent=2, default=str), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=netcause_missing_evidence.json"})


def experiment():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    f = request.form
    try:
        def b(k):
            return to_bound(f.get(k, "").strip()) if f.get(k, "").strip() else None
        params = {"field": (f.get("field") or "").strip(), "event_types": [x.strip() for x in (f.get("etypes") or "").split(",") if x.strip()],
                  "hours": float(f.get("hours") or 0), "fraction": float(f.get("fraction") or 1), "seed": int(f.get("seed") or 1),
                  "win_from": b("win_from"), "win_to": b("win_to")}
        mx.run_experiment(g.conn, g.inv_id, f.get("kind", ""), f.get("source", ""), params, b("scope_start"), b("scope_end"),
                          int(f.get("window") or 300))
    except Exception as exc:
        return redirect(url_for("missing_page", inv=g.inv_name, error=f"Experiment failed: {exc}") + "#experiments")
    return redirect(url_for("missing_page", inv=g.inv_name) + "#experiments")


def experiment_export(xid):
    x = mx.get_experiment(g.conn, xid)
    if not x:
        return jsonify(error="no such experiment"), 404
    return Response(json.dumps(x, indent=2, default=str), mimetype="application/json",
                    headers={"Content-Disposition": f"attachment; filename=netcause_missing_experiment_{xid}.json"})


def register(app, templates, db_path):
    templates["missing.html"] = TEMPLATE
    app.view_functions["missing_page"] = page
    app.add_url_rule("/missing/export", "missing_export", export)
    app.add_url_rule("/missing/experiment", "missing_experiment", experiment, methods=["POST"])
    app.add_url_rule("/missing/experiment/<int:xid>/export", "missing_experiment_export", experiment_export)
    conn = db.connect(db_path)
    mx.ensure_tables(conn)
    conn.close()