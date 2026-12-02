"""Investigation report: JSON and PDF. Wording stays at 'correlated', never 'proven'."""
import json
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from core.evidence_sufficiency import assess, summarize
from core.timeline import build_timeline, get_event, timezone_note
from database import db

LIMITATIONS = [
    "Relationships are correlations from shared identifiers and timing. None proves causality or intent.",
    "Scores are initial design weights used to rank relationships. They are not probabilities.",
    "Logs without timezone information were read as UTC, so cross-source ordering depends on that assumption.",
    "A missing log does not show that an event did not happen. Unsupported means these logs cannot answer it.",
    "Attack labels come from the AIT dataset and were used only for validation, never for correlation.",
]


def build_report(conn, inv_id, inv_name, run_id=None, start=None, end=None, max_timeline=40, max_rels=20):
    files = [dict(f) for f in db.list_evidence_files(conn, inv_id)]
    by_source = {r["source_type"]: r["n"] for r in db.count_events_by_source(conn, inv_id)}
    run = None
    cats = {}
    rels = []
    if run_id:
        row = conn.execute("SELECT * FROM correlation_runs WHERE id = ?", (run_id,)).fetchone()
        run = dict(row) if row else None
        cats = {r["category"]: r["n"] for r in conn.execute(
            "SELECT category, COUNT(*) AS n FROM relationships WHERE run_id = ? GROUP BY category", (run_id,))}
        for r in conn.execute(
                "SELECT r.id, r.category, r.score, r.time_diff_seconds, r.reason, r.event_a_id, r.event_b_id, "
                "ea.timestamp AS a_ts, ea.description AS a_desc, eb.timestamp AS b_ts, eb.description AS b_desc "
                "FROM relationships r JOIN events ea ON ea.id = r.event_a_id JOIN events eb ON eb.id = r.event_b_id "
                "WHERE r.run_id = ? ORDER BY r.score DESC, r.id LIMIT ?", (run_id, max_rels)):
            rels.append(dict(r))
    timeline = []
    events = build_timeline(conn, inv_id, run_id=run_id, limit=max_timeline,
                            start=start, end=end, linked_run=run_id) if run_id else []
    for e in events:
        full = get_event(conn, e["id"])
        timeline.append({"event_id": e["id"], "timestamp_utc": e["timestamp"], "source": e["source_type"],
                         "description": e["description"], "evidence_file": full["filename"],
                         "file_sha256": full["file_sha256"], "line": full["source_line"],
                         "raw_evidence": full["raw_evidence"][:300]})
    from core.answerability import evaluate_investigation
    sufficiency = evaluate_investigation(conn, inv_id, run_id, start, end)["questions"]
    limitations = list(LIMITATIONS)
    note = timezone_note(events)
    if note:
        limitations.append(note)
    return {
        "investigation": inv_name, "investigation_id": inv_id,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scope": {"start": start, "end": end},
        "evidence_files": files, "events_by_source": by_source, "events_total": sum(by_source.values()),
        "correlation_run": run, "relationships_by_category": cats,
        "events_with_links_shown": len(timeline), "timeline": timeline, "top_relationships": rels,
        "sufficiency": sufficiency, "sufficiency_summary": summarize(sufficiency),
        "limitations": limitations,
    }


def write_json(report, path):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)


def write_pdf(report, path):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    st = getSampleStyleSheet()
    small = st["BodyText"].clone("small", fontSize=7.5, leading=9)
    P = lambda text, style=small: Paragraph(escape(str(text)), style)

    def table(data, widths):
        t = Table(data, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dde3ec")),
                               ("GRID", (0, 0), (-1, -1), 0.3, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        return t

    doc = SimpleDocTemplate(path, pagesize=A4, leftMargin=1.5 * cm, rightMargin=1.5 * cm,
                            topMargin=1.5 * cm, bottomMargin=1.5 * cm)
    s = [Paragraph("NetCause forensic report", st["Title"]),
         P(f"Investigation: {report['investigation']} (ID {report['investigation_id']})", st["BodyText"]),
         P(f"Generated (UTC): {report['generated_at_utc']}", st["BodyText"]),
         P(f"Scope: {report['scope']['start'] or 'all'} to {report['scope']['end'] or 'all'}", st["BodyText"]),
         P(f"Events processed: {report['events_total']}  |  by source: {report['events_by_source']}", st["BodyText"])]
    run = report["correlation_run"]
    if run:
        s.append(P(f"Correlation run {run['id']}: window {run['window_seconds']}s, {run['events_in_scope']} events "
                   f"in scope, {run['relationships']} relationships. By category: "
                   f"{report['relationships_by_category']}", st["BodyText"]))

    s += [Spacer(1, 8), Paragraph("Evidence limitations", st["Heading2"])]
    s += [P("- " + l, st["BodyText"]) for l in report["limitations"]]

    s += [Paragraph("Evidence sufficiency", st["Heading2"]), P(report["sufficiency_summary"], st["BodyText"])]
    s.append(table([["Question", "Result", "Evidence", "Limit"]] +
                   [[P(i["question"]), P(i["status"]), P(i["evidence"]), P(i["missing"])]
                    for i in report["sufficiency"]], [5.5 * cm, 2.5 * cm, 4.5 * cm, 5.5 * cm]))

    s.append(Paragraph("Relationships (highest scores first)", st["Heading2"]))
    s.append(table([["Category", "Score", "Gap", "From", "To", "Reason"]] +
                   [[P(r["category"]), P(r["score"]), P(f"{r['time_diff_seconds']:.0f}s"),
                     P(f"#{r['event_a_id']} {r['a_desc'][:50]}"), P(f"#{r['event_b_id']} {r['b_desc'][:50]}"),
                     P(r["reason"][:200])] for r in report["top_relationships"]],
                  [2.2 * cm, 1.1 * cm, 1.1 * cm, 4 * cm, 4 * cm, 6.1 * cm]))

    s.append(Paragraph("Timeline of linked events", st["Heading2"]))
    s.append(table([["Time (UTC)", "Source", "Event", "Evidence (file, line)"]] +
                   [[P(e["timestamp_utc"][:19]), P(e["source"]), P(f"#{e['event_id']} {e['description'][:70]}"),
                     P(f"{e['evidence_file']} line {e['line']}  sha256 {e['file_sha256'][:12]}")]
                    for e in report["timeline"]], [3 * cm, 1.6 * cm, 6.4 * cm, 6.5 * cm]))

    s.append(Paragraph("Evidence files and integrity hashes", st["Heading2"]))
    s.append(table([["File", "Source", "SHA-256", "Events"]] +
                   [[P(f["filename"]), P(f["source_type"]), P(f["sha256"]), P(f["events_parsed"])]
                    for f in report["evidence_files"]], [3.5 * cm, 1.6 * cm, 11 * cm, 1.8 * cm]))
    if report.get("missing_evidence"):
        s.append(Paragraph("Missing evidence", st["Heading2"]))
        s += [P("- " + line, st["BodyText"]) for line in report["missing_evidence"]]
    doc.build(s)