# Forensic Question Answerability Engine

Operationalizes the idea in Olegard, Axelsson and Li (2025), "When is logging sufficient? Tracking event
causality for improved forensic analysis and correlation": a log set is sufficient for a forensic question only
if it records the sources, attributes and identifiers that question needs. NetCause tests this against the
events actually stored for an investigation. It does not reproduce the paper's gretel-number logging.

## Principles
- Deterministic: the same events, scope and run always give the same result.
- Evidence-linked: every verdict lists supporting event IDs, source files and the missing evidence.
- No model output, no threat intelligence, no probabilities.
- Absence of a log is a limit of the evidence, not proof that nothing happened.

## Requirement kinds
| Kind | Met when |
|---|---|
| source | at least `min_events` events exist from any listed source (optionally of `event_types`) |
| attribute | `field` is populated in at least `min_coverage` (default 0.95) of the matching events |
| identifier | one value of one listed field appears in records of at least `min_sources` different sources |
| relationship | the selected correlation run holds at least `min_count` relationships (optionally of `categories`) |
| sequence | events exist from at least `min_sources` different sources |
| temporal | no matching event comes from a log without a stated timezone |
| any_of | the best option scores, option score x `credit` (credit below 1 marks indirect evidence) |

Fields: `source_ip`, `destination_ip`, `username`, `host`, `extra.<name>` (a parsed field stored with the event).
Partial: some matching evidence exists but the threshold is not reached (0.5). Missing: none (0.0).

## Status and scores
- Supported: every mandatory requirement met. Unsupported: no mandatory requirement met or partial. Otherwise Partially supported.
- Optional requirements (`"mandatory": false`) change the score, never the status.
- Question score = sum(weight x requirement score) / sum(weight).
- Answerability index = 100 x sum(question weight x question score) / sum(question weight).
- Requirement coverage = requirements fully met / all requirements.
- The index and the coverage measure how complete the evidence is against the catalog. They are not probabilities.

## Adding a question
Add a dict to `CORE_QUESTIONS` in `core/question_catalog.py`, or put it in `config/custom_questions.json`
(`{"questions": [...]}`). Required keys: `id`, `question`, `requirements`. Optional: `category`, `description`,
`weight`, `limitations`, `enabled`, and `override` (to replace a core question with the same id).
The engine, UI, export and report pick it up without code changes. Invalid questions are skipped with a warning.

## Known limits
- A field counted as missing may be absent from the log or simply not extracted by NetCause's parser.
- Evidence is evaluated within the chosen time scope. Relationship requirements use the selected run's own scope.
- "Suspicious destination" means a sensor alert only.
- The Overview, Missing Evidence and experiment tools still use the 9 quick rules in core/evidence_sufficiency.py.