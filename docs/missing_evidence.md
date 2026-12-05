# Missing Evidence Context Analyzer

Operationalizes the concern in the DFRWS 2025 SoK on timeline-based event reconstruction (evidence persistence and
missing artifacts): conclusions are limited by what evidence is missing, and the limits must be stated precisely.
NetCause implements a small deterministic subset. It does not reproduce the SoK's methods.

## Principles
- Evidence is read-only. Experiments run on in-memory copies and fingerprint the original before and after.
- Each gap separates verified (counted from stored data), assumed (documentation NetCause cannot check) and unknown.
- A gap is never described as deletion or tampering.

## Categories (NetCause-defined)
source_not_supplied, attribute_unavailable, documented_collection, documented_retention, unexplained_gap,
integrity_discrepancy. Definitions are on the page and in core/missing_context.py.

## Detection
- Expected sources and attributes come from the question catalog (core/question_catalog.py).
- Silence: a source with no events for longer than the threshold (minute resolution).
- Coverage: a source starts later or ends earlier than the others by at least the threshold.
- Documented limitations: config/evidence_limitations.json (collection or retention, optional time window).
  A silence overlapping a documented window is classified as that documented limitation.
- Integrity: optional re-hash of evidence files against the import-time SHA-256; time-integrity findings
  (stored timestamp differs from raw record; tunnel traffic before assignment).

## Impact
Per gap: affected questions (those whose requirements name the source or attribute, with their current status),
relationship counts from the selected run, the affected period, sources that could resolve it, and what can and
cannot be established.

## Experiments
remove_source, remove_records (window, fraction, seed), remove_attribute, collection_limit (keep only listed
event types), retention_limit (keep only the last N hours of a source). Parameters, seed, affected IDs, before and
after metrics and the evidence fingerprint are saved in missing_experiments. Baseline ignores the limitations
file so results are reproducible. Simulated limitations are labelled as simulated.

## Limits
- Absent attributes may be a parser limit, not a log limit.
- Scope filters change what counts as missing.
- Affected-question lists are descriptive; a listed question may not need the missing part.
- A hash check cannot run if the file is no longer at its stored path.