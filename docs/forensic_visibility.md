# Evidence Abstraction and Forensic Visibility Analyzer

Operationalizes the idea in "Auditing Inferential Blind Spots: A Framework for Evaluating Forensic Coverage in
Network Telemetry Architectures" (MDPI Network, 2026): what an investigator can conclude depends on which
attributes the available telemetry keeps. NetCause measures this on stored evidence. It does not reproduce the
paper's framework.

## Principles
- Observed means stored events carry a value. Inferred or guessed values are never counted.
- No packet capture is claimed unless one is imported. Captures are stored as decoded flow, DNS and HTTP events.
- Aggregated evidence exists only inside the experiment, computed from real flow records. It is never stored.
- Original evidence is only read, and fingerprinted before and after each experiment.

## Attribute states
observed (at least 95% of one record type has a value), partial, absent (the format can record it, no stored
event has it, or the parser does not extract it), not applicable (the format does not record it), unavailable
(no events). "Not applicable" comes from the SUPPORT table in core/visibility.py, a declared assumption.

## Capabilities
Each capability lists required attributes (all needed) and supporting attributes (context only).
Supported: all required observed. Unsupported: none observed or partial. Otherwise Partially supported.
Visibility index = 100 x mean of (observed + 0.5 x partial) / required, over capabilities. Not a probability.
Capabilities link to Sufficiency questions (answerability id).

## Experiment
Configurations: detailed (decoded capture events), flow-level (flow records), aggregated (flows grouped by source,
destination, destination port and protocol per time bucket). Measured per configuration: events kept, timeline
completeness (distinct seconds vs detailed), attributes observed and lost, capabilities, relationships from the
correlation engine, and the answerability engine's counts. Without a capture, flow-level and aggregated are
unavailable. Results are saved in `visibility_experiments` and exportable as JSON.

## Limits
- Only attributes the parsers extract are visible. Raw payloads and TLS contents are not stored.
- Attributes may come from different record types of one representation.
- The SUPPORT table and attribute fields are assumptions about the log formats NetCause parses.
- Aggregation and the 95% threshold are design choices, not validated constants.