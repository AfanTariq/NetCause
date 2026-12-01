# NetCause experiments

Scope 2022-01-18 11:58 to 2022-01-18 12:10: 596 events, sources apache, dns, suricata, vpn. Reference: 2 label-consistent pairs (window 1800s). Truth pairs are derived by us from AIT labels.

## Experiment 1: correlation window

| Window | Relationships | TP | FP | FN | Precision | Recall | F1 | Seconds |
|---|---|---|---|---|---|---|---|---|
| 1 min | 406 | 2 | 404 | 0 | 0.5% | 100.0% | 1.0% | 0.001 |
| 5 min | 439 | 2 | 437 | 0 | 0.5% | 100.0% | 0.9% | 0.001 |
| 15 min | 444 | 2 | 442 | 0 | 0.5% | 100.0% | 0.9% | 0.001 |
| 30 min | 444 | 2 | 442 | 0 | 0.5% | 100.0% | 0.9% | 0.001 |

## Experiment 2: missing log sources

| Scenario | Relationships | TP | FP | FN | Precision | Recall | F1 | Seconds | Supported | Partial | Unsupported |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Baseline (all sources) | 439 | 2 | 437 | 0 | 0.5% | 100.0% | 0.9% | 0.001 | 4 | 4 | 1 |
| Without apache | 125 | 2 | 123 | 0 | 1.6% | 100.0% | 3.1% | 0.0 | 3 | 3 | 3 |
| Without dns | 10 | 0 | 10 | 2 | 0.0% | 0.0% | n/a | 0.0 | 3 | 4 | 2 |
| Without suricata | 324 | 2 | 322 | 0 | 0.6% | 100.0% | 1.2% | 0.001 | 3 | 4 | 2 |
| Without vpn | 419 | 0 | 419 | 2 | 0.0% | 0.0% | n/a | 0.001 | 3 | 3 | 3 |
| Without apache and dns | 0 | 0 | 0 | 2 | n/a | 0.0% | n/a | 0.0 | 2 | 2 | 5 |

Supported, Partial and Unsupported count the 8 forensic questions from the sufficiency module.

## Experiment 3: clock offset on dns logs (window 300s)

| Offset | Relationships | TP | FP | FN | Precision | Recall | F1 | Seconds |
|---|---|---|---|---|---|---|---|---|
| +0s | 439 | 2 | 437 | 0 | 0.5% | 100.0% | 0.9% | 0.001 |
| +30s | 367 | 0 | 367 | 2 | 0.0% | 0.0% | n/a | 0.001 |
| +120s | 268 | 0 | 268 | 2 | 0.0% | 0.0% | n/a | 0.001 |
| +600s | 59 | 0 | 59 | 2 | 0.0% | 0.0% | n/a | 0.0 |
| -120s | 428 | 0 | 428 | 2 | 0.0% | 0.0% | n/a | 0.001 |
