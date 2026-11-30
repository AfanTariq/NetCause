# NetCause experiments

Scope 2022-01-18 11:58 to 2022-01-18 12:10: 548 events, sources apache, dns, vpn. Reference: 2 label-consistent pairs (window 1800s). Truth pairs are derived by us from AIT labels.

## Experiment 1: correlation window

| Window | Relationships | TP | FP | FN | Precision | Recall | F1 | Seconds |
|---|---|---|---|---|---|---|---|---|
| 1 min | 307 | 2 | 305 | 0 | 0.7% | 100.0% | 1.3% | 0.001 |
| 5 min | 324 | 2 | 322 | 0 | 0.6% | 100.0% | 1.2% | 0.001 |
| 15 min | 324 | 2 | 322 | 0 | 0.6% | 100.0% | 1.2% | 0.001 |
| 30 min | 324 | 2 | 322 | 0 | 0.6% | 100.0% | 1.2% | 0.001 |

## Experiment 2: missing log sources

| Scenario | Relationships | TP | FP | FN | Precision | Recall | F1 | Seconds | Supported | Partial | Unsupported |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Baseline (all sources) | 324 | 2 | 322 | 0 | 0.6% | 100.0% | 1.2% | 0.001 | 3 | 4 | 1 |
| Without apache | 10 | 2 | 8 | 0 | 20.0% | 100.0% | 33.3% | 0.0 | 2 | 3 | 3 |
| Without dns | 10 | 0 | 10 | 2 | 0.0% | 0.0% | n/a | 0.0 | 2 | 4 | 2 |
| Without vpn | 304 | 0 | 304 | 2 | 0.0% | 0.0% | n/a | 0.001 | 2 | 3 | 3 |
| Without apache and dns | 0 | 0 | 0 | 2 | n/a | 0.0% | n/a | 0.0 | 1 | 1 | 6 |

Supported, Partial and Unsupported count the 8 forensic questions from the sufficiency module.

## Experiment 3: clock offset on dns logs (window 300s)

| Offset | Relationships | TP | FP | FN | Precision | Recall | F1 | Seconds |
|---|---|---|---|---|---|---|---|---|
| +0s | 324 | 2 | 322 | 0 | 0.6% | 100.0% | 1.2% | 0.001 |
| +30s | 322 | 0 | 322 | 2 | 0.0% | 0.0% | n/a | 0.001 |
| +120s | 229 | 0 | 229 | 2 | 0.0% | 0.0% | n/a | 0.002 |
| +600s | 35 | 0 | 35 | 2 | 0.0% | 0.0% | n/a | 0.0 |
| -120s | 320 | 0 | 320 | 2 | 0.0% | 0.0% | n/a | 0.001 |
