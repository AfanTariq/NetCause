# NetCause experiments

Scope 2022-01-18 11:58 to 2022-01-18 12:10: 548 events, sources apache, dns, vpn. Reference: 2 label-consistent pairs (window 1800s). Truth pairs are derived by us from AIT labels.

## Experiment 1: correlation window

| Window | Relationships | TP | FP | FN | Precision | Recall | F1 | Seconds |
|---|---|---|---|---|---|---|---|---|
| 1 min | 289 | 0 | 289 | 2 | 0.0% | 0.0% | n/a | 0.001 |
| 5 min | 306 | 0 | 306 | 2 | 0.0% | 0.0% | n/a | 0.001 |
| 15 min | 306 | 0 | 306 | 2 | 0.0% | 0.0% | n/a | 0.001 |
| 30 min | 306 | 0 | 306 | 2 | 0.0% | 0.0% | n/a | 0.001 |

## Experiment 2: missing log sources

| Scenario | Relationships | TP | FP | FN | Precision | Recall | F1 | Seconds | Supported | Partial | Unsupported |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Baseline (all sources) | 306 | 0 | 306 | 2 | 0.0% | 0.0% | n/a | 0.001 | 3 | 3 | 2 |
| Without apache | 1 | 0 | 1 | 2 | 0.0% | 0.0% | n/a | 0.0 | 3 | 3 | 2 |
| Without dns | 1 | 0 | 1 | 2 | 0.0% | 0.0% | n/a | 0.0 | 3 | 3 | 2 |
| Without vpn | 304 | 0 | 304 | 2 | 0.0% | 0.0% | n/a | 0.001 | 3 | 3 | 2 |
| Without apache and dns | 0 | 0 | 0 | 2 | n/a | 0.0% | n/a | 0.0 | 3 | 3 | 2 |

Supported, Partial and Unsupported count the 8 forensic questions from the sufficiency module.

## Experiment 3: clock offset on dns logs (window 300s)

| Offset | Relationships | TP | FP | FN | Precision | Recall | F1 | Seconds |
|---|---|---|---|---|---|---|---|---|
| +0s | 306 | 0 | 306 | 2 | 0.0% | 0.0% | n/a | 0.001 |
| +30s | 304 | 0 | 304 | 2 | 0.0% | 0.0% | n/a | 0.001 |
| +120s | 220 | 0 | 220 | 2 | 0.0% | 0.0% | n/a | 0.001 |
| +600s | 26 | 0 | 26 | 2 | 0.0% | 0.0% | n/a | 0.0 |
| -120s | 302 | 0 | 302 | 2 | 0.0% | 0.0% | n/a | 0.001 |
