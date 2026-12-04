# Taint evaluation results

Source: `benchmarks/results/taint-2026-12-04-postfreeze`

- `authz-targets`: role held-out, frozen `taint-freeze-v1` (post-freeze), engine `0.6.1` @ `d3fce3b270d5`
- `advisories`: role held-out, frozen `taint-freeze-v1` (post-freeze), engine `0.6.1` @ `d3fce3b270d5`
- `fusion`: role held-out, frozen `taint-freeze-v1` (post-freeze), engine `0.6.1` @ `d3fce3b270d5`

## authz-endpoints

| target | mode | detector | endpoints | found | missed | false_alarms | exact_label_agreement | any_finding |
|---|---|---|---|---|---|---|---|---|
| dvpwa | default | aegis-high | 12 | 0 | 0 | 1 | 11 | – |
| dvpwa | default | aegis-all | 12 | 0 | 0 | 1 | 11 | – |
| dvpwa | default | bandit | 12 | 0 | 0 | 0 | – | 0 |
| dvpwa | default | codeql | 12 | 0 | 0 | 0 | – | 0 |
| dvpwa | default | ruff | 12 | 0 | 0 | 0 | – | 0 |
| dvpwa | default | semgrep | 12 | 0 | 0 | 0 | – | 0 |
| fastapi-template | default | aegis-high | 23 | 0 | 0 | 0 | 23 | – |
| fastapi-template | default | aegis-all | 23 | 0 | 0 | 0 | 23 | – |
| fastapi-template | default | bandit | 23 | 0 | 0 | 0 | – | 0 |
| fastapi-template | default | codeql | 23 | 0 | 0 | 0 | – | 0 |
| fastapi-template | default | ruff | 23 | 0 | 0 | 0 | – | 0 |
| fastapi-template | default | semgrep | 23 | 0 | 0 | 0 | – | 0 |
| vampi | vuln=0 | aegis-high | 14 | 1 | 0 | 3 | 11 | – |
| vampi | vuln=0 | aegis-all | 14 | 1 | 0 | 3 | 11 | – |
| vampi | vuln=0 | bandit | 14 | 0 | 1 | 0 | – | 0 |
| vampi | vuln=0 | codeql | 14 | 0 | 1 | 0 | – | 1 |
| vampi | vuln=0 | ruff | 14 | 0 | 1 | 0 | – | 0 |
| vampi | vuln=0 | semgrep | 14 | 0 | 1 | 0 | – | 0 |
| vampi | vuln=1 | aegis-high | 14 | 3 | 0 | 1 | 13 | – |
| vampi | vuln=1 | aegis-all | 14 | 3 | 0 | 1 | 13 | – |
| vampi | vuln=1 | bandit | 14 | 0 | 3 | 0 | – | 0 |
| vampi | vuln=1 | codeql | 14 | 0 | 3 | 0 | – | 1 |
| vampi | vuln=1 | ruff | 14 | 0 | 3 | 0 | – | 0 |
| vampi | vuln=1 | semgrep | 14 | 0 | 3 | 0 | – | 0 |

## authz-injection

| target | mode | detector | documented | found | missed | false_alarms |
|---|---|---|---|---|---|---|
| dvpwa | default | aegis-all | 1 | 1 | 0 | 0 |
| dvpwa | default | aegis-high | 1 | 0 | 1 | 0 |
| dvpwa | default | bandit | 1 | 1 | 0 | 0 |
| dvpwa | default | codeql | 1 | 0 | 1 | 0 |
| dvpwa | default | ruff | 1 | 1 | 0 | 0 |
| dvpwa | default | semgrep | 1 | 0 | 1 | 0 |
| fastapi-template | default | aegis-all | 0 | 0 | 0 | 0 |
| fastapi-template | default | aegis-high | 0 | 0 | 0 | 0 |
| fastapi-template | default | bandit | 0 | 0 | 0 | 0 |
| fastapi-template | default | codeql | 0 | 0 | 0 | 0 |
| fastapi-template | default | ruff | 0 | 0 | 0 | 0 |
| fastapi-template | default | semgrep | 0 | 0 | 0 | 0 |
| vampi | vuln=0 | aegis-all | 0 | 0 | 0 | 0 |
| vampi | vuln=0 | aegis-high | 0 | 0 | 0 | 0 |
| vampi | vuln=0 | bandit | 0 | 0 | 0 | 1 |
| vampi | vuln=0 | codeql | 0 | 0 | 0 | 0 |
| vampi | vuln=0 | ruff | 0 | 0 | 0 | 1 |
| vampi | vuln=0 | semgrep | 0 | 0 | 0 | 1 |
| vampi | vuln=1 | aegis-all | 1 | 1 | 0 | 0 |
| vampi | vuln=1 | aegis-high | 1 | 1 | 0 | 0 |
| vampi | vuln=1 | bandit | 1 | 1 | 0 | 0 |
| vampi | vuln=1 | codeql | 1 | 0 | 1 | 0 |
| vampi | vuln=1 | ruff | 1 | 1 | 0 | 0 |
| vampi | vuln=1 | semgrep | 1 | 1 | 0 | 0 |

## advisories

| detector | class | pairs | flagged_on_vuln | silent_on_fix | both | note |
|---|---|---|---|---|---|---|
| aegis-all | all | 11 | 3/11 [9.7, 56.6] | 9/11 [52.3, 94.9] | 1/11 [1.6, 37.7] | too few cases to compare |
| aegis-all | authz | 6 | 1/6 [3.0, 56.4] | 6/6 [61.0, 100.0] | 1/6 [3.0, 56.4] | too few cases to compare |
| aegis-all | injection | 5 | 2/5 [11.8, 76.9] | 3/5 [23.1, 88.2] | 0/5 [0.0, 43.4] | too few cases to compare |
| aegis-high | all | 11 | 1/11 [1.6, 37.7] | 10/11 [62.3, 98.4] | 0/11 [0.0, 25.9] | too few cases to compare |
| aegis-high | authz | 6 | 0/6 [0.0, 39.0] | 6/6 [61.0, 100.0] | 0/6 [0.0, 39.0] | too few cases to compare |
| aegis-high | injection | 5 | 1/5 [3.6, 62.4] | 4/5 [37.6, 96.4] | 0/5 [0.0, 43.4] | too few cases to compare |
| bandit | all | 11 | 2/11 [5.1, 47.7] | 9/11 [52.3, 94.9] | 1/11 [1.6, 37.7] | too few cases to compare |
| bandit | authz | 6 | 0/6 [0.0, 39.0] | 6/6 [61.0, 100.0] | 0/6 [0.0, 39.0] | too few cases to compare |
| bandit | injection | 5 | 2/5 [11.8, 76.9] | 3/5 [23.1, 88.2] | 1/5 [3.6, 62.4] | too few cases to compare |
| codeql | all | 11 | 1/11 [1.6, 37.7] | 10/11 [62.3, 98.4] | 0/11 [0.0, 25.9] | too few cases to compare |
| codeql | authz | 6 | 1/6 [3.0, 56.4] | 5/6 [43.6, 97.0] | 0/6 [0.0, 39.0] | too few cases to compare |
| codeql | injection | 5 | 0/5 [0.0, 43.4] | 5/5 [56.6, 100.0] | 0/5 [0.0, 43.4] | too few cases to compare |
| ruff | all | 11 | 2/11 [5.1, 47.7] | 9/11 [52.3, 94.9] | 1/11 [1.6, 37.7] | too few cases to compare |
| ruff | authz | 6 | 0/6 [0.0, 39.0] | 6/6 [61.0, 100.0] | 0/6 [0.0, 39.0] | too few cases to compare |
| ruff | injection | 5 | 2/5 [11.8, 76.9] | 3/5 [23.1, 88.2] | 1/5 [3.6, 62.4] | too few cases to compare |
| semgrep | all | 11 | 2/11 [5.1, 47.7] | 10/11 [62.3, 98.4] | 1/11 [1.6, 37.7] | too few cases to compare |
| semgrep | authz | 6 | 1/6 [3.0, 56.4] | 5/6 [43.6, 97.0] | 0/6 [0.0, 39.0] | too few cases to compare |
| semgrep | injection | 5 | 1/5 [3.6, 62.4] | 5/5 [56.6, 100.0] | 1/5 [3.6, 62.4] | too few cases to compare |

## advisories-errors

_no rows_

## fusion

| target | mode | approach | violations | blocked_correct | blocked_wrong | missed | cases | http_requests |
|---|---|---|---|---|---|---|---|---|
| lab | fixed | static-only | 0 | 0 | 0 | 0 | – | – |
| lab | fixed | dynamic-only | 0 | 0 | 0 | 0 | 9 | 41 |
| lab | fixed | fused | 0 | 0 | 0 | 0 | 0 | 0 |
| lab | vulnerable | static-only | 9 | 9 | 0 | 0 | – | – |
| lab | vulnerable | dynamic-only | 9 | 9 | 0 | 0 | 9 | 41 |
| lab | vulnerable | fused | 9 | 9 | 0 | 0 | 9 | 41 |
| vampi | vuln=0 | static-only | 1 | 1 | 3 | 0 | – | – |
| vampi | vuln=0 | dynamic-only | 1 | 0 | 0 | 1 | 5 | 19 |
| vampi | vuln=0 | fused | 1 | 0 | 0 | 1 | 3 | 14 |
| vampi | vuln=1 | static-only | 3 | 3 | 1 | 0 | – | – |
| vampi | vuln=1 | dynamic-only | 3 | 2 | 0 | 1 | 5 | 19 |
| vampi | vuln=1 | fused | 3 | 2 | 0 | 1 | 3 | 14 |
