# Taint evaluation results

Source: `benchmarks/results/taint-2026-12-04-postfreeze2`

- `authz-targets`: role held-out, frozen `taint-freeze-v1` (post-freeze), engine `0.6.1` @ `1ff98e9fbf47`
- `fusion`: role held-out, frozen `taint-freeze-v1` (post-freeze), engine `0.6.1` @ `1ff98e9fbf47`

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
| vampi | vuln=0 | aegis-high | 14 | 1 | 0 | 0 | 14 | – |
| vampi | vuln=0 | aegis-all | 14 | 1 | 0 | 0 | 14 | – |
| vampi | vuln=0 | bandit | 14 | 0 | 1 | 0 | – | 0 |
| vampi | vuln=0 | codeql | 14 | 0 | 1 | 0 | – | 1 |
| vampi | vuln=0 | ruff | 14 | 0 | 1 | 0 | – | 0 |
| vampi | vuln=0 | semgrep | 14 | 0 | 1 | 0 | – | 0 |
| vampi | vuln=1 | aegis-high | 14 | 3 | 0 | 0 | 14 | – |
| vampi | vuln=1 | aegis-all | 14 | 3 | 0 | 0 | 14 | – |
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

## fusion

| target | mode | approach | violations | blocked_correct | blocked_wrong | missed | cases | http_requests |
|---|---|---|---|---|---|---|---|---|
| lab | fixed | static-only | 0 | 0 | 0 | 0 | – | – |
| lab | fixed | dynamic-only | 0 | 0 | 0 | 0 | 9 | 41 |
| lab | fixed | fused | 0 | 0 | 0 | 0 | 0 | 0 |
| lab | vulnerable | static-only | 9 | 9 | 0 | 0 | – | – |
| lab | vulnerable | dynamic-only | 9 | 9 | 0 | 0 | 9 | 41 |
| lab | vulnerable | fused | 9 | 9 | 0 | 0 | 9 | 41 |
| vampi | vuln=0 | static-only | 1 | 1 | 0 | 0 | – | – |
| vampi | vuln=0 | dynamic-only | 1 | 0 | 0 | 1 | 5 | 19 |
| vampi | vuln=0 | fused | 1 | 0 | 0 | 1 | 0 | 0 |
| vampi | vuln=1 | static-only | 3 | 3 | 0 | 0 | – | – |
| vampi | vuln=1 | dynamic-only | 3 | 2 | 0 | 1 | 5 | 19 |
| vampi | vuln=1 | fused | 3 | 2 | 0 | 1 | 2 | 10 |
