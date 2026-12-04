# Taint evaluation results

Source: `benchmarks/results/taint-2026-12-04-speed`

- `speed`: role held-out, frozen `taint-freeze-v1`, engine `0.6.1` @ `3755ed31821b`

## speed

| repository | pushes | median_changed_s | p95_changed_s | median_full_s | peak_rss_mb | cache_bytes | incremental_equals_full |
|---|---|---|---|---|---|---|---|
| VAmPI | 30 | 0.076 | 0.11 | 0.093 | 40.3 | 40176 | 30/30 |
| dvpwa | 14 | 0.062 | 0.095 | 0.0865 | 40.3 | 46044 | 14/14 |
| full-stack-fastapi-template | 30 | 0.1945 | 0.215 | 0.318 | 51.6 | 116788 | 30/30 |
| microblog | 24 | 0.1055 | 0.209 | 0.106 | 50.5 | 88032 | 24/24 |
| pygoat | 30 | 0.36750000000000005 | 0.583 | 0.4355 | 80.8 | 162783 | 30/30 |
