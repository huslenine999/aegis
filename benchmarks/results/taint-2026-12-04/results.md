# Taint evaluation results

Source: `benchmarks/results/taint-2026-12-04`

- `owasp-python`: role held-out, frozen `taint-freeze-v1`, engine `0.6.1` @ `6d48c38091fa`
- `authz-targets`: role held-out, frozen `taint-freeze-v1`, engine `0.6.1` @ `6d48c38091fa`
- `speed`: role held-out, frozen `taint-freeze-v1`, engine `0.6.1` @ `6d48c38091fa`
- `gate`: role held-out, frozen `taint-freeze-v1`, engine `0.6.1` @ `6d48c38091fa`
- `advisories`: role held-out, frozen `taint-freeze-v1`, engine `0.6.1` @ `6d48c38091fa`
- `ablation`: role held-out, frozen `taint-freeze-v1`, engine `0.6.1` @ `6d48c38091fa`
- `fusion`: role held-out, frozen `taint-freeze-v1`, engine `0.6.1` @ `6d48c38091fa`

## owasp-scores

| detector | category | n | tp | fn | fp | tn | tpr | fpr | score | note |
|---|---|---|---|---|---|---|---|---|---|---|
| aegis-all | cmdi | 14 | 9 | 0 | 0 | 5 | 100.0% [70.1, 100.0] | 0.0% [0.0, 43.4] | 100.0% | too few cases to compare |
| aegis-all | codeinj | 37 | 14 | 0 | 12 | 11 | 100.0% [78.5, 100.0] | 52.2% [33.0, 70.8] | 47.8% |  |
| aegis-all | deserialization | 38 | 8 | 1 | 0 | 29 | 88.9% [56.5, 98.0] | 0.0% [0.0, 11.7] | 88.9% |  |
| aegis-all | hash | 106 | 0 | 46 | 0 | 60 | 0.0% [0.0, 7.7] | 0.0% [0.0, 6.0] | 0.0% |  |
| aegis-all | ldapi | 20 | 11 | 0 | 0 | 9 | 100.0% [74.1, 100.0] | 0.0% [0.0, 29.9] | 100.0% |  |
| aegis-all | pathtraver | 118 | 47 | 0 | 0 | 71 | 100.0% [92.4, 100.0] | 0.0% [0.0, 5.1] | 100.0% |  |
| aegis-all | redirect | 24 | 11 | 0 | 0 | 13 | 100.0% [74.1, 100.0] | 0.0% [0.0, 22.8] | 100.0% |  |
| aegis-all | securecookie | 27 | 0 | 16 | 0 | 11 | 0.0% [0.0, 19.4] | 0.0% [0.0, 25.9] | 0.0% |  |
| aegis-all | sqli | 11 | 2 | 0 | 0 | 9 | 100.0% [34.2, 100.0] | 0.0% [0.0, 29.9] | 100.0% | too few cases to compare |
| aegis-all | trustbound | 26 | 0 | 14 | 0 | 12 | 0.0% [0.0, 21.5] | 0.0% [0.0, 24.2] | 0.0% |  |
| aegis-all | weakrand | 228 | 0 | 69 | 0 | 159 | 0.0% [0.0, 5.3] | 0.0% [0.0, 2.4] | 0.0% |  |
| aegis-all | xpathi | 130 | 32 | 0 | 0 | 98 | 100.0% [89.3, 100.0] | 0.0% [0.0, 3.8] | 100.0% |  |
| aegis-all | xss | 62 | 23 | 0 | 5 | 34 | 100.0% [85.7, 100.0] | 12.8% [5.6, 26.7] | 87.2% |  |
| aegis-all | xxe | 20 | 0 | 8 | 0 | 12 | 0.0% [0.0, 32.4] | 0.0% [0.0, 24.2] | 0.0% |  |
| aegis-all | overall | 861 | 157 | 154 | 17 | 533 | 50.5% [45.0, 56.0] | 3.1% [1.9, 4.9] | 47.4% |  |
| aegis-high | cmdi | 14 | 9 | 0 | 0 | 5 | 100.0% [70.1, 100.0] | 0.0% [0.0, 43.4] | 100.0% | too few cases to compare |
| aegis-high | codeinj | 37 | 13 | 1 | 7 | 16 | 92.9% [68.5, 98.7] | 30.4% [15.6, 50.9] | 62.4% |  |
| aegis-high | deserialization | 38 | 7 | 2 | 0 | 29 | 77.8% [45.3, 93.7] | 0.0% [0.0, 11.7] | 77.8% |  |
| aegis-high | hash | 106 | 0 | 46 | 0 | 60 | 0.0% [0.0, 7.7] | 0.0% [0.0, 6.0] | 0.0% |  |
| aegis-high | ldapi | 20 | 11 | 0 | 0 | 9 | 100.0% [74.1, 100.0] | 0.0% [0.0, 29.9] | 100.0% |  |
| aegis-high | pathtraver | 118 | 43 | 4 | 0 | 71 | 91.5% [80.1, 96.6] | 0.0% [0.0, 5.1] | 91.5% |  |
| aegis-high | redirect | 24 | 11 | 0 | 0 | 13 | 100.0% [74.1, 100.0] | 0.0% [0.0, 22.8] | 100.0% |  |
| aegis-high | securecookie | 27 | 0 | 16 | 0 | 11 | 0.0% [0.0, 19.4] | 0.0% [0.0, 25.9] | 0.0% |  |
| aegis-high | sqli | 11 | 2 | 0 | 0 | 9 | 100.0% [34.2, 100.0] | 0.0% [0.0, 29.9] | 100.0% | too few cases to compare |
| aegis-high | trustbound | 26 | 0 | 14 | 0 | 12 | 0.0% [0.0, 21.5] | 0.0% [0.0, 24.2] | 0.0% |  |
| aegis-high | weakrand | 228 | 0 | 69 | 0 | 159 | 0.0% [0.0, 5.3] | 0.0% [0.0, 2.4] | 0.0% |  |
| aegis-high | xpathi | 130 | 27 | 5 | 0 | 98 | 84.4% [68.2, 93.1] | 0.0% [0.0, 3.8] | 84.4% |  |
| aegis-high | xss | 62 | 22 | 1 | 5 | 34 | 95.7% [79.0, 99.2] | 12.8% [5.6, 26.7] | 82.8% |  |
| aegis-high | xxe | 20 | 0 | 8 | 0 | 12 | 0.0% [0.0, 32.4] | 0.0% [0.0, 24.2] | 0.0% |  |
| aegis-high | overall | 861 | 145 | 166 | 12 | 538 | 46.6% [41.2, 52.2] | 2.2% [1.3, 3.8] | 44.4% |  |
| bandit | cmdi | 14 | 9 | 0 | 5 | 0 | 100.0% [70.1, 100.0] | 100.0% [56.6, 100.0] | 0.0% | too few cases to compare |
| bandit | codeinj | 37 | 0 | 14 | 0 | 23 | 0.0% [0.0, 21.5] | 0.0% [0.0, 14.3] | 0.0% |  |
| bandit | deserialization | 38 | 6 | 3 | 6 | 23 | 66.7% [35.4, 87.9] | 20.7% [9.8, 38.4] | 46.0% |  |
| bandit | hash | 106 | 0 | 46 | 0 | 60 | 0.0% [0.0, 7.7] | 0.0% [0.0, 6.0] | 0.0% |  |
| bandit | ldapi | 20 | 0 | 11 | 0 | 9 | 0.0% [0.0, 25.9] | 0.0% [0.0, 29.9] | 0.0% |  |
| bandit | pathtraver | 118 | 0 | 47 | 0 | 71 | 0.0% [0.0, 7.6] | 0.0% [0.0, 5.1] | 0.0% |  |
| bandit | redirect | 24 | 0 | 11 | 0 | 13 | 0.0% [0.0, 25.9] | 0.0% [0.0, 22.8] | 0.0% |  |
| bandit | securecookie | 27 | 0 | 16 | 0 | 11 | 0.0% [0.0, 19.4] | 0.0% [0.0, 25.9] | 0.0% |  |
| bandit | sqli | 11 | 2 | 0 | 9 | 0 | 100.0% [34.2, 100.0] | 100.0% [70.1, 100.0] | 0.0% | too few cases to compare |
| bandit | trustbound | 26 | 0 | 14 | 0 | 12 | 0.0% [0.0, 21.5] | 0.0% [0.0, 24.2] | 0.0% |  |
| bandit | weakrand | 228 | 56 | 13 | 0 | 159 | 81.2% [70.4, 88.6] | 0.0% [0.0, 2.4] | 81.2% |  |
| bandit | xpathi | 130 | 0 | 32 | 0 | 98 | 0.0% [0.0, 10.7] | 0.0% [0.0, 3.8] | 0.0% |  |
| bandit | xss | 62 | 0 | 23 | 0 | 39 | 0.0% [0.0, 14.3] | 0.0% [0.0, 9.0] | 0.0% |  |
| bandit | xxe | 20 | 0 | 8 | 0 | 12 | 0.0% [0.0, 32.4] | 0.0% [0.0, 24.2] | 0.0% |  |
| bandit | overall | 861 | 73 | 238 | 20 | 530 | 23.5% [19.1, 28.5] | 3.6% [2.4, 5.5] | 19.8% |  |
| codeql | cmdi | 14 | 9 | 0 | 2 | 3 | 100.0% [70.1, 100.0] | 40.0% [11.8, 76.9] | 60.0% | too few cases to compare |
| codeql | codeinj | 37 | 10 | 4 | 12 | 11 | 71.4% [45.4, 88.3] | 52.2% [33.0, 70.8] | 19.3% |  |
| codeql | deserialization | 38 | 6 | 3 | 4 | 25 | 66.7% [35.4, 87.9] | 13.8% [5.5, 30.6] | 52.9% |  |
| codeql | hash | 106 | 0 | 46 | 0 | 60 | 0.0% [0.0, 7.7] | 0.0% [0.0, 6.0] | 0.0% |  |
| codeql | ldapi | 20 | 0 | 11 | 0 | 9 | 0.0% [0.0, 25.9] | 0.0% [0.0, 29.9] | 0.0% |  |
| codeql | pathtraver | 118 | 31 | 16 | 45 | 26 | 66.0% [51.7, 77.8] | 63.4% [51.8, 73.6] | 2.6% |  |
| codeql | redirect | 24 | 8 | 3 | 6 | 7 | 72.7% [43.4, 90.3] | 46.2% [23.2, 70.9] | 26.6% |  |
| codeql | securecookie | 27 | 0 | 16 | 0 | 11 | 0.0% [0.0, 19.4] | 0.0% [0.0, 25.9] | 0.0% |  |
| codeql | sqli | 11 | 0 | 2 | 0 | 9 | 0.0% [0.0, 65.8] | 0.0% [0.0, 29.9] | 0.0% | too few cases to compare |
| codeql | trustbound | 26 | 0 | 14 | 0 | 12 | 0.0% [0.0, 21.5] | 0.0% [0.0, 24.2] | 0.0% |  |
| codeql | weakrand | 228 | 0 | 69 | 0 | 159 | 0.0% [0.0, 5.3] | 0.0% [0.0, 2.4] | 0.0% |  |
| codeql | xpathi | 130 | 12 | 20 | 25 | 73 | 37.5% [22.9, 54.7] | 25.5% [17.9, 35.0] | 12.0% |  |
| codeql | xss | 62 | 0 | 23 | 6 | 33 | 0.0% [0.0, 14.3] | 15.4% [7.2, 29.7] | -15.4% |  |
| codeql | xxe | 20 | 4 | 4 | 1 | 11 | 50.0% [21.5, 78.5] | 8.3% [1.5, 35.4] | 41.7% |  |
| codeql | overall | 861 | 80 | 231 | 101 | 449 | 25.7% [21.2, 30.9] | 18.4% [15.4, 21.8] | 7.4% |  |
| ruff | cmdi | 14 | 6 | 3 | 5 | 0 | 66.7% [35.4, 87.9] | 100.0% [56.6, 100.0] | -33.3% | too few cases to compare |
| ruff | codeinj | 37 | 14 | 0 | 23 | 0 | 100.0% [78.5, 100.0] | 100.0% [85.7, 100.0] | 0.0% |  |
| ruff | deserialization | 38 | 9 | 0 | 10 | 19 | 100.0% [70.1, 100.0] | 34.5% [19.9, 52.7] | 65.5% |  |
| ruff | hash | 106 | 46 | 0 | 0 | 60 | 100.0% [92.3, 100.0] | 0.0% [0.0, 6.0] | 100.0% |  |
| ruff | ldapi | 20 | 0 | 11 | 0 | 9 | 0.0% [0.0, 25.9] | 0.0% [0.0, 29.9] | 0.0% |  |
| ruff | pathtraver | 118 | 0 | 47 | 0 | 71 | 0.0% [0.0, 7.6] | 0.0% [0.0, 5.1] | 0.0% |  |
| ruff | redirect | 24 | 0 | 11 | 0 | 13 | 0.0% [0.0, 25.9] | 0.0% [0.0, 22.8] | 0.0% |  |
| ruff | securecookie | 27 | 0 | 16 | 0 | 11 | 0.0% [0.0, 19.4] | 0.0% [0.0, 25.9] | 0.0% |  |
| ruff | sqli | 11 | 2 | 0 | 0 | 9 | 100.0% [34.2, 100.0] | 0.0% [0.0, 29.9] | 100.0% | too few cases to compare |
| ruff | trustbound | 26 | 0 | 14 | 0 | 12 | 0.0% [0.0, 21.5] | 0.0% [0.0, 24.2] | 0.0% |  |
| ruff | weakrand | 228 | 41 | 28 | 0 | 159 | 59.4% [47.6, 70.2] | 0.0% [0.0, 2.4] | 59.4% |  |
| ruff | xpathi | 130 | 0 | 32 | 0 | 98 | 0.0% [0.0, 10.7] | 0.0% [0.0, 3.8] | 0.0% |  |
| ruff | xss | 62 | 0 | 23 | 0 | 39 | 0.0% [0.0, 14.3] | 0.0% [0.0, 9.0] | 0.0% |  |
| ruff | xxe | 20 | 8 | 0 | 12 | 0 | 100.0% [67.6, 100.0] | 100.0% [75.8, 100.0] | 0.0% |  |
| ruff | overall | 861 | 126 | 185 | 50 | 500 | 40.5% [35.2, 46.1] | 9.1% [7.0, 11.8] | 31.4% |  |
| semgrep | cmdi | 14 | 6 | 3 | 5 | 0 | 66.7% [35.4, 87.9] | 100.0% [56.6, 100.0] | -33.3% | too few cases to compare |
| semgrep | codeinj | 37 | 0 | 14 | 0 | 23 | 0.0% [0.0, 21.5] | 0.0% [0.0, 14.3] | 0.0% |  |
| semgrep | deserialization | 38 | 4 | 5 | 5 | 24 | 44.4% [18.9, 73.3] | 17.2% [7.6, 34.5] | 27.2% |  |
| semgrep | hash | 106 | 0 | 46 | 0 | 60 | 0.0% [0.0, 7.7] | 0.0% [0.0, 6.0] | 0.0% |  |
| semgrep | ldapi | 20 | 0 | 11 | 0 | 9 | 0.0% [0.0, 25.9] | 0.0% [0.0, 29.9] | 0.0% |  |
| semgrep | pathtraver | 118 | 4 | 43 | 8 | 63 | 8.5% [3.4, 19.9] | 11.3% [5.8, 20.7] | -2.8% |  |
| semgrep | redirect | 24 | 0 | 11 | 0 | 13 | 0.0% [0.0, 25.9] | 0.0% [0.0, 22.8] | 0.0% |  |
| semgrep | securecookie | 27 | 0 | 16 | 0 | 11 | 0.0% [0.0, 19.4] | 0.0% [0.0, 25.9] | 0.0% |  |
| semgrep | sqli | 11 | 0 | 2 | 0 | 9 | 0.0% [0.0, 65.8] | 0.0% [0.0, 29.9] | 0.0% | too few cases to compare |
| semgrep | trustbound | 26 | 0 | 14 | 0 | 12 | 0.0% [0.0, 21.5] | 0.0% [0.0, 24.2] | 0.0% |  |
| semgrep | weakrand | 228 | 0 | 69 | 0 | 159 | 0.0% [0.0, 5.3] | 0.0% [0.0, 2.4] | 0.0% |  |
| semgrep | xpathi | 130 | 0 | 32 | 0 | 98 | 0.0% [0.0, 10.7] | 0.0% [0.0, 3.8] | 0.0% |  |
| semgrep | xss | 62 | 0 | 23 | 0 | 39 | 0.0% [0.0, 14.3] | 0.0% [0.0, 9.0] | 0.0% |  |
| semgrep | xxe | 20 | 0 | 8 | 0 | 12 | 0.0% [0.0, 32.4] | 0.0% [0.0, 24.2] | 0.0% |  |
| semgrep | overall | 861 | 14 | 297 | 18 | 532 | 4.5% [2.7, 7.4] | 3.3% [2.1, 5.1] | 1.2% |  |

## owasp-paired

| comparison | category | aegis_only | other_only | p_value |
|---|---|---|---|---|
| aegis-all vs bandit | cmdi | 5 | 0 | 0.0625 |
| aegis-all vs bandit | codeinj | 14 | 12 | 0.845 |
| aegis-all vs bandit | deserialization | 9 | 1 | 0.02148 |
| aegis-all vs bandit | hash | 0 | 0 | 1 |
| aegis-all vs bandit | ldapi | 11 | 0 | 0.0009766 |
| aegis-all vs bandit | overall | 161 | 74 | 1.397e-08 |
| aegis-all vs bandit | pathtraver | 47 | 0 | 1.421e-14 |
| aegis-all vs bandit | redirect | 11 | 0 | 0.0009766 |
| aegis-all vs bandit | securecookie | 0 | 0 | 1 |
| aegis-all vs bandit | sqli | 9 | 0 | 0.003906 |
| aegis-all vs bandit | trustbound | 0 | 0 | 1 |
| aegis-all vs bandit | weakrand | 0 | 56 | 2.776e-17 |
| aegis-all vs bandit | xpathi | 32 | 0 | 4.657e-10 |
| aegis-all vs bandit | xss | 23 | 5 | 0.0009122 |
| aegis-all vs bandit | xxe | 0 | 0 | 1 |
| aegis-all vs codeql | cmdi | 2 | 0 | 0.5 |
| aegis-all vs codeql | codeinj | 10 | 6 | 0.4545 |
| aegis-all vs codeql | deserialization | 6 | 0 | 0.03125 |
| aegis-all vs codeql | hash | 0 | 0 | 1 |
| aegis-all vs codeql | ldapi | 11 | 0 | 0.0009766 |
| aegis-all vs codeql | overall | 172 | 11 | 2.475e-38 |
| aegis-all vs codeql | pathtraver | 61 | 0 | 8.674e-19 |
| aegis-all vs codeql | redirect | 9 | 0 | 0.003906 |
| aegis-all vs codeql | securecookie | 0 | 0 | 1 |
| aegis-all vs codeql | sqli | 2 | 0 | 0.5 |
| aegis-all vs codeql | trustbound | 0 | 0 | 1 |
| aegis-all vs codeql | weakrand | 0 | 0 | 1 |
| aegis-all vs codeql | xpathi | 45 | 0 | 5.684e-14 |
| aegis-all vs codeql | xss | 25 | 1 | 8.047e-07 |
| aegis-all vs codeql | xxe | 1 | 4 | 0.375 |
| aegis-all vs ruff | cmdi | 8 | 0 | 0.007812 |
| aegis-all vs ruff | codeinj | 11 | 0 | 0.0009766 |
| aegis-all vs ruff | deserialization | 10 | 1 | 0.01172 |
| aegis-all vs ruff | hash | 0 | 46 | 2.842e-14 |
| aegis-all vs ruff | ldapi | 11 | 0 | 0.0009766 |
| aegis-all vs ruff | overall | 165 | 101 | 0.0001045 |
| aegis-all vs ruff | pathtraver | 47 | 0 | 1.421e-14 |
| aegis-all vs ruff | redirect | 11 | 0 | 0.0009766 |
| aegis-all vs ruff | securecookie | 0 | 0 | 1 |
| aegis-all vs ruff | sqli | 0 | 0 | 1 |
| aegis-all vs ruff | trustbound | 0 | 0 | 1 |
| aegis-all vs ruff | weakrand | 0 | 41 | 9.095e-13 |
| aegis-all vs ruff | xpathi | 32 | 0 | 4.657e-10 |
| aegis-all vs ruff | xss | 23 | 5 | 0.0009122 |
| aegis-all vs ruff | xxe | 12 | 8 | 0.5034 |
| aegis-all vs semgrep | cmdi | 8 | 0 | 0.007812 |
| aegis-all vs semgrep | codeinj | 14 | 12 | 0.845 |
| aegis-all vs semgrep | deserialization | 9 | 0 | 0.003906 |
| aegis-all vs semgrep | hash | 0 | 0 | 1 |
| aegis-all vs semgrep | ldapi | 11 | 0 | 0.0009766 |
| aegis-all vs semgrep | overall | 161 | 17 | 1.346e-30 |
| aegis-all vs semgrep | pathtraver | 51 | 0 | 8.882e-16 |
| aegis-all vs semgrep | redirect | 11 | 0 | 0.0009766 |
| aegis-all vs semgrep | securecookie | 0 | 0 | 1 |
| aegis-all vs semgrep | sqli | 2 | 0 | 0.5 |
| aegis-all vs semgrep | trustbound | 0 | 0 | 1 |
| aegis-all vs semgrep | weakrand | 0 | 0 | 1 |
| aegis-all vs semgrep | xpathi | 32 | 0 | 4.657e-10 |
| aegis-all vs semgrep | xss | 23 | 5 | 0.0009122 |
| aegis-all vs semgrep | xxe | 0 | 0 | 1 |
| aegis-high vs bandit | cmdi | 5 | 0 | 0.0625 |
| aegis-high vs bandit | codeinj | 13 | 7 | 0.2632 |
| aegis-high vs bandit | deserialization | 8 | 1 | 0.03906 |
| aegis-high vs bandit | hash | 0 | 0 | 1 |
| aegis-high vs bandit | ldapi | 11 | 0 | 0.0009766 |
| aegis-high vs bandit | overall | 149 | 69 | 6.305e-08 |
| aegis-high vs bandit | pathtraver | 43 | 0 | 2.274e-13 |
| aegis-high vs bandit | redirect | 11 | 0 | 0.0009766 |
| aegis-high vs bandit | securecookie | 0 | 0 | 1 |
| aegis-high vs bandit | sqli | 9 | 0 | 0.003906 |
| aegis-high vs bandit | trustbound | 0 | 0 | 1 |
| aegis-high vs bandit | weakrand | 0 | 56 | 2.776e-17 |
| aegis-high vs bandit | xpathi | 27 | 0 | 1.49e-08 |
| aegis-high vs bandit | xss | 22 | 5 | 0.001514 |
| aegis-high vs bandit | xxe | 0 | 0 | 1 |
| aegis-high vs codeql | cmdi | 2 | 0 | 0.5 |
| aegis-high vs codeql | codeinj | 9 | 1 | 0.02148 |
| aegis-high vs codeql | deserialization | 5 | 0 | 0.0625 |
| aegis-high vs codeql | hash | 0 | 0 | 1 |
| aegis-high vs codeql | ldapi | 11 | 0 | 0.0009766 |
| aegis-high vs codeql | overall | 160 | 6 | 5.889e-40 |
| aegis-high vs codeql | pathtraver | 57 | 0 | 1.388e-17 |
| aegis-high vs codeql | redirect | 9 | 0 | 0.003906 |
| aegis-high vs codeql | securecookie | 0 | 0 | 1 |
| aegis-high vs codeql | sqli | 2 | 0 | 0.5 |
| aegis-high vs codeql | trustbound | 0 | 0 | 1 |
| aegis-high vs codeql | weakrand | 0 | 0 | 1 |
| aegis-high vs codeql | xpathi | 40 | 0 | 1.819e-12 |
| aegis-high vs codeql | xss | 24 | 1 | 1.55e-06 |
| aegis-high vs codeql | xxe | 1 | 4 | 0.375 |
| aegis-high vs ruff | cmdi | 8 | 0 | 0.007812 |
| aegis-high vs ruff | codeinj | 16 | 1 | 0.0002747 |
| aegis-high vs ruff | deserialization | 10 | 2 | 0.03857 |
| aegis-high vs ruff | hash | 0 | 46 | 2.842e-14 |
| aegis-high vs ruff | ldapi | 11 | 0 | 0.0009766 |
| aegis-high vs ruff | overall | 160 | 103 | 0.0005297 |
| aegis-high vs ruff | pathtraver | 43 | 0 | 2.274e-13 |
| aegis-high vs ruff | redirect | 11 | 0 | 0.0009766 |
| aegis-high vs ruff | securecookie | 0 | 0 | 1 |
| aegis-high vs ruff | sqli | 0 | 0 | 1 |
| aegis-high vs ruff | trustbound | 0 | 0 | 1 |
| aegis-high vs ruff | weakrand | 0 | 41 | 9.095e-13 |
| aegis-high vs ruff | xpathi | 27 | 0 | 1.49e-08 |
| aegis-high vs ruff | xss | 22 | 5 | 0.001514 |
| aegis-high vs ruff | xxe | 12 | 8 | 0.5034 |
| aegis-high vs semgrep | cmdi | 8 | 0 | 0.007812 |
| aegis-high vs semgrep | codeinj | 13 | 7 | 0.2632 |
| aegis-high vs semgrep | deserialization | 9 | 1 | 0.02148 |
| aegis-high vs semgrep | hash | 0 | 0 | 1 |
| aegis-high vs semgrep | ldapi | 11 | 0 | 0.0009766 |
| aegis-high vs semgrep | overall | 150 | 13 | 1.054e-30 |
| aegis-high vs semgrep | pathtraver | 47 | 0 | 1.421e-14 |
| aegis-high vs semgrep | redirect | 11 | 0 | 0.0009766 |
| aegis-high vs semgrep | securecookie | 0 | 0 | 1 |
| aegis-high vs semgrep | sqli | 2 | 0 | 0.5 |
| aegis-high vs semgrep | trustbound | 0 | 0 | 1 |
| aegis-high vs semgrep | weakrand | 0 | 0 | 1 |
| aegis-high vs semgrep | xpathi | 27 | 0 | 1.49e-08 |
| aegis-high vs semgrep | xss | 22 | 5 | 0.001514 |
| aegis-high vs semgrep | xxe | 0 | 0 | 1 |

## authz-endpoints

| target | mode | detector | endpoints | found | missed | false_alarms | exact_label_agreement | any_finding |
|---|---|---|---|---|---|---|---|---|
| dvpwa | default | aegis-high | 12 | 0 | 0 | 4 | 8 | – |
| dvpwa | default | aegis-all | 12 | 0 | 0 | 4 | 8 | – |
| dvpwa | default | bandit | 12 | 0 | 0 | 0 | – | 0 |
| dvpwa | default | ruff | 12 | 0 | 0 | 0 | – | 0 |
| dvpwa | default | semgrep | 12 | 0 | 0 | 0 | – | 0 |
| fastapi-template | default | aegis-high | 23 | 0 | 0 | 0 | 23 | – |
| fastapi-template | default | aegis-all | 23 | 0 | 0 | 0 | 23 | – |
| fastapi-template | default | bandit | 23 | 0 | 0 | 0 | – | 0 |
| fastapi-template | default | ruff | 23 | 0 | 0 | 0 | – | 0 |
| fastapi-template | default | semgrep | 23 | 0 | 0 | 0 | – | 0 |
| vampi | vuln=0 | aegis-high | 14 | 1 | 0 | 4 | 10 | – |
| vampi | vuln=0 | aegis-all | 14 | 1 | 0 | 4 | 10 | – |
| vampi | vuln=0 | bandit | 14 | 0 | 1 | 0 | – | 0 |
| vampi | vuln=0 | codeql | 14 | 0 | 1 | 0 | – | 1 |
| vampi | vuln=0 | ruff | 14 | 0 | 1 | 0 | – | 0 |
| vampi | vuln=0 | semgrep | 14 | 0 | 1 | 0 | – | 0 |
| vampi | vuln=1 | aegis-high | 14 | 3 | 0 | 2 | 12 | – |
| vampi | vuln=1 | aegis-all | 14 | 3 | 0 | 2 | 12 | – |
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
| dvpwa | default | ruff | 1 | 1 | 0 | 0 |
| dvpwa | default | semgrep | 1 | 0 | 1 | 0 |
| fastapi-template | default | aegis-all | 0 | 0 | 0 | 0 |
| fastapi-template | default | aegis-high | 0 | 0 | 0 | 0 |
| fastapi-template | default | bandit | 0 | 0 | 0 | 0 |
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

## speed

| repository | pushes | median_changed_s | p95_changed_s | median_full_s | peak_rss_mb | cache_bytes | incremental_equals_full |
|---|---|---|---|---|---|---|---|
| VAmPI | 0 | None | None | None | 107.9 | 40176 | 0/0 |
| dvpwa | 0 | None | None | None | 107.9 | 46044 | 0/0 |
| full-stack-fastapi-template | 0 | None | None | None | 107.9 | 116788 | 0/0 |
| microblog | 0 | None | None | None | 107.9 | 88032 | 0/0 |
| pygoat | 0 | None | None | None | 107.9 | 162783 | 0/0 |

## gate

| exit_code | tests | passed | failed | skipped |
|---|---|---|---|---|
| 0 | 47 | 47 | 0 | 0 |

## advisories

| detector | class | pairs | flagged_on_vuln | silent_on_fix | both | note |
|---|---|---|---|---|---|---|
| aegis-all | all | 9 | 3/9 [12.1, 64.6] | 7/9 [45.3, 93.7] | 1/9 [2.0, 43.5] | too few cases to compare |
| aegis-all | authz | 4 | 1/4 [4.6, 69.9] | 4/4 [51.0, 100.0] | 1/4 [4.6, 69.9] | too few cases to compare |
| aegis-all | injection | 5 | 2/5 [11.8, 76.9] | 3/5 [23.1, 88.2] | 0/5 [0.0, 43.4] | too few cases to compare |
| aegis-high | all | 9 | 1/9 [2.0, 43.5] | 8/9 [56.5, 98.0] | 0/9 [0.0, 29.9] | too few cases to compare |
| aegis-high | authz | 4 | 0/4 [0.0, 49.0] | 4/4 [51.0, 100.0] | 0/4 [0.0, 49.0] | too few cases to compare |
| aegis-high | injection | 5 | 1/5 [3.6, 62.4] | 4/5 [37.6, 96.4] | 0/5 [0.0, 43.4] | too few cases to compare |
| bandit | all | 11 | 2/11 [5.1, 47.7] | 9/11 [52.3, 94.9] | 1/11 [1.6, 37.7] | too few cases to compare |
| bandit | authz | 6 | 0/6 [0.0, 39.0] | 6/6 [61.0, 100.0] | 0/6 [0.0, 39.0] | too few cases to compare |
| bandit | injection | 5 | 2/5 [11.8, 76.9] | 3/5 [23.1, 88.2] | 1/5 [3.6, 62.4] | too few cases to compare |
| codeql | all | 2 | 0/2 [0.0, 65.8] | 2/2 [34.2, 100.0] | 0/2 [0.0, 65.8] | too few cases to compare |
| codeql | authz | 0 | 0/0 | 0/0 | 0/0 | too few cases to compare |
| codeql | injection | 2 | 0/2 [0.0, 65.8] | 2/2 [34.2, 100.0] | 0/2 [0.0, 65.8] | too few cases to compare |
| ruff | all | 11 | 2/11 [5.1, 47.7] | 9/11 [52.3, 94.9] | 1/11 [1.6, 37.7] | too few cases to compare |
| ruff | authz | 6 | 0/6 [0.0, 39.0] | 6/6 [61.0, 100.0] | 0/6 [0.0, 39.0] | too few cases to compare |
| ruff | injection | 5 | 2/5 [11.8, 76.9] | 3/5 [23.1, 88.2] | 1/5 [3.6, 62.4] | too few cases to compare |
| semgrep | all | 11 | 2/11 [5.1, 47.7] | 10/11 [62.3, 98.4] | 1/11 [1.6, 37.7] | too few cases to compare |
| semgrep | authz | 6 | 1/6 [3.0, 56.4] | 5/6 [43.6, 97.0] | 0/6 [0.0, 39.0] | too few cases to compare |
| semgrep | injection | 5 | 1/5 [3.6, 62.4] | 5/5 [56.6, 100.0] | 1/5 [3.6, 62.4] | too few cases to compare |

## advisories-errors

| ghsa_id | detector | error |
|---|---|---|
| GHSA-wvm9-9g5j-623f | aegis | fix: RecursionError: maximum recursion depth exceeded |
| GHSA-wvm9-9g5j-623f | codeql | fix: CodeQLScanError: Required CodeQL languages or query suites are unavailable. |
| GHSA-4744-96p5-mp2j | codeql | fix: CodeQLScanError: Required CodeQL languages or query suites are unavailable. |
| GHSA-w5xq-c4pf-ghq7 | aegis | fix: RecursionError: maximum recursion depth exceeded |
| GHSA-w5xq-c4pf-ghq7 | codeql | fix: CodeQLScanError: Required CodeQL languages or query suites are unavailable. |
| GHSA-c78w-2q4r-68r7 | codeql | fix: CodeQLScanError: Required CodeQL languages or query suites are unavailable. |
| GHSA-g8gc-6c4h-jg86 | codeql | fix: CodeQLScanError: Required CodeQL languages or query suites are unavailable. |
| GHSA-2h84-3crq-vgfj | codeql | fix: CodeQLScanError: Required CodeQL languages or query suites are unavailable. |
| GHSA-h65g-jfqg-2w6m | codeql | fix: CodeQLScanError: Required CodeQL languages or query suites are unavailable. |
| GHSA-hxp3-63hc-5366 | codeql | fix: CodeQLScanError: Required CodeQL languages or query suites are unavailable. |
| GHSA-xv5p-fjw5-vrj6 | codeql | fix: CodeQLScanError: Required CodeQL languages or query suites are unavailable. |

## ablation-owasp

| lever | detector | n | tp | fn | fp | tn | tpr | fpr | score |
|---|---|---|---|---|---|---|---|---|---|
| assume | aegis-all | 861 | 157 | 154 | 68 | 482 | 50.5% [45.0, 56.0] | 12.4% [9.9, 15.4] | 38.1% |
| assume | aegis-high | 861 | 145 | 166 | 62 | 488 | 46.6% [41.2, 52.2] | 11.3% [8.9, 14.2] | 35.4% |
| dnf | aegis-all | 861 | 157 | 154 | 17 | 533 | 50.5% [45.0, 56.0] | 3.1% [1.9, 4.9] | 47.4% |
| dnf | aegis-high | 861 | 145 | 166 | 12 | 538 | 46.6% [41.2, 52.2] | 2.2% [1.3, 3.8] | 44.4% |
| guards | aegis-all | 861 | 158 | 153 | 54 | 496 | 50.8% [45.3, 56.3] | 9.8% [7.6, 12.6] | 41.0% |
| guards | aegis-high | 861 | 146 | 165 | 46 | 504 | 46.9% [41.5, 52.5] | 8.4% [6.3, 11.0] | 38.6% |
| interproc | aegis-all | 861 | 139 | 172 | 15 | 535 | 44.7% [39.3, 50.3] | 2.7% [1.7, 4.5] | 42.0% |
| interproc | aegis-high | 861 | 128 | 183 | 10 | 540 | 41.2% [35.8, 46.7] | 1.8% [1.0, 3.3] | 39.3% |
| kinds | aegis-all | 861 | 157 | 154 | 17 | 533 | 50.5% [45.0, 56.0] | 3.1% [1.9, 4.9] | 47.4% |
| kinds | aegis-high | 861 | 145 | 166 | 12 | 538 | 46.6% [41.2, 52.2] | 2.2% [1.3, 3.8] | 44.4% |
| none | aegis-all | 861 | 157 | 154 | 17 | 533 | 50.5% [45.0, 56.0] | 3.1% [1.9, 4.9] | 47.4% |
| none | aegis-high | 861 | 145 | 166 | 12 | 538 | 46.6% [41.2, 52.2] | 2.2% [1.3, 3.8] | 44.4% |

## ablation-authz

| lever | target | mode | tier | endpoints | found | missed | false_alarms |
|---|---|---|---|---|---|---|---|
| assume | dvpwa | default | high | 12 | 0 | 0 | 4 |
| assume | dvpwa | default | all | 12 | 0 | 0 | 4 |
| assume | fastapi-template | default | high | 23 | 0 | 0 | 0 |
| assume | fastapi-template | default | all | 23 | 0 | 0 | 0 |
| assume | vampi | vuln=0 | high | 14 | 1 | 0 | 4 |
| assume | vampi | vuln=0 | all | 14 | 1 | 0 | 4 |
| assume | vampi | vuln=1 | high | 14 | 3 | 0 | 2 |
| assume | vampi | vuln=1 | all | 14 | 3 | 0 | 2 |
| dnf | dvpwa | default | high | 12 | 0 | 0 | 4 |
| dnf | dvpwa | default | all | 12 | 0 | 0 | 4 |
| dnf | fastapi-template | default | high | 23 | 0 | 0 | 0 |
| dnf | fastapi-template | default | all | 23 | 0 | 0 | 0 |
| dnf | vampi | vuln=0 | high | 14 | 1 | 0 | 4 |
| dnf | vampi | vuln=0 | all | 14 | 1 | 0 | 4 |
| dnf | vampi | vuln=1 | high | 14 | 3 | 0 | 2 |
| dnf | vampi | vuln=1 | all | 14 | 3 | 0 | 2 |
| guards | dvpwa | default | high | 12 | 0 | 0 | 4 |
| guards | dvpwa | default | all | 12 | 0 | 0 | 4 |
| guards | fastapi-template | default | high | 23 | 0 | 0 | 0 |
| guards | fastapi-template | default | all | 23 | 0 | 0 | 0 |
| guards | vampi | vuln=0 | high | 14 | 1 | 0 | 4 |
| guards | vampi | vuln=0 | all | 14 | 1 | 0 | 4 |
| guards | vampi | vuln=1 | high | 14 | 3 | 0 | 2 |
| guards | vampi | vuln=1 | all | 14 | 3 | 0 | 2 |
| interproc | dvpwa | default | high | 12 | 0 | 0 | 0 |
| interproc | dvpwa | default | all | 12 | 0 | 0 | 0 |
| interproc | fastapi-template | default | high | 23 | 0 | 0 | 0 |
| interproc | fastapi-template | default | all | 23 | 0 | 0 | 0 |
| interproc | vampi | vuln=0 | high | 14 | 1 | 0 | 3 |
| interproc | vampi | vuln=0 | all | 14 | 1 | 0 | 3 |
| interproc | vampi | vuln=1 | high | 14 | 3 | 0 | 1 |
| interproc | vampi | vuln=1 | all | 14 | 3 | 0 | 1 |
| kinds | dvpwa | default | high | 12 | 0 | 0 | 0 |
| kinds | dvpwa | default | all | 12 | 0 | 0 | 0 |
| kinds | fastapi-template | default | high | 23 | 0 | 0 | 0 |
| kinds | fastapi-template | default | all | 23 | 0 | 0 | 0 |
| kinds | vampi | vuln=0 | high | 14 | 1 | 0 | 4 |
| kinds | vampi | vuln=0 | all | 14 | 1 | 0 | 4 |
| kinds | vampi | vuln=1 | high | 14 | 3 | 0 | 2 |
| kinds | vampi | vuln=1 | all | 14 | 3 | 0 | 2 |
| none | dvpwa | default | high | 12 | 0 | 0 | 4 |
| none | dvpwa | default | all | 12 | 0 | 0 | 4 |
| none | fastapi-template | default | high | 23 | 0 | 0 | 0 |
| none | fastapi-template | default | all | 23 | 0 | 0 | 0 |
| none | vampi | vuln=0 | high | 14 | 1 | 0 | 4 |
| none | vampi | vuln=0 | all | 14 | 1 | 0 | 4 |
| none | vampi | vuln=1 | high | 14 | 3 | 0 | 2 |
| none | vampi | vuln=1 | all | 14 | 3 | 0 | 2 |

## fusion

| target | mode | approach | violations | blocked_correct | blocked_wrong | missed | cases | http_requests |
|---|---|---|---|---|---|---|---|---|
| lab | fixed | static-only | 0 | 0 | 0 | 0 | – | – |
| lab | fixed | dynamic-only | 0 | 0 | 0 | 0 | 9 | 41 |
| lab | fixed | fused | 0 | 0 | 0 | 0 | 0 | 0 |
| lab | vulnerable | static-only | 9 | 9 | 0 | 0 | – | – |
| lab | vulnerable | dynamic-only | 9 | 9 | 0 | 0 | 9 | 41 |
| lab | vulnerable | fused | 9 | 9 | 0 | 0 | 9 | 41 |
| vampi | vuln=0 | static-only | 1 | 1 | 4 | 0 | – | – |
| vampi | vuln=0 | dynamic-only | 1 | 0 | 1 | 1 | 5 | 19 |
| vampi | vuln=0 | fused | 1 | 0 | 1 | 1 | 3 | 14 |
| vampi | vuln=1 | static-only | 3 | 3 | 2 | 0 | – | – |
| vampi | vuln=1 | dynamic-only | 3 | 2 | 0 | 1 | 5 | 19 |
| vampi | vuln=1 | fused | 3 | 2 | 0 | 1 | 3 | 14 |
