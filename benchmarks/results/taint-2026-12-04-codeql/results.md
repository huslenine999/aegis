# Taint evaluation results

Source: `benchmarks/results/taint-2026-12-04-codeql`

- `advisories`: role held-out, frozen `taint-freeze-v1`, engine `0.6.1` @ `b4ddaa0ce223`

## advisories

| detector | class | pairs | flagged_on_vuln | silent_on_fix | both | note |
|---|---|---|---|---|---|---|
| codeql | all | 10 | 1/10 [1.8, 40.4] | 9/10 [59.6, 98.2] | 0/10 [0.0, 27.8] | too few cases to compare |
| codeql | authz | 5 | 1/5 [3.6, 62.4] | 4/5 [37.6, 96.4] | 0/5 [0.0, 43.4] | too few cases to compare |
| codeql | injection | 5 | 0/5 [0.0, 43.4] | 5/5 [56.6, 100.0] | 0/5 [0.0, 43.4] | too few cases to compare |

## advisories-errors

| ghsa_id | detector | error |
|---|---|---|
| GHSA-c78w-2q4r-68r7 | codeql | vuln: TimeoutExpired: Command '['/Applications/Docker.app/Contents/Resources/bin/docker', 'run', '--rm', '--name', 'aegis-codeql-9c8ed702b18c4cfe88f7579d5b20414c', '--pull=never', '--network=none', '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges:true', '--pids-limit=128', '--memory=4g', '--cpus=2', '--user=10001:10001', '--tmpfs=/work:rw,nosuid,nodev,size=2g,mode=1777', '--tmpfs=/tmp:rw,nosuid,nodev,size=256m,mode=1777', '-i', '--entrypoint', '/bin/sh', 'aegis-codeql@sha256:4dab23a4a0dc17ee7571102202cc98e1b2e9357d70420c374c1b54e00ef4c8a5', '-ec', 'mkdir /work/source; cat > /work/source.tar; tar -xf /work/source.tar -C /work/source; rm /work/source.tar; /opt/codeql/codeql database create /work/db --language=python --build-mode=none --source-root=/work/source --threads=2 --ram=2048 >/dev/null; /opt/codeql/codeql database analyze /work/db codeql/python-queries:codeql-suites/python-security-extended.qls --format=sarifv2.1.0 --sarif-category=python --output=/work/report.sarif --threads=2 --ram=2048 >/dev/null; cat /work/report.sarif']' timed out after 600 seconds |
