# Aegis quick start

## Scanner only

Install the command-line scanner in an isolated environment:

```bash
pipx install "aegis-security-console[scanner]"
aegis demo
aegis scan .
```

If the package has not reached PyPI yet, install the current repository
revision with
`pipx install "git+https://github.com/huslenine999/aegis.git#egg=aegis-security-console[scanner]"`.

## Pre-push gate

From the root of a Git repository:

```bash
aegis install-hook
```

Every `git push` then runs `aegis scan --preset quick --changed
--push-refs-stdin --strict`: Ruff security rules, detect-secrets, and the taint
engine, which re-analyzes only the code the push changes. A blocking finding,
or a scanner that cannot finish, stops the push. `aegis uninstall-hook`
removes it.

## First authorization policy (Python web apps)

Draft an intent policy from the project's routes and ORM models:

```bash
aegis taint policy infer . --output aegis-authz.yml
```

Review the draft. For each endpoint, check its `allow` list (`owner`,
`admin` or another role, `public`), mark health checks and similar routes
`op: none`, then set `approved_by` and `approved_at`. Keep the policy, and a
configuration that names it, where the people who push cannot change them
unreviewed:

```yaml
# aegis.yml
taint:
  policy: aegis-authz.yml   # relative to this file
  block_on: high
```

```bash
aegis scan . --config path/to/aegis.yml
```

Until the policy is approved, authorization findings are `medium` confidence
and do not block under `block_on: high`. The pre-push hook does not read
configuration from inside the repository; to use the policy at push time, add
`--config path/to/aegis.yml` to the `aegis scan` line in `.git/hooks/pre-push`.

## Complete local stack

The complete stack requires the deployment files from a source checkout:

```bash
git clone https://github.com/huslenine999/aegis.git
cd aegis
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev,scanner]"
aegis start
```

After the first start, manage it from the same checkout:

```bash
aegis start
```

This creates `.env.aegis`, starts PostgreSQL, Redis, the worker, dashboard, and
proxy, then opens the first-run wizard at `http://localhost`.

Common lifecycle commands:

```bash
aegis logs --follow
aegis backup
aegis stop
aegis upgrade
```

Open `/projects` to create a project or connect GitHub. Open `/admin` for users,
tokens, diagnostics, audit events, and recent request logs.
