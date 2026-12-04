# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Small engineering teams that ship their own software and cannot send private source to a hosted scanner. Two roles use the workbench equally:

- The security or tech lead decides whether a release can ship: reads the release decision, triages blockers, assigns owners, and approves policy versions.
- Developers work their own queue of assigned findings and need to see exactly where a problem is and how to fix it.

They open it in two situations: routine release and pull-request reviews at a desk, and, less often, a blocked deploy where someone needs a fast answer.

## Product Purpose

Aegis turns scanner output (Ruff, Semgrep, detect-secrets, OSV, CodeQL, and its own authorization-aware taint engine) into one release decision: allowed, blocked, or could not be evaluated. It explains why, tracks findings until they are fixed or formally accepted, and exports signed evidence that can be verified independently. Success is a team that knows, within seconds, whether it can ship and what stands in the way.

## Positioning

Self-hosted and private: source never leaves the team's infrastructure. One explainable decision bound to an explicit policy version and signed evidence, instead of five unrelated scanner reports. Its taint engine follows request data through Python web handlers to the line where it is misused, including authorization gaps.

## Operating Context

- Entry points: CLI and Git pre-push hook, GitHub Action pull-request gate, and the self-hosted workbench (this web app).
- Workbench areas: projects, release decision, scan history, findings queue (owner, due date, status, history), policy versions, members and notifications, settings, BAC research imports, account security, operations.
- Roles per project: viewer, operator, admin.

## Capabilities and Constraints

- A decision is one of ALLOWED, BLOCKED, or ERROR (incomplete coverage); the UI must never imply approval when evidence is missing.
- Finding statuses: open, acknowledged, accepted (with expiry), false positive, resolved.
- Scan presets: quick, standard, deep (deep requires a separately provisioned CodeQL runtime).
- BAC research runs are synthetic lab evidence, kept separate from release decisions.
- Strict Content Security Policy with per-request nonces; no external fonts, scripts, or CDNs.
- Not a public multi-tenant service; deployed per team.

## Brand Commitments

- The name "Aegis" stays. The shield mark, colors, and type are open for redesign.
- Voice is exact and never overclaims: "no release approval should be inferred" style honesty is part of the product.

## Evidence on Hand

- Real scan reports, taint flows, and benchmark results live in the repository (`benchmarks/results/`).
- No customer logos, testimonials, or usage metrics exist; none may be invented.

## Product Principles

1. The decision comes first, with its reason; everything else supports it.
2. Never imply safety the evidence does not support.
3. Every finding leads to its evidence and its fix.
4. Built for both the person deciding and the person fixing.
5. Private by construction: nothing leaves the deployment.

## Accessibility & Inclusion

Keyboard-operable throughout, screen-reader status announcements for scan progress and results, WCAG AA contrast. Existing end-to-end tests cover authentication accessibility.
