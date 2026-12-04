---
version: 1
slug: "app-templates-projects-html"
primary_target: "app/templates/projects.html"
related_targets: ["app/static/aegis-app.css"]
---

Scope: Aegis workbench (projects.html + shared aegis-app.css). Mode: Operate.
Audience: security/tech leads deciding releases and developers fixing findings; routine desk reviews plus occasional blocked-deploy urgency.
Task: know within seconds whether a release can ship, why, what changed, and fix or triage the blockers.

## Direction contract
THESIS: The release is an engineering drawing under review: the decision is its title block, blockers are redlines, scans are revisions. Refuses the near-black-plus-neon security dashboard.
OWN-WORLD: Cool drafting-film ground (#eef1ef), graphite ink (#1b2226), deep graphite-teal rail (#14302c) with pale film text, redline red reserved only for blockers, approval green only for allowed, amber for incomplete coverage. Hairline 1px graphite rules, square 2px corners, condensed uppercase technical lettering for labels, tabular numerals.
STORY: The visitor reads the title block (decision + policy + redline count), follows a redline to its finding, sees the source-to-sink leader chain, and triages it in a drawer without leaving the list.
FIRST VIEWPORT: Rail left; project header; title block spanning the content top: decision verdict at display scale left, revision table (scan, delta new/fixed) right, redline list beneath; tabs below.
FORM: Drafting review, position 3 of 7. seed:e303cb8b294dc618. Raises: from variable-font-specimen, hierarchy by scale contrast alone; from terminal-yellow-wayfinding, redline red reserved for one job only; from timetable-slide-rack, finding state as a mark in a fixed cell.
FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
