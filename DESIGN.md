---
name: Aegis
description: A self-hosted release workbench that reads like an engineering drawing under review.
colors:
  drafting-film: "#e7ecea"
  drafting-film-deep: "#dfe5e2"
  sheet: "#f7f9f8"
  sheet-raised: "#ffffff"
  sheet-soft: "#eef2f0"
  hairline: "#c2cbc7"
  hairline-strong: "#8a9792"
  graphite-ink: "#172024"
  graphite-muted: "#4a5754"
  graphite-faint: "#5f6c68"
  graphite-teal: "#14302c"
  graphite-teal-lift: "#1f4540"
  pale-film: "#eef4f1"
  rail-ink: "#e3ece8"
  rail-muted: "#a4bab3"
  redline: "#c4122f"
  redline-wash: "#fbe9ec"
  coverage-amber: "#9a5300"
  coverage-amber-wash: "#fbf0e1"
  approval-green: "#1c6f3a"
  approval-green-wash: "#e4f2e8"
  focus-blue: "#22529e"
typography:
  display:
    fontFamily: "Barlow Semi Condensed, ui-sans-serif, system-ui, sans-serif"
    fontSize: "clamp(38px, 5vw, 60px)"
    fontWeight: 700
    lineHeight: 1
    letterSpacing: "0.01em"
  headline:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif"
    fontSize: "22px"
    fontWeight: 700
    lineHeight: 1.2
    letterSpacing: "-0.02em"
  title:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif"
    fontSize: "18px"
    fontWeight: 700
    lineHeight: 1.3
    letterSpacing: "-0.015em"
  body:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif"
    fontSize: "15px"
    fontWeight: 400
    lineHeight: 1.55
    fontFeature: "tnum"
  label:
    fontFamily: "Barlow Semi Condensed, ui-sans-serif, system-ui, sans-serif"
    fontSize: "11px"
    fontWeight: 600
    lineHeight: 1.3
    letterSpacing: "0.08em"
  figure:
    fontFamily: "Barlow Semi Condensed, ui-sans-serif, system-ui, sans-serif"
    fontSize: "18px"
    fontWeight: 700
    lineHeight: 1
  mono:
    fontFamily: "ui-monospace, SF Mono, Menlo, Consolas, monospace"
    fontSize: "12px"
    fontWeight: 400
    lineHeight: 1.5
rounded:
  sm: "2px"
  lg: "3px"
spacing:
  xs: "6px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "20px"
  2xl: "32px"
components:
  button:
    backgroundColor: "{colors.sheet-raised}"
    textColor: "{colors.graphite-ink}"
    rounded: "{rounded.sm}"
    padding: "0 12px"
    height: "36px"
  button-hover:
    backgroundColor: "{colors.sheet-soft}"
  button-primary:
    backgroundColor: "{colors.graphite-teal}"
    textColor: "{colors.pale-film}"
    rounded: "{rounded.sm}"
    padding: "0 12px"
    height: "36px"
  button-primary-hover:
    backgroundColor: "{colors.graphite-teal-lift}"
  button-danger:
    backgroundColor: "{colors.sheet-raised}"
    textColor: "{colors.redline}"
    rounded: "{rounded.sm}"
    padding: "0 12px"
    height: "36px"
  button-danger-hover:
    backgroundColor: "{colors.redline-wash}"
  input:
    backgroundColor: "{colors.sheet-raised}"
    textColor: "{colors.graphite-ink}"
    rounded: "{rounded.sm}"
    padding: "7px 10px"
    height: "38px"
  badge:
    textColor: "{colors.graphite-muted}"
    typography: "{typography.label}"
    padding: "0 7px"
    height: "22px"
  badge-severity-high:
    backgroundColor: "{colors.redline-wash}"
    textColor: "{colors.redline}"
    typography: "{typography.label}"
  nav-rail:
    backgroundColor: "{colors.graphite-teal}"
    textColor: "{colors.rail-muted}"
    width: "224px"
  nav-item-active:
    textColor: "{colors.rail-ink}"
    height: "40px"
  panel:
    backgroundColor: "{colors.sheet}"
    rounded: "{rounded.sm}"
    padding: "18px 20px"
  title-block:
    backgroundColor: "{colors.sheet-raised}"
    textColor: "{colors.graphite-ink}"
  verdict-blocked:
    textColor: "{colors.redline}"
    typography: "{typography.display}"
  verdict-allowed:
    textColor: "{colors.approval-green}"
    typography: "{typography.display}"
  verdict-incomplete:
    textColor: "{colors.coverage-amber}"
    typography: "{typography.display}"
  tab-selected:
    textColor: "{colors.graphite-ink}"
    height: "40px"
  dialog:
    backgroundColor: "{colors.sheet}"
    rounded: "{rounded.lg}"
    padding: "22px"
---

# Design System: Aegis

## Overview

**Creative North Star: "The Drawing Under Review"**

Every release is a sheet on the drafting table. The decision is its title block, blockers are redlines marked on the sheet, and scans are revisions listed in a table. The ground is a cool drafting film; ink is graphite; structure comes from 1px hairlines and a 1.5px border around the sheet that matters, never from shadows or colored panels. A deep graphite-teal rail holds navigation the way a drawing's border strip holds its index.

Density is a working desk's: 15px body, 13px controls, tight tables with right-aligned tabular numerals, and a single display-scale word (the verdict) carrying the whole hierarchy by size contrast alone. Color is almost absent until it means something. Red is a redline, green is approval, amber is coverage that could not be evaluated, and none of the three decorate.

The world rejects the near-black-plus-neon security dashboard: no dark ground, no glow, no gradient, no threat-level color wash. It is a light, exact, quiet sheet that tells a team in seconds whether it can ship.

**Key Characteristics:**
- Cool drafting-film ground with white and near-white sheets bordered by graphite hairlines.
- Square 2px corners everywhere; nothing is pill-shaped.
- Condensed uppercase technical lettering (Barlow Semi Condensed) for labels, column heads, badges and the verdict.
- Tabular numerals on by default across the app.
- State shown as a small square mark in a fixed cell, not as filled color blocks.
- One color per meaning: redline, approval green, coverage amber.

## Colors

A near-monochrome graphite-on-film palette with three semantic inks that only appear when they carry a decision.

### Primary
- **Deep Graphite-Teal** (graphite-teal): the navigation rail, the auth story panel, primary buttons, selected tab underline, active project outline, progress fill and checkbox accent. It is the only chromatic surface color in the system.
- **Graphite-Teal Lift** (graphite-teal-lift): hover state of primary buttons only.
- **Pale Film** (pale-film): text on graphite-teal primary buttons.
- **Rail Ink / Rail Muted** (rail-ink, rail-muted): active and resting text on the rail; white overlays at 6% (hover) and 9% (active) tint rail items.

### Secondary
- **Redline** (redline): the blocked verdict, the "Blocking this release" heading and its top rule, the filled square mark on blocking findings, the sink node of a taint flow, new-finding deltas, the blocker trend line, and high/critical severity badges. Destructive buttons and error text share the hue as text color only.
- **Redline Wash** (redline-wash): hover fill of redline rows and destructive buttons; fill of high/critical severity badges.

### Tertiary
- **Approval Green** (approval-green): the allowed verdict, allowed decision marks and trend points, fixed-finding deltas, success notices and healthy diagnostics. Never used for anything that is merely "on" or decorative.
- **Coverage Amber** (coverage-amber): incomplete-coverage verdict ("Scan incomplete") and degraded diagnostics. It means "could not be evaluated", never "a little bad".
- **Focus Blue** (focus-blue): the 2px focus ring, the keyboard-focus inset bar on finding rows, and low-severity badges.

### Neutral
- **Drafting Film** (drafting-film): page ground, sticky top bar and sticky tab strip background.
- **Drafting Film Deep** (drafting-film-deep): a slightly darker film for recessed areas.
- **Sheet / Sheet Raised / Sheet Soft** (sheet, sheet-raised, sheet-soft): panels sit on sheet; title block, inputs, buttons, metrics and code sit on raised white; sheet-soft is the neutral button hover.
- **Hairline** (hairline): row dividers, metric and code borders, progress track.
- **Hairline Strong** (hairline-strong): panel, button, input and badge borders; the top bar's bottom rule.
- **Graphite Ink** (graphite-ink): body text, the title block's 1.5px border and its internal rules, table head rules, flow leader lines.
- **Graphite Muted / Faint** (graphite-muted, graphite-faint): secondary text, then column heads, placeholders and pending state.

### Named Rules
**The One Redline Rule.** A filled red mark, a red rule or a red verdict means "this blocks the release". Nothing else gets a red fill or a red line.

**The Evidence Before Green Rule.** Approval green appears only where evidence shows an allowed decision or a confirmed fix. Missing evidence is faint graphite with a dashed mark, never green.

## Typography

**Display Font:** Barlow Semi Condensed 600/700, self-hosted woff2 (with ui-sans-serif, system-ui fallback)
**Body Font:** the platform UI sans (ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto)
**Label/Mono Font:** Barlow Semi Condensed for labels; ui-monospace (SF Mono, Menlo, Consolas) for paths, repositories, dates and code

**Character:** Condensed uppercase technical lettering over a plain working sans, like stencilled title-block captions over handwritten review notes. Mono marks anything a developer would paste.

### Hierarchy
- **Display** (700, clamp(38px, 5vw, 60px), 1, uppercase): the release verdict in the title block. One per screen.
- **Headline** (700, 22px, -0.02em): the project name in the title block header.
- **Title** (700, 18px / 15px for h3, -0.015em): panel and section headings; drawer heading at 19px.
- **Body** (400, 15px, 1.55, tabular numerals): running text; 13px for controls, table cells and reasons, capped at 60ch in the decision column.
- **Label** (600, 11px, 0.08em, uppercase): column heads, badges, rail section labels, flow roles, identity captions, the redlines heading.
- **Figure** (700, 18px, Barlow): counts in the summary line.
- **Mono** (400, 12px, 1.5): file:line locations, repositories, finding meta, code in flows and pre blocks.

### Named Rules
**The Scale Contrast Rule.** Hierarchy comes from the jump between the 60px verdict and 11–15px everything else, not from color or weight variety.

**The Tabular Rule.** Numerals are tabular app-wide (`font-variant-numeric: tabular-nums`); numeric table columns align right.

## Layout

A two-column shell: a 224px sticky graphite-teal rail and a main column with a 60px sticky top bar on the film ground. Content is centered at min(1320px, 100% − 56px) with 32px top and 72px bottom padding. Panels stack in a 16px-gap grid; inside them 18–20px padding, 12px form gaps, 8px toolbar and row gaps, 6px chip gaps.

The title block spans the content top as a two-column grid (1.35fr / 1fr): a full-width header row (project name, repository, badges), then the decision column left and the revisions table plus trend right. Workspace tabs sit beneath, sticky at 60px; a bulk-action bar sticks below them.

Breakpoints: at 980px the rail collapses to an 84px icon-and-caption column and the title block becomes one column. At 760px the rail becomes a 68px fixed bottom bar, tables reflow to stacked rows, form grids go single-column and the tab strip scrolls with a fade mask. At 460px, low-value columns (dates, duration) drop.

## Elevation & Depth

Flat by default. Depth is drawn, not lit: hairlines separate, a 1.5px graphite border marks the sheet that matters (title block, dialogs, auth layout), and tonal steps between film, sheet and raised white separate layers. One ambient shadow exists and is reserved for things floating above the page.

### Shadow Vocabulary
- **Overlay** (`box-shadow: 0 10px 30px rgba(20, 48, 44, 0.16)`): dialogs, the triage drawer and toast notices only.

### Named Rules
**The Drawn Depth Rule.** Panels, cards and rows never cast shadows. If something needs to stand out, give it a stronger rule, not a shadow.

## Shapes

Square drafting geometry. Corners are 2px on buttons, inputs, panels and badges, 3px on dialogs. Borders are 1px hairlines, with 1.5px for the primary sheet, flow nodes and the shield mark. State marks are 7–9px squares: filled for a decided state, outlined for warning, dashed outline for pending. A circle appears in exactly one place: the source node of a taint flow. The only curved silhouette is the shield in the brand lockup, drawn with CSS borders.

## Components

### Buttons
Plain and exact: outlined rectangles that tint on hover.
- **Shape:** squared (2px), 36px tall, 0 12px padding, 13px/600 text; 30px tall at 12px inside tables.
- **Default:** raised white with hairline-strong border; hover darkens the border to graphite ink and fills sheet-soft (120ms ease-out).
- **Primary:** solid graphite-teal with pale-film text; hover lifts to graphite-teal-lift. One per region (New project, Run scan, Refresh diagnostics).
- **Danger:** default button with redline text; hover gets a redline border and redline-wash fill.
- **Subtle / Link:** subtle drops the fill; link buttons are underlined muted text whose underline darkens on hover.
- **Focus:** 2px focus-blue outline, 2px offset; on the rail the outline uses rail ink.
- **Disabled:** 45% opacity, not-allowed cursor.

### Chips (Badges)
- **Style:** 22px tall, 0 7px padding, hairline-strong 1px border, no fill, label lettering in graphite-muted.
- **Severity:** critical/high take redline border, redline-wash fill and redline text; medium takes a graphite-ink border; low takes focus-blue.

### Cards / Containers
- **Corner Style:** 2px.
- **Background:** sheet on the film ground; metrics and code on raised white.
- **Shadow Strategy:** none (see Elevation & Depth).
- **Border:** 1px hairline-strong; the onboarding card uses a dashed graphite-teal border.
- **Internal Padding:** 18–20px for section cards, 12px for metrics and code.

### Inputs / Fields
- **Style:** raised white, 1px hairline-strong border, 2px corners, 38px tall, 7px 10px padding; labels sit above in 13px/600 graphite-muted with a 5px gap.
- **Focus:** the global 2px focus-blue ring.
- **Error / Disabled:** errors appear as redline text in the form message line beneath; checkboxes use the graphite-teal accent.

### Navigation
The rail is graphite-teal with rail-muted 13px links, each preceded by a 7px outlined square. Hover lifts text to rail ink over a 6% white tint; active adds a 2px rail-ink left bar, a 9% white tint and fills the square. Section labels use label lettering. Workspace tabs are borderless 40px buttons in muted text on a graphite-ink baseline; the selected tab gets a 3px graphite-teal underline and ink text. On mobile the rail becomes a bottom bar and the active bar moves to the top edge.

### Title Block (signature)
The release header as a drawing's title block: raised white sheet, 1.5px graphite-ink border, 1px ink rules between header, decision and revisions. The verdict is display lettering colored by state (redline blocked, approval green allowed, amber incomplete, faint pending), with a 13px reason beneath. When blocked, a redline list follows: a redline-colored label heading, a 1px redline top rule, then rows of a 9px filled red square, the finding title and its mono file:line, each opening the triage drawer. The revisions table pairs a square decision mark with scan number, right-aligned blocker counts and red/green new/fixed deltas, over a 64px trend line drawn in redline with square points.

### Source-to-Sink Flow (signature)
A vertical leader chain: each step is a 9px node joined by a 1px graphite leader line. The source node is a circle; intermediate nodes are outlined squares; the sink is a filled redline square with a redline role label. Each step shows a label-lettered role, a mono code line on raised white and a 12px muted note. A fix hint follows in a raised box with a graphite-ink border.

### Triage Drawer
A right-anchored full-height dialog up to 620px wide on the sheet color, with a 1.5px ink left edge, the overlay shadow and a 220ms slide-in (cubic-bezier(0.16, 1, 0.3, 1)); actions sit in a sticky footer above a hairline. Reduced motion collapses it to instant.

## Do's and Don'ts

### Do:
- **Do** keep the ground drafting-film (#e7ecea) and let sheets step up to #f7f9f8 and #ffffff.
- **Do** show state as a 7–9px square mark in a fixed cell: filled for decided, outlined for warning, dashed for pending.
- **Do** set labels, column heads and badges in Barlow Semi Condensed 600, 11px, 0.08em, uppercase.
- **Do** keep corners at 2px (3px for dialogs) and separate regions with 1px hairlines.
- **Do** put file paths, repositories, dates and code in mono at 12px.
- **Do** keep numerals tabular and right-align numeric columns.
- **Do** give every interactive element the 2px focus-blue ring with 2px offset.

### Don't:
- **Don't** use a dark ground, neon accents, glows or gradients; this is not a near-black security dashboard.
- **Don't** use redline for anything that does not block a release; it is not a generic accent or alert color.
- **Don't** show approval green when evidence is missing or a scan is incomplete; use faint graphite or coverage amber.
- **Don't** add shadows to panels, cards or rows; the overlay shadow is for dialogs, the drawer and toasts only.
- **Don't** round corners beyond 3px or use pill shapes.
- **Don't** load fonts, scripts or styles from external hosts; the strict CSP allows self-hosted assets only.
