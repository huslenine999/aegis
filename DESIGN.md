---
name: Aegis
description: A self-hosted release security workbench — dark navy surfaces, one electric-blue accent, and a blue gradient banner that carries the release decision.
colors:
  bg: "#07090f"
  bg-soft: "#0b0e17"
  panel: "#0f121c"
  panel-raised: "#161a26"
  panel-soft: "#0b0e17"
  line: "#1e2333"
  line-strong: "#2c3346"
  ink: "#eef1f8"
  muted: "#9ca5bb"
  faint: "#7f889f"
  accent: "#4c8dff"
  primary: "#2563eb"
  primary-hover: "#1d4ed8"
  primary-line: "#3b7bff"
  danger: "#ff6b6b"
  warning: "#ffa63d"
  success: "#3ddc97"
  info: "#79a8ff"
typography:
  sans: "Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
  mono: "ui-monospace, SF Mono, SFMono-Regular, Menlo, Consolas, monospace"
  display:
    fontSize: "clamp(34px, 5vw, 54px)"
    fontWeight: 550
    letterSpacing: "-0.035em"
    lineHeight: 1
  headline:
    fontSize: "19px"
    fontWeight: 700
    letterSpacing: "-0.025em"
  body:
    fontSize: "15px"
    lineHeight: 1.55
  small:
    fontSize: "12px"
  label:
    font: "500 10px/1.4 mono, uppercase, 0.08–0.12em tracking"
  figure:
    fontSize: "28–32px"
    fontWeight: 600
    letterSpacing: "-0.04em"
rounded:
  control: "8px"
  card: "14px"
  hero: "18px"
  pill: "999px"
spacing:
  xs: "6px"
  sm: "9px"
  md: "13px"
  lg: "18px"
  xl: "22px"
  2xl: "42px"
---

# Design System: Aegis

The single source of truth for every Aegis screen: login, setup, projects, account security, operations, and the HTML scan report. Tokens live in `app/static/aegis-app.css` (`--aegis-*`); the report mirrors them in its own `<style>` because it must stand alone as a downloaded file. The brand mark and its rules are in `docs/brand/README.md`.

## Overview

Dark, calm, precise. Surfaces are near-black navy; information is carried by one accent (electric blue) and by semantic colour only where a state demands it. The one moment of drama is the **posture banner** — a blue gradient panel holding the release decision gauge and its key numbers — used on the project overview and at the top of every report.

## Colors

- **Background & surfaces:** `bg` for the page, `panel` for cards, `panel-raised` for hover/selected, `panel-soft` for inset rows and inputs. Borders are `line`; interactive borders are `line-strong`.
- **Text:** `ink` for content, `muted` for descriptions, `faint` only for labels and metadata (never for sentences).
- **Accent `#4c8dff`:** text links, focus rings, active nav, highlights on dark. Never as a fill behind white text (fails contrast).
- **Primary `#2563eb`:** the fill of the single primary button, the brand mark on light, the app-icon tile. White text on it passes AA.
- **Semantic:** `danger` blocked/critical/high, `warning` incomplete/medium, `success` allowed/passed, `info` low. Severity colour appears on badges, gauge and counts — never on whole cards.
- **Posture banner gradient:** `linear-gradient(120deg, #0a1124, #0c1f55 55%, #1747c7)` plus two blue radial glows. Only for the banner; nothing else uses gradients.

### Named Rules
- **One accent.** No second brand hue. Purple/teal/etc. appear only as data-series colours in charts.
- **Colour means state.** If something is red, it is blocking.

## Typography

One sans stack and one mono stack everywhere — app and report. No web fonts: Aegis is self-hosted and must not call third-party font CDNs.

| Role | Spec | Used for |
|---|---|---|
| Display | 34–54px / 550 / −0.035em | Auth and report page titles |
| Headline | 19px / 700 / −0.025em | Card titles (`h2`) |
| Body | 15px / 1.55 | Paragraphs, form values |
| Small | 12px | Card descriptions, helper text, table cells |
| Label | `--aegis-label` (mono 10px, uppercase, tracked) | Eyebrows, metric captions, nav section labels |
| Figure | 28–32px / 600 / −0.04em | Metric values, gauge decision |

### Named Rules
- **No sentences in mono.** Mono is for labels, identifiers, paths, code and timestamps.
- **No label below 10px.** Use `--aegis-label`; don't hand-roll a smaller one.
- **Tracking never below −0.04em**, so words can't collide.

## Layout

- **App shell:** 236px sidebar (brand, nav with icons, identity card, sign out) + sticky 64px topbar (eyebrow label + page title on the left, the page's actions on the right) + content column `min(1280px, 100% − 56px)`.
- **Narrow pages** (settings-like, single forms): add `.narrow` to `.app-content` (760px).
- **Auth pages** (login, setup): two-column `auth-layout` — story panel left, form card right; story hides on phones.
- **Rhythm:** 18px between cards and grid gaps; 20px card padding; 13px between form fields.
- **Breakpoints:** 980px (sidebar collapses to icon rail, grids go single column), 760px (sidebar becomes bottom bar), 460px (stacked metrics).

## Elevation & Depth

Flat by default: 1px borders on navy, no drop shadows on cards. Depth comes from the surface ladder (`bg` → `panel` → `panel-raised`). Shadows only on overlays (dialogs, toasts: `--aegis-shadow`). The posture banner's cards are glass (`rgba(6,9,20,.62)` + blur) because they sit on the gradient.

## Shapes

`control` 8px (buttons, inputs, badges-as-buttons, list rows), `card` 14px (panels), `hero` 18px (dialogs, auth cards), `pill` for badges and eyebrows. The gauge is a 270° arc.

## Components

### Buttons
- **Default:** `panel-raised` fill, `line-strong` border, ink text, 40px tall (34px in dense rows and report toolbars).
- **Primary (`.primary`):** `primary` fill, white text. **One per page**, in the topbar or as the form's only submit (login, setup, dialogs).
- **Subtle (`.button.subtle`):** transparent; for navigation-like actions ("Back to projects", "Open report").
- **Danger (`.danger`):** default button with `danger` text; destructive actions always confirm.
- **Segmented group:** related actions (report downloads) share one bordered container with transparent buttons inside.
- **Toggle:** `aria-pressed="true"` shows a blue tint (`rgba(76,141,255,.16)`) and white text.

### Section cards (`.panel.section-card`)
Every card starts with a title and a one-line description, either as `.section-heading` (when there is a right-side action) or as a bare `h2` followed by `p` — both render identically. Content follows 16px below.

### Badges
Pill, mono label type, `line-strong` border, muted text. Severity badges use `.severity-*` colours. Max one status badge per row.

### Metrics & the posture banner
Metric = label (small) + figure + caption (label token). Inside the banner metrics are glass cards; elsewhere `.metric` on `panel-soft`. The decision gauge: green ✓ allowed (full arc), red ✕ blocked, amber ! incomplete, empty – pending.

### Lists and rows
Rows (`.item`, `.scan`, `.finding-row`) are separated by a top `line` border, 13–15px vertical padding; controls inside rows keep their natural width.

### Inputs
42px tall, `panel-soft`-dark fill, `line-strong` border, 8px radius, label above in 12px muted. Focus: 2px accent outline, 3px offset — on every interactive element.

### Navigation
Sidebar links: icon (17px mask) + label; active = blue gradient tint + accent icon. Tabs: segmented bar under the banner; selected tab uses `panel-raised`.

### Charts
Donut and bars use the series order `#4c8dff, #a78bfa, #3ddc97, #ffa63d, #ff6b6b, #38bdf8, #f472b6, #facc15`, always with a text legend and an `aria-label` summary.

## Do's and Don'ts

### Do:
- Reuse a token or an existing class before writing a new value.
- Keep one primary action per page.
- Give every card a title and a one-line description.
- Translate states into the gauge/badge colours above, and say the state in words too.
- Check new screens at 1440px, 980px and 390px.

### Don't:
- Inline `style=""` in templates (data-driven widths/colours from JS are the only exception).
- Add web fonts, new accent colours, gradients outside the posture banner, or shadows on cards.
- Use mono for sentences or go below 10px.
- Show raw internals (snake_case keys, `true/false`) where a word exists.
