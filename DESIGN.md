# Design System - transfer

> Self-hosted file transfer service. UI ist **technisch-präzise, ohne Marketing-Bullshit** - das Tool macht eine Sache (Datei rein, Link raus) und das UI hat die Pflicht, dabei nicht im Weg zu stehen.
>
> **Eigene Marke "Graphit + Limette"** (seit 04.11.2026). transfer folgt nicht mehr der Petrol-Baseline: Farbe und Charakter sind projekteigen. Struktur, Token-Namen, Komponenten-Specs und Regeln (Hover, native Dialoge, Accessibility) stammen weiterhin aus `~/Development/claude-stuff/design/baseline.md` und bleiben mit ihr kompatibel.
>
> **Für Codegen + Audits:** Die maschinenlesbare Token-Schicht steht im JSONC-Block unter `## Tokens (machine-readable)`. `/audit-design` liest diesen Block, nicht die Prosa. Bei Änderungen beide synchron halten, der Block gewinnt im Zweifel.

## Design Principles

1. **Technisch-präzise, ohne Marketing-Bullshit.** Klartext, keine Hero-Claims, keine "simply secure fast"-Phrasen im UI. Wenn ein Wort weg kann, ist es weg.
2. **Dunkel ist das Original.** Graphit-Dunkel ist das Standard-Theme und die Referenz für jede Entscheidung. Das helle Theme ist eine sauber abgeleitete Variante, kein gleichwertiger Zwilling.
3. **Limette ist das einzige Signal.** Eine Farbe markiert, was zählt: Primary-CTA, Fortschritt, Focus, Links, aktiver Zustand. Alles andere ist neutral-graphit. Keine zweite Akzentfarbe, keine getönten Flächen.
4. **Im hellen Theme übernimmt Oliv.** Limette hat auf Weiss keinen Kontrast (1.28:1). Text-Signale (Links, Focus, aktive Icons) werden dort zu `{colors.olive}`, der Primary-CTA wird Graphit mit Limette-Label.
5. **Die Display-Grenze ist strikt.** Display ist eine Rolle: Inter 600 mit negativem Tracking für H1-H3. Body borgt sich diese Behandlung nie.
6. **Tokens sind Pflicht, wo sie existieren.** Farbe, Typo, Spacing, Radius, Schatten und Motion kommen aus dem Token-Block. Komponentenmasse, die der Block nicht trägt, stehen als px-Wert in der Komponenten-Spec.
7. **Default und Active führen, Hover ist dezent.** Jede Komponente hat Default und Pressed-State. Zusätzlich gibt es einen dezenten Pointer-Hover (siehe `Motion` unter `Hover`), nie als einziger Hinweis auf eine Affordance.
8. **Fläche durch Helligkeit, nicht durch Farbe.** Ebenen unterscheiden sich über Graphit-Stufen (Canvas, Card, Soft, Strong), nicht über Tönung. Alle Grautöne sind minimal kühl (Blau 2 bis 6 Punkte über Rot/Grün), damit sie neben Limette nicht warm oder bräunlich wirken.

## Tokens (machine-readable)

```jsonc
{
  "$id": "design-tokens/transfer",
  "meta": {
    "brand": "graphite + lime",
    "themeStrategy": "dark default (operator setting) + data-theme override + system option",
    "fontStrategy": "Inter 600 (-0.04em) as Display substitute"
  },
  "requirements": {
    "darkMode": true,
    "responsive": true,
    "tokensOnly": true
  },
  "colors": {
    // Markenwerte, theme-unabhängig
    "lime": "#c6f432",
    "lime-active": "#b2dc1e",
    "olive": "#4a6800",
    "graphite": {
      "950": "#0b0b0d",
      "900": "#121214",
      "850": "#1a1a1d",
      "800": "#222226",
      "750": "#2e2e33"
    },
    // Dark (Standard)
    "dark": {
      "canvas": "#121214",
      "surface": "#1a1a1d",
      "surface-card": "#1a1a1d",
      "surface-soft": "#222226",
      "surface-strong": "#2e2e33",
      "hairline": "rgb(255 255 255 / 0.09)",
      "hairline-soft": "rgb(255 255 255 / 0.05)",
      "ink": "#ededf0",
      "ink-soft": "#bdbdc2",
      "ink-mute": "#94949a",
      "primary": "#c6f432",
      "primary-active": "#b2dc1e",
      "on-primary": "#121214",
      "signal": "#c6f432",
      "link": "#c6f432",
      "focus-ring": "#c6f432",
      "scrollbar-thumb": "rgb(255 255 255 / 0.18)",
      "scrollbar-hover": "rgb(255 255 255 / 0.30)",
      "danger": "#ef7d70"
    },
    // Light (Variante)
    "light": {
      "canvas": "#ffffff",
      "surface": "#ffffff",
      "surface-card": "#f5f5f7",
      "surface-soft": "#ebebee",
      "surface-strong": "#dcdce0",
      "hairline": "rgb(0 0 0 / 0.10)",
      "hairline-soft": "rgb(0 0 0 / 0.06)",
      "ink": "#121214",
      "ink-soft": "#3f3f44",
      "ink-mute": "#66666c",
      "primary": "#121214",
      "primary-active": "#2a2a2e",
      "on-primary": "#c6f432",
      "signal": "#4a6800",
      "link": "#4a6800",
      "focus-ring": "#4a6800",
      "scrollbar-thumb": "rgb(0 0 0 / 0.22)",
      "scrollbar-hover": "rgb(0 0 0 / 0.38)",
      "danger": "#c0392b"
    },
    // in beiden Themes gleich
    "surface-dark": "#0b0b0d",
    "hairline-dark": "rgb(255 255 255 / 0.08)",
    "on-dark": "#ffffff",
    "on-dark-soft": "rgb(255 255 255 / 0.82)",
    "on-dark-mute": "rgb(255 255 255 / 0.68)",
    "selection-bg": "#c6f432",
    "selection-text": "#121214",
    "success": "#10b981",
    "warning": "#f59e0b",
    "danger-dark": "#ef7d70"
  },
  "typography": {
    "fontFamily": {
      "display": "Inter",
      "body": "Inter",
      "mono": "ui-monospace, SFMono-Regular, \"SF Mono\", Menlo, Consolas, monospace",
      "fallback": "-apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, sans-serif"
    },
    "scale": {
      "display-xl": { "size": 64, "weight": 600, "lineHeight": 1.05, "tracking": -2,   "face": "display" },
      "display-lg": { "size": 48, "weight": 600, "lineHeight": 1.1,  "tracking": -1.5, "face": "display" },
      "display-md": { "size": 36, "weight": 600, "lineHeight": 1.15, "tracking": -1,   "face": "display" },
      "display-sm": { "size": 28, "weight": 600, "lineHeight": 1.2,  "tracking": -0.5, "face": "display" },
      "title-lg":   { "size": 22, "weight": 600, "lineHeight": 1.3,  "tracking": -0.3, "face": "body" },
      "title-md":   { "size": 18, "weight": 600, "lineHeight": 1.4,  "tracking": 0,    "face": "body" },
      "title-sm":   { "size": 16, "weight": 600, "lineHeight": 1.4,  "tracking": 0,    "face": "body" },
      "body-md":    { "size": 16, "weight": 400, "lineHeight": 1.5,  "tracking": 0,    "face": "body" },
      "body-sm":    { "size": 14, "weight": 400, "lineHeight": 1.5,  "tracking": 0,    "face": "body" },
      "caption":    { "size": 13, "weight": 500, "lineHeight": 1.4,  "tracking": 0,    "face": "body" },
      "body-xs":    { "size": 13, "weight": 400, "lineHeight": 1.4,  "tracking": 0,    "face": "body" },
      "eyebrow":    { "size": 12, "weight": 500, "lineHeight": 1.0,  "tracking": "0.1em", "transform": "uppercase", "color": "link", "face": "body" },
      "code":       { "size": 14, "weight": 400, "lineHeight": 1.5,  "tracking": 0,    "face": "mono" },
      "button":     { "size": 14, "weight": 600, "lineHeight": 1.0,  "tracking": 0,    "face": "body" },
      "nav-link":   { "size": 14, "weight": 500, "lineHeight": 1.4,  "tracking": 0,    "face": "body" }
    }
  },
  "motion": {
    "duration": { "instant": 100, "fast": 150, "base": 250 },
    "easing":   { "standard": "cubic-bezier(0.4, 0, 0.2, 1)" }
  },
  "spacing": { "base": 4, "xxs": 4, "xs": 8, "sm": 12, "md": 16, "lg": 24, "xl": 32, "xxl": 48, "section": 96 },
  "radius":  { "xs": 4, "sm": 6, "md": 8, "lg": 12, "xl": 16, "pill": 9999, "full": 9999 },
  "shadow":  {
    "sm": "0 1px 2px rgba(0,0,0,0.05)",
    "md": "0 4px 12px rgba(0,0,0,0.08)"
  },
  "breakpoints": { "tablet": 768, "desktop": 1024, "wide": 1440 },
  "container": { "page": 720, "narrow": 460, "shell": 1100 }
}
```

## Colors

### Brand

| Token | Value | Role |
|---|---|---|
| `{colors.lime}` | #c6f432 | **Das Signal.** Primary-CTA (dark), Primary-Label (light), Fortschritt, Focus, Links und aktiver Zustand im Dark-Theme, Textauswahl, Footer-Link-Hover, Wortmarke im Dark-Theme |
| `{colors.lime-active}` | #b2dc1e | Press- und Hover-State des Limette-Primary |
| `{colors.olive}` | #4a6800 | Signal im hellen Theme: Links, Focus, aktive Icons, Fortschritt (6.42:1 auf Weiss) |
| `{colors.graphite-950}` | #0b0b0d | Footer-Leiste |
| `{colors.graphite-900}` | #121214 | Dark-Canvas, Light-Primary, Text auf Limette |
| `{colors.graphite-850}` | #1a1a1d | Cards und Flächen im Dark-Theme |
| `{colors.graphite-800}` | #222226 | Soft-Fläche im Dark-Theme (Tab-Gruppe, Tabellenkopf, Hover) |
| `{colors.graphite-750}` | #2e2e33 | Strong-Fläche im Dark-Theme (Fortschrittsspur) |

### Signal Layer

Semantische Rollen, die pro Theme auf Marken-Werte zeigen. Komponenten nutzen nur diese Rollen, nie `lime` oder `olive` direkt (Ausnahme: Footer-Leiste, die in beiden Themes dunkel ist).

| Role | Dark | Light | Use |
|---|---|---|---|
| `{colors.primary}` / `on-primary` | lime / graphite-900 | graphite-900 / lime | Primary-CTA |
| `{colors.primary-active}` | lime-active | #2a2a2e | Press und Hover |
| `{colors.signal}` | lime | olive | Fortschritt, Dropzone-Border aktiv, Emphasis-Border, Balken und Icon des aktiven Nav-Eintrags. Nie als Flächen-Tint (mischt sich auf Graphit zu Oliv-Khaki) |
| `{colors.link}` | lime | olive | Links, Eyebrow |
| `{colors.focus-ring}` | lime | olive | Focus-visible-Outline |

### Surfaces

Drei Helligkeitsstufen über dem Canvas, keine Tönung.

| Token | Dark | Light | Use |
|---|---|---|---|
| `{colors.canvas}` | #121214 | #ffffff | Seitenboden, Input-Hintergrund |
| `{colors.surface}` / `surface-card` | #1a1a1d | #ffffff / #f5f5f7 | Cards, Modal, Toast, Sidebar, Dropzone |
| `{colors.surface-soft}` | #222226 | #ebebee | Tab-Gruppe, Tabellenkopf, Ghost-Hover |
| `{colors.surface-strong}` | #2e2e33 | #dcdce0 | Fortschrittsspur, deaktivierte Flächen |
| `{colors.hairline}` | white 9% | black 10% | Input-, Button-, Dropzone-Rahmen |
| `{colors.hairline-soft}` | white 5% | black 6% | Card-Rahmen, Tabellenzeilen, Sidebar-Rand |
| `{colors.surface-dark}` | #0b0b0d | #0b0b0d | Footer-Leiste (in beiden Themes dunkel) |

### Text

| Token | Dark | Light | Use |
|---|---|---|---|
| `{colors.ink}` | #ededf0 | #121214 | Headlines, Hervorhebung |
| `{colors.ink-soft}` | #bdbdc2 | #3f3f44 | Fliesstext |
| `{colors.ink-mute}` | #94949a | #66666c | Captions, Meta, Hinweise, Tabellenkopf |
| `{colors.on-dark}` / `-soft` / `-mute` | white 100 / 82 / 68% | gleich | Text auf der Footer-Leiste; `on-dark` ist ausserdem das theme-unabhängige Weiss (QR-Code) |

### Theme Activation

- **Standard:** Neue Installationen starten in Dark (`DefaultTheme = "dark"` in `server/settings.go`). Der Operator kann in den Settings `dark`, `light` oder `system` als Default wählen; der Wert landet als `data-theme-default` auf `<html>`.
- **Besucher-Override:** Der Toggle zykliert `system -> light -> dark` und speichert unter dem `localStorage`-Key **`transfersh_theme`**.
- **Token-Scoping:** `:root` trägt die Light-Werte, Dark-Overrides stehen in `:root[data-theme="dark"]` und `@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) }`.
- **Initial flash:** Das Inline-Bootstrap-Script (`server/handlers.go::themeBootstrap`, via `{{theme_bootstrap}}`) setzt das Attribut vor dem ersten Paint.
- **Bestehende Installationen** behalten ihren gespeicherten Default aus `.settings.json`.

### Semantic

- **Success** (`{colors.success}` - #10b981), **Warning** (`{colors.warning}` - #f59e0b): nur auf Icon oder Border, nie als Textfarbe.
- **Danger** (`{colors.danger}`): #c0392b im hellen, #ef7d70 im dunklen Theme (6.98:1 auf #121214). Validierungsfehler, destruktive Aktionen.
- Limette ist **kein** Success-Ersatz: Erfolg bleibt grün, Limette bleibt Marke.

## Typography

### Font Family

Inter carries both roles, served locally (`/fonts/inter-*.woff2`, `font-display: optional`). **Display** is Inter 600 with negative tracking; **Body** is Inter 400-600 with neutral tracking. Code uses the system monospace stack (`{typography.fontFamily.mono}`) - transfer ships no code webfont.

### Hierarchy

The scale matches the baseline scale. transfer is a tool, not a marketing site, so headlines sit one step lower than on a landing page:

| Element | Token | Notes |
|---|---|---|
| `h1`, `.hostname` | `{typography.display-md}` (36px) | Page headline, instance hostname on the homepage |
| `h2`, `.page-title` | `{typography.display-sm}` (28px) | App-shell page titles |
| `h3` | 22px Display, tracking -0.3px | Section heads inside cards |
| `h4`, `.card-title` | `{typography.title-md}` (18px) | Inter, not Display. Names what a card does |
| `.not-found h1` | `{typography.display-xl}` (64px) | The single 64px use: the 404 code |
| `h1.filename` | 22px Display, tracking -0.3px | File name on download pages; long names need the smaller size |
| Running text | `{typography.body-md}` / `{typography.body-sm}` | 16px default, 14px in cards, tables, toasts |
| Labels, badges | `{typography.caption}` (13px / 500) | Field labels, badges |
| Hints, meta | `{typography.body-xs}` (13px / 400) | Field hints and errors, table meta cells, secondary lines |
| Table header | 12px / 500, sentence case, no tracking | `ink-mute` on `surface-soft` |
| Code | `{typography.code}` | Links, tokens, CLI examples |

### Principles

Display weight stays at 600 - never 700, never 500. Display without negative tracking reads as off-brand. Nothing below 12px: the scale ends at `{typography.eyebrow}`.

## Layout

### Spacing System

- **Base unit:** 4px.
- **Tokens:** `{spacing.xxs}` 4 · `{spacing.xs}` 8 · `{spacing.sm}` 12 · `{spacing.md}` 16 · `{spacing.lg}` 24 · `{spacing.xl}` 32 · `{spacing.xxl}` 48 · `{spacing.section}` 96.
- **Card internal padding:** `{spacing.xl}`.
- **Stack gap between cards:** `{spacing.xl}` on public pages, `{spacing.lg}` in the app shell.

### Public Pages

Upload, download, login, secret and 404 pages share one single-column composition:

- **`page`** - max-width `{container.page}` (720px), centered, padding `{spacing.xxl}` top, `{spacing.md}` sides, 80px bottom (clears the fixed footer bar), vertical gap `{spacing.xl}`.
- **`page-narrow`** - max-width `{container.narrow}` (460px) for login, TOTP and 2FA flows.
- **`hero`** - centered: logo (72px high, max 420px wide), hostname in `display-md`, tagline in `body-md` / `ink-mute`. One partial (`partials/public.html`, `public-hero`) for login, TOTP, 2FA and secret pages. The tagline is always the operator tagline from the settings, never a page description; what the page is for goes into the card as `card-title`. The logo links home on every page except the homepage itself.
- **`footer-bar`** comes from the same partial (`public-footer`); only the homepage renders its own variant with the changelog trigger.
- **Logo** - Wortmarke in `{colors.graphite-900}` im hellen Theme (`images/logo.png`), in `{colors.lime}` im dunklen (`images/logo_dark.png`, per CSS-`content`-Tausch). Gilt für Hero, Sidebar, Topbar und die Branding-Vorschau. Die Wortmarke ist die einzige Stelle, an der Limette als grosse Fläche statt als Signal steht. Ein hochgeladenes Custom-Logo wird nicht getauscht.
- **Floating controls** (public pages only) - `theme-toggle` fixed top-right (`{spacing.md}` from the edges); `top-auth` cluster (13px, user name + sign-in/out link) left of it.

### App Shell (signed-in admin/account area)

- **Sidebar left, content right.** Sidebar 256px, `{colors.surface-card}` background, 1px `{colors.hairline-soft}` right border. Top to bottom: brand row (56px, logo, hairline bottom border), nav list (flex 1, scrollable), foot block (hairline top border: username + sign-out icon, version + theme toggle). The theme toggle is a `sidebar-icon-btn` with `data-theme-toggle`, cycling system / light / dark like the floating one; the shell has no floating toggle.
- **Nav items:** Inter 14px / 500, icon 16px + label, padding 8px 12px, `{rounded.md}`. Inactive `{colors.ink-mute}`; hover `{colors.surface-soft}` + `{colors.ink}`; active = `{colors.surface-soft}` + `{colors.ink}` text, a 3px `{colors.signal}` bar on the left edge (inset 8px top and bottom, right corners `{rounded.xs}`) and the icon in `{colors.signal}`. The signal carries wayfinding as a mark, never as a fill; the solid primary stays reserved for CTAs.
- **Content column:** max `{container.shell}` (1100px) centered, page padding `{spacing.lg}`/`{spacing.xl}`, cards stack with `{spacing.lg}` gaps.
- **`page-head`** - One row, min-height 40px: `page-heading` (`page-title` + `page-count` on a shared baseline) left, `page-actions` right. The actions hold what acts on the page's list: a `search-field` and/or the create button (`btn-primary` with a `plus` icon and `btn-label`, e.g. "Add user", "Create token"). Pages without a list (Settings) have no actions. Mobile: a search takes the full row under the title; the create button stays next to the title, icon-only at 40 × 40px (`btn-label` hidden, `aria-label` and `data-tooltip` carry the name).
- **Create pages** (`/admin/users/new`, `/account/tokens/new`) - Forms that create a list item get their own page instead of a card under the list. Page head: `page-back` (`icon-btn` with `chevron-left`, back to the list) + `page-title` naming the action. Below a single form card in the normal content column (same width as every shell page); `form-actions` = primary (same label as the create button) + "Cancel" (`btn-secondary` link back). Server errors redirect back to the create page with a `toast-danger`, success redirects to the list with a `toast-success`.
- **`page-count`** - Muted count of what the page lists ("3 files", "1 user"), no hostname, no extra words. A count of zero is never shown: at zero the count disappears and the `empty-state` speaks. Pages that list nothing (Settings, Account) have no count.
- **Partial:** every shell page renders `partials/shell.html` (`shell-sidebar` with the active nav key, `shell-end` with the shared scripts). Nav, sidebar foot and script set are never copied into a page.
- **Mobile (< 768px):** sidebar becomes an off-canvas drawer (translateX) behind the `--overlay` scrim (50% black, theme-independent, shared with the dialog backdrop); a sticky 56px topbar carries the hamburger + logo. Close via X, overlay click or Escape.
- **No footer bar inside the shell** - the version lives in the sidebar foot; the GitHub link only in the public `footer-bar`.

## Elevation & Depth

| Level | Treatment | Use |
|---|---|---|
| Flat | No shadow, no border | Page canvas |
| Soft hairline | 1px `{colors.hairline}` | Inputs, secondary buttons, icon buttons |
| Card surface | `{colors.surface-card}` + 1px `{colors.hairline-soft}` | Every `card`, dropzone |
| `{shadow.sm}` | `0 1px 2px rgba(0,0,0,0.05)` | Active category-tab inside the pill group (homepage) |
| `{shadow.md}` | `0 4px 12px rgba(0,0,0,0.08)` | Toast, tooltip, modal, row menu |

No heavy shadows, no neumorphism, no glassmorphism. Overlays (modal backdrop, sidebar overlay) use black at 50%.

## Shapes

| Token | Value | Use |
|---|---|---|
| `{rounded.xs}` | 4px | Reserved, currently unused |
| `{rounded.sm}` | 6px | Tooltip, focus-ring corners |
| `{rounded.md}` | 8px | Buttons, inputs, nav items, toasts, row menu |
| `{rounded.lg}` | 12px | Cards, dropzone, modal, table wrapper |
| `{rounded.xl}` | 16px | Reserved, currently unused |
| `{rounded.pill}` | 9999px | Nav-pill-group and its category tabs (homepage), badges, progress bars |
| `{rounded.full}` | 9999px | Circular icon buttons (theme toggle, toast close) |

## Motion

The system is quiet: no entrance choreographies, no parallax. Motion confirms that an interaction happened.

| Token | Value | Use |
|---|---|---|
| `{motion.duration.instant}` | 100ms | Press and hover colour shifts |
| `{motion.duration.fast}` | 150ms | Focus ring, modal fade |
| `{motion.duration.base}` | 250ms | Sidebar drawer, toast enter/leave |
| `{motion.easing.standard}` | `cubic-bezier(0.4, 0, 0.2, 1)` | Every transition |

- **Press:** primary shifts to `{colors.primary-active}`. Nothing scales, nothing lifts.
- **Hover (Projektregel):** transfer adds a quiet pointer hover, limited to three patterns:
  - **Outlined controls** (secondary button, icon button, theme toggle, copy button): border and text shift to `{colors.ink}`.
  - **Ghost controls** (sidebar nav, sidebar icons, topbar menu, toast/modal close): background shifts to `{colors.surface-soft}` or `{colors.surface-card}`, text to `{colors.ink}`.
  - **Primary and danger buttons:** hover shows the press state early (`primary-active`, danger fill).
  Text links underline on hover; footer links shift to `{colors.lime}`; the dropzone border shifts to `{colors.signal}`; table rows tint. Nothing else changes on hover - no lifts, no shadows, no scale.
- **Focus:** 2px `{colors.focus-ring}` outline, offset 2px (4px on buttons and the dropzone), never animated away.
- **`prefers-reduced-motion`:** mandatory - all transitions and animations collapse.

## Voice & Tone

- **UI strings are English.** The tool is used primarily in English; docs and code comments may be German.
- **Plain over clever.** Name the function: "Upload", "Copy link", "Delete user".
- **No marketing language anywhere in the UI.** No hero claims, no taglines that sell.
- **No trailing period on single-line UI strings.** Body copy keeps its sentences.

| Context | Pattern | Example |
|---|---|---|
| Primary CTA | Verb + object, max 3 words | "Create secret" |
| Error | What happened + object | "Upload failed (413): file.zip" |
| Success toast | Past tense, short | "Options saved" |
| Neutral toast | State, short | "Link copied" |

Dates `TT.MM.JJJJ`, straight quotes only, plain hyphens, URLs English.

## Components

### Buttons

**`button-primary`** (`.btn-primary`) - Background `{colors.primary}`, text `{colors.on-primary}`, `{typography.button}`, padding 12px × 20px, height 40px, `{rounded.md}`. Hover and press: `{colors.primary-active}`. Lime with graphite label in dark, graphite with lime label in light (see Signal Layer).

**`button-secondary`** (`.btn-secondary`) - Background `{colors.surface}`, text `{colors.ink}`, 1px `{colors.hairline}` border, same metrics as primary. Hover: border `{colors.ink}`.

**`button-danger`** (`.btn-danger`) - Outlined: transparent background, `{colors.danger}` text and border. Hover and press fill with `{colors.danger}`, text `{colors.on-primary}`. Only for destructive actions, always behind a `dialog`.

**`button-disabled`** (`:disabled` on every button variant) - Background and border `{colors.surface-strong}`, text `{colors.ink-mute}`, `cursor: not-allowed`, no hover change. Used while a request runs (secret create/reveal, upload options save, row delete). An `icon-btn` that is not available (deleting the signed-in user) carries `aria-disabled="true"` instead: muted icon, `{colors.hairline-soft}` border, 50% opacity, no hover change; it stays focusable so its `data-tooltip` can name the reason ("You cannot delete your own account").

**`button-icon-circular`** (`.theme-toggle`, `.icon-btn`) - 36 × 36px, `{rounded.full}`, hairline border, 16px icon in `{colors.ink-mute}`. Floating (theme toggle) on `{colors.surface}`, inline (row actions, copy) on transparent. Every icon button carries a `data-tooltip` and an `aria-label` that names its object ("Delete user pascal"). `.icon-btn.danger` uses `{colors.danger}` and fills on hover. The copied state (`.is-copied`) keeps the hover look (`{colors.ink}` icon and border): copying is a neutral confirmation, not a success state. The toast close button uses the same shape at 24px.

**`text-link`** (`a`, `.link`) - `{colors.link}` (lime in dark, olive in light). Links **inside running text** (`.link`, `.tier-hint a`, the dropzone "browse") are underlined at rest, offset 2px: next to `ink-mute` text the link colour alone is not a sufficient cue (olive on #66666c is 1.13:1). Standalone links (nav, footer, upload result URL, `.setup-steps` cancel) carry no underline at rest and underline on hover. `.link` is the button-as-link variant for inline actions.

### Cards & Surfaces

**`card`** - Background `{colors.surface-card}`, 1px `{colors.hairline-soft}` border, `{rounded.lg}`, padding `{spacing.xl}`. The one container for every content block.

**`card-emphasis`** - A card that needs attention (recovery codes, 2FA result). Border `{colors.signal}` on the normal card surface, no tinted fill.

**`setup-steps`** - Numbered steps in the 2FA setup. Counter: 28px circle, `{colors.surface-soft}`, 1px `{colors.hairline}`, `{colors.ink}` digit in Display 13px. Never the solid primary - that stays reserved for CTAs.

**`dropzone`** - The upload surface on the homepage, built on `card`. Min-height 260px, 1.5px dashed `{colors.hairline}` border, centered prompt in `{colors.ink-mute}`. Hover/focus: border `{colors.signal}`. Drag-active: border turns solid `{colors.signal}`, the fill stays `{colors.surface-card}`. Progress fill `{colors.signal}` on a `{colors.surface-strong}` track.

**`qr-code`** - 240px image, 12px padding, hairline border, `{rounded.md}`. Background stays white in both themes (`{colors.on-dark}`, the theme-independent white) so scanners get full contrast.

**`data-table`** (`.data-table` inside a `table-card`) - The one table for every list (files, deleted files, secrets, users, API tokens). `{typography.body-sm}`, cells 10px × `{spacing.md}` with `{spacing.lg}` on the outer edges, rows divided by `{colors.hairline-soft}`, the last row without a divider, sticky header in the table-header style on `{colors.surface-soft}`, row hover `{colors.surface-soft}`. `table-card` is a `card` with zero padding and horizontal scroll; a `card-title` inside it gets the card padding back. Cell roles: `cell-name` (flexible, ellipsis, `{colors.ink}`), `cell-sub` (secondary line under the name, `{typography.body-xs}` / `{colors.ink-mute}`), `cell-num` (right-aligned, header included), `cell-meta` (`{typography.body-xs}` / `{colors.ink-mute}`), `cell-actions` (as narrow as its buttons, header visually hidden).

- **Row actions:** one action = one `icon-btn`, two actions = two `icon-btn`s side by side (`row-actions`), three or more = a `row-menu`. Destructive actions use `icon-btn.danger` (`trash-2`) or the last, red `row-menu` item, always behind a `dialog`.
- **Times:** relative and written out ("just now", "5 minutes ago", "in 6 days", "never"); from 7 days on the date `TT.MM.JJJJ`. The exact `TT.MM.JJJJ HH:MM` sits in the cell's `data-tooltip`.
- **Empty list:** no table and no header, the `empty-state` takes its place.
- **Long secondary lists** (Recently deleted, up to 50 entries): the first 5 rows show, the rest is collapsed behind a `card-foot` (hairline top border, padding `{spacing.sm}` × `{spacing.lg}`) with a `show-more` text button, 12px `{colors.ink-mute}`, `{colors.ink}` on hover: "More… (45)" expands, "Less" collapses again (`aria-expanded`). The main list of a page is never collapsed; it has the search instead.

**`empty-state`** - What is missing plus the next step, in `{typography.body-sm}` / `{colors.ink-mute}`, centered: "No files yet. Upload one on the upload page." As a standalone `card.empty-state` (padding `{spacing.xl}` × `{spacing.md}`) when a whole list is empty, as a plain `p.empty-state` inside a `table-card` when a filter matches nothing ("No files match the filter").

**`card-title`** (`h2.card-title`) - `{typography.title-md}`, `{colors.ink}`, `{spacing.md}` below. Names the card's purpose ("Sign in", "Recently deleted", "New API token"); a card that is the only content of a page or tab carries no title, the page title or tab already names it. `card-intro` under it: `{typography.body-sm}` / `{colors.ink-mute}`.

**`status-line`** - A `badge-pill` with the state ("On", "Off") followed by muted context ("Default", "Since 03.12.2026 14:05, 8 recovery codes left"). For states only; never a bare "Status:" label.

**`disclosure`** (`details.disclosure`) - Secondary or risky actions folded away inside a card (regenerate recovery codes, disable 2FA, recovery code at sign-in). Summary in `{typography.body-sm}` / `{colors.ink-mute}`, `{colors.ink}` on hover.

### Inputs & Forms

**`field`** (`div.field` > `label.field-label` + `.field-input` + optional `p.field-hint`) - The one form field. `.field-input` is the only input class, for text, password, number and select. Hint in `{typography.body-xs}` / `{colors.ink-mute}`, no trailing period. Fields stack with `{spacing.md}`; the buttons follow in `form-actions` (flex, `{spacing.xs}` gap, `{spacing.lg}` above), primary first.

**`text-input`** - Background `{colors.canvas}`, text `{colors.ink}`, `{typography.body-md}`, `{rounded.md}`, padding 10px × 14px, height 40px, 1px `{colors.hairline}` border. The visible label is mandatory (hairline alone is below 3:1).

**`text-input-focused`** - Border shifts to `{colors.ink}` plus a 3px `focus-ring` halo at 25%.

**`field-error`** - Every form with validated fields carries `novalidate`; native validity bubbles never appear. The invalid input gets `aria-invalid="true"` and a `{colors.danger}` border; the message sits under it in `{typography.caption}` / `{colors.danger}`, linked via `aria-describedby`. The first invalid field receives focus; the message clears on the next input.

**`file-picker`** - The native `<input type="file">` stays hidden. Visible is a `button-secondary` "Choose file" plus the file name (or "No file chosen") in `{typography.caption}` / `{colors.ink-mute}`, truncated with an ellipsis. On the homepage the dropzone is the picker. Oversized files are rejected client-side with a `toast-danger`.

### Navigation

**`tabs`** + **`tab`** (`nav.tabs` > `a.tab`) - Sections of one app-shell page: Files / Secrets, Settings (General, Branding, Heartbeat), Account (Two-factor, API tokens). Sits under the page head. Bar: flex, 1px `{colors.hairline}` bottom border, horizontal scroll without scrollbar on overflow. Tab: 16px icon + label, `{spacing.xs}` gap, padding 10px × `{spacing.md}`, 14px / 500, `{colors.ink-mute}`, 2px transparent bottom border overlapping the bar. Hover: `{colors.ink}`. Active (`.is-active`, `aria-current="page"`): `{colors.ink}` text, bottom border and icon in `{colors.signal}`. Each tab is a real link; the active tab lives in `?tab=` with English IDs (`?tab=tokens`, `?tab=heartbeat`), the first tab has no parameter, unknown values fall back to the first. Form posts redirect back to their tab.

**`search-field`** (`label.search-field` > visually-hidden label + `search` icon + `input.field-input[type=search]`) - List filter in `page-actions`, 256px wide, 16px `{colors.ink-mute}` icon 12px from the left, input text 14px with 38px left padding. Placeholder names the object ("Search files"). Filters client-side; no match shows the `p.empty-state` inside the table card.

**`nav-pill-group`** + **`category-tab`** - Files / Secrets switcher on the homepage only (in the app shell `tabs` take this role). Wrapper: `{colors.surface-soft}`, padding 6px, `{rounded.pill}`. Tab: padding 8px × 14px, `{rounded.pill}` (pill-in-pill, the tab follows the wrapper's curve), inactive `{colors.ink-mute}`. Active: `{colors.canvas}` background, `{colors.ink}` text, `{shadow.sm}`.

**`sidebar`** - See `App Shell`.

### Feedback

**`toast`** - Background `{colors.surface}`, 1px hairline border, `{rounded.md}`, padding 12px × 16px, `{shadow.md}`. Leading 16px status icon, single-line message in `{typography.body-sm}` / `{colors.ink}`, optional 24px close button. Max width 420px; on mobile it stretches to viewport minus 16px gutters.

- **`toast-success`** / **`toast-warning`** / **`toast-danger`** - Icon and 3px left border in the semantic colour.
- **`toast-neutral`** - No left border, icon in `{colors.ink-mute}`.

Stack bottom-right on desktop (`{spacing.lg}` from the edges, above the footer bar), bottom-center on mobile (< 768px). Max 3 visible. Auto-dismiss 4s (success, neutral), 6s (warning), never for danger. Hover pauses the timer. No toasts on page load - except the result of the action that caused a post-redirect page (settings saved, secret deleted via `data-flash`).

**`flash`** (`.flash`, `.flash-ok`, `.flash-error`) - Inline result inside the card of the signed-out flows only: login, TOTP and 2FA setup, where the message belongs to the credentials just entered. `{colors.surface-card}`, 1px border, `{rounded.md}`, padding 12px × 14px, `{typography.body-sm}`. `flash-ok`: `{colors.success}` border, text `{colors.ink-soft}`. `flash-error`: `{colors.danger}` border and text. Everywhere else, including Account, the result of an action is a `toast` (`data-flash` / `data-flash-error` on `body`). A single rejected field (wrong file password) is a `field-error`, not a flash.

**Messages** - Every write action ends in a toast. Success: past tense, short ("User pascal added"). Errors: what failed plus the next step ("Deleting the user failed: ...", "The form could not be read, reload the page and try again"). No trailing period on single-line messages.

**`tooltip`** - Declared with `data-tooltip="..."`, never the native `title` attribute. One shared bubble: background `{colors.ink}`, text `{colors.canvas}`, 12px / 500, padding 4px × 8px, `{rounded.sm}`, `{shadow.md}`, max-width 280px. Appears above the trigger, flips below near the top edge, no arrow, no animation. Also on keyboard focus; hides on pointer down, click, scroll or Escape. Icon-only controls carry an `aria-label` too.

**`dialog`** - Replaces native `confirm()` / `alert()`. Shell `modal-backdrop` + `modal`: `{colors.surface}`, hairline border, `{rounded.lg}`, `{shadow.md}`. Sizes: small (`modal-sm`, 420px) for confirmations, default (680px) for the changelog. Title `{typography.title-md}`, message `{typography.body-md}`, optional form fields below it, footer with cancel (`button-secondary`) left and action (`button-primary` or `button-danger`) right. Escape and backdrop click cancel, Tab is trapped, focus returns to the trigger. API: `dialog.confirm({...})`, `dialog.alert({...})`; forms route their submit through it with `data-confirm` (plus `data-confirm-title`, `data-confirm-label`, `data-confirm-danger`). A `[data-dialog-fields]` block inside the form moves into the dialog and is validated there before submit (reset password). The confirm label repeats the action with its object ("Delete user", "Revoke token"), the message names the consequence.

### Tags / Badges

**`row-menu`** (`.row-menu-btn`, `.row-menu`) - Bundles a table row's actions behind one `button-icon-circular` with `ellipsis-vertical` (tooltip "Actions"). Panel: `{colors.surface}`, hairline border, `{rounded.md}`, `{shadow.md}`, padding 4px, min-width 192px, fixed under the trigger and right-aligned, flips above near the bottom edge. Items: 14px icon + label in `{typography.body-sm}` / `{colors.ink}`, padding 8px, `{rounded.sm}`, hover and focus `{colors.surface-soft}`. Destructive items come last in `{colors.danger}`, behind a hairline separator. Opens with click or Arrow keys and focuses the first item; arrows, Home and End move, Escape closes and returns focus to the trigger; outside click, Tab, scroll and resize close it.

**`badge-pill`** (`.badge`) - Background `{colors.surface-soft}` (badges sit on cards, so they need the next step up), 1px `{colors.hairline}` border, text `{colors.ink}`, `{typography.caption}`, `{rounded.pill}`, padding 4px × 12px. `badge-success` swaps the border to `{colors.success}` for an active state ("On"). Also marks the signed-in user in the users table ("you").

**`eyebrow`** - `{typography.eyebrow}` in `{colors.link}`. Currently unused; the changelog groups use `changelog-group`.

**`changelog-dialog`** (`.modal-changelog`) - "What's new", opened by clicking the version (sidebar foot, homepage footer when signed in); never opens on its own. Default `dialog` width, fixed height `min(80vh, 800px)` so it does not jump while loading, body scrolls, footer with a single "Close" (`button-primary`) besides the X. The server renders `CHANGELOG.md` (`renderChangelog` in `server/changelog.go`): preamble and `[Unreleased]` are skipped. Each release heading reads `v1.11.0 (Thursday, 3 December 2026 - today)` in 14px / 600 `{colors.ink}`, the date part 400 `{colors.ink-mute}`, relative as "today", "yesterday", "3 days ago", "2 weeks ago", "1 month ago": a bare date does not answer whether something is new. Releases are divided by a hairline with `{spacing.xl}` / `{spacing.lg}` around it. Group labels (`changelog-group`, 12px / 600, as written, not uppercase) are `{colors.ink-soft}` text with an 8px dot in front that carries the colour: Added `{colors.success}`, Changed `{colors.signal}`, Fixed `{colors.warning}`, everything else (Removed, Security) `{colors.ink-mute}`. The colour never goes on the label text (success and warning fail text contrast). This is the only place where success/warning mean a kind of change instead of a state. Items are a disc list in `{typography.body-sm}`, inline code as `code`.

### Footer

**`footer-bar`** (`.footer`) - A slim bar fixed to the bottom of every public page. Background `{colors.surface-dark}`, 1px `{colors.hairline-dark}` top border, padding 10px × `{spacing.md}`, 12px text in `{colors.on-dark-mute}`. Three-column grid: version left (opens the changelog when signed in), contact/privacy links center, "source on github" right. Links hover to `{colors.lime}`. Dark in both themes: in the light theme it is the only dark surface, in the dark theme it sits one step below the canvas. Not rendered inside the app shell.

## Do's and Don'ts

### Do
- Reserve `{colors.primary}` for primary CTAs; headlines stay `{colors.ink}`.
- Put every content block in a `card`; use `card-emphasis` only when the user must not miss it.
- Use `dialog`, `tooltip`, `field-error`, `file-picker` and `toast` instead of browser defaults.
- Reference tokens everywhere. A value missing from the token block is a spec gap, not a licence to inline.

### Don't
- Don't introduce a second accent or tinted surfaces. Lime (olive in light) is the only chromatic signal.
- Don't introduce a second accent palette. Semantic colours appear only in their semantic role.
- Don't set Display weight above 600 or drop the negative tracking.
- Don't use a radius above `{rounded.xl}` (16px) on any container.
- Don't add dark surfaces in the light theme beyond the footer bar.
- Don't add hover styling beyond the three patterns in `Motion` - no lifts, shadows or scale on hover.
- Don't go below 12px type.
- Don't use native browser dialogs or hints: no `confirm()`, `alert()`, `prompt()`, no `title` for hover text, no validity bubbles, no visible native file control.
- No marketing illustrations, animated gradients, glassmorphism, neon glow, pastel or multicolour icon sets.

## Responsive Behavior

### Breakpoints

| Name | Width | Key changes |
|---|---|---|
| Mobile | < 768px | App shell: sidebar → off-canvas drawer + topbar. Public pages: upload list and option grids go 1-up, top-auth hides the user name, hostname drops to 22px, tables tighten, toasts move bottom-center |
| Tablet | 768-1024px | App shell with fixed sidebar; public pages unchanged (720px column fits) |
| Desktop | 1024-1440px | Same as tablet |
| Wide | > 1440px | Same, more outer breathing room |

Mobile rules use `@media (max-width: 767px)`, tablet and up `@media (min-width: 768px)`. No other breakpoint values.

### Touch Targets
- `button-primary`, `button-secondary`, `text-input`: 40px high.
- `button-icon-circular`: 36 × 36.
- The toast close button (24px) is deliberately below target: the toast dismisses itself.
- New components meet 44 × 44 or earn an entry here.

## Accessibility

Measured contrast (WCAG relative luminance):

| Pair | Dark | Light |
|---|---|---|
| `ink` on `canvas` | 16.01:1 | 18.71:1 |
| `ink-soft` on `canvas` | 10.00:1 | 10.47:1 |
| `ink-mute` on `canvas` / `surface-soft` | 6.20 / 5.25:1 | 5.70 / 4.79:1 |
| `link` / `focus-ring` on `canvas` | 14.60:1 (lime) | 6.42:1 (olive) |
| `on-primary` on `primary` | 14.60:1 | 14.60:1 |
| `signal` fill on `surface-strong` | 10.54:1 | 4.69:1 |
| `danger` on `canvas` | 6.98:1 | 5.44:1 |

Lime is never text on a light surface (1.28:1 on white). Project specifics:

- **Language:** `<html lang="en">` (UI is English).
- **Focus ring:** always visible. `outline: none` only with a visible replacement (inputs: border + halo).
- **Forms:** every field has a label wired with `for`/`id`; errors via `aria-describedby`.
- **Icon-only buttons:** `aria-label` plus `data-tooltip`.
- **Sandboxed previews:** `<iframe>` carries a `title` - this is an accessible name, not a hover hint, and the only allowed `title`.
- No colour as sole information carrier, no `tabindex` above 0.

## Iteration Guide

1. One component at a time; reference its key (`{component.dropzone}`, `{component.toast}`).
2. Variants (`-active`, `-emphasis`, `-danger`) live next to their base component.
3. Token refs everywhere, never inline hex.
4. Document Default and Active; Hover only within the three patterns in `Motion`.
5. When in doubt about emphasis: bigger Display before bolder Display.
6. Structural gaps every project would hit (components, rules) go upstream into the baseline first. Brand values stay here.

## Known Gaps

- Inter 600 stands in for a Display face. A licensed face would keep weight 600 and the tracking.
- Hairlines use rgba notation so one value works on every graphite step.
- Media previews (image, video, audio, markdown, sandbox) render the file's own chrome inside a `card`; their internals are out of scope.
