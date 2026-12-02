# DefenseClaw docs design system

This is the visual contract for the docs site: the landing page, docs pages,
charts, diagrams and social cards. [`STYLE.md`](STYLE.md) says what a page
says and whether a visual belongs on it (section 6). This file says how pages
and visuals look and how they are built, so that every one of them reads as
one system. When the code and this file disagree, fix one of them in the same
change.

Where things live:

| What | Where |
| --- | --- |
| Tokens (color, surface, motion) | `app/global.css` |
| Component styles | a CSS module next to the component |
| Shared visual module (diagrams, engine visuals) | `components/visual/` |
| Benchmark charts and stat strips | `components/benchmarks/` |
| Benchmark figures | `data/benchmarks.ts` |
| Connector and feature statuses | `data/support-matrix.ts` |
| Diagram authoring | `components/diagram/AUTHORING.md` |

## 1. Principles

1. **Evidence first.** A number, a command or a link to the page that proves
   it. A number on a visual comes from a data file, never typed into a
   component.
2. **Ruled, not boxed.** Hairline rules and grids organize content. A filled
   or bordered surface is used only for one of the jobs in section 5.
3. **One accent.** Cisco blue marks DefenseClaw, links and interaction. Amber
   marks Preview and alerts, red marks a block, green marks supported. A status
   color always comes with an icon and a word.
4. **Motion explains, never decorates.** It shows a change of state, the
   arrival of data or the direction of a flow, and it stops under reduced
   motion.
5. **Works without help.** Every visual reads in light and dark, at 390 px and
   1440 px, by keyboard, with a screen reader, under forced colors and without
   JavaScript.

## 2. Color and surfaces

The brand stays as it is: `--brand-cisco` (#006f9d light, #5fc4e8 dark), Inter
and JetBrains Mono, the editorial ink and paper palette. Components use the
semantic tokens below and never a hex value.

### 2.1 Token layers

| Layer | Tokens | Used by |
| --- | --- | --- |
| Fumadocs chrome | `--color-fd-*` | docs layout, sidebar, search, callouts |
| Editorial | `--editorial-ink`, `-paper`, `-soft`, `-rule`, `-muted`, `-blue`, `-red`, `-amber`, `-green` | landing page, buttons, status |
| Surfaces | `--surface-*`, `--shadow-pop` | panels, tooltips, the inverse band |
| Charts | `--viz-*` | every chart |
| Diagrams | `--diagram-*`, `--diagram-role-*`, `--diagram-zone-*` | `<Flow>`, `<Sequence>`, shared visual module |
| Terminal | `--term-*` (always dark) | `.terminal-window`, the install runbook |
| Motion | `--motion-*`, `--ease-*` | every transition (section 7) |

Light values sit on `:root`, dark values on `.dark` (the site's theme class).
A section can use the dark values in both themes with `class="dark"`, as the
landing page's benchmark band does.

### 2.2 Surface roles

| Token | Light | Dark | Role |
| --- | --- | --- | --- |
| `--surface-page` | `--editorial-paper` | `--editorial-paper` | page background |
| `--surface-raised` | #ffffff | #1a2228 | tooltips, popovers, a chart's plot area |
| `--surface-sunken` | #f5f7f8 | #161d23 | figure panels, stat strips, matrix header |
| `--surface-accent` | #eef6fa | #15303b | the one emphasized panel in a section |
| `--surface-inverse` | #0b1117 | #0b1117 | the inverse band, dark in both themes |
| `--surface-inverse-ink` | #e6edf2 | #e6edf2 | text on the inverse band |
| `--surface-inverse-muted` | #a7b4be | #a7b4be | secondary text on the inverse band |
| `--surface-inverse-rule` | #26333d | #26333d | rules on the inverse band |
| `--shadow-pop` | two-layer soft shadow | stronger two-layer shadow | tooltips and popovers only |

### 2.3 Chart roles

These values were checked with an OKLab color-difference validator, including
simulated color-vision deficiency, against the light and dark surfaces. Check
any new chart color the same way; do not pick one by eye.

| Token | Light | Dark | Role |
| --- | --- | --- | --- |
| `--viz-dc` | #006f9d | #5fc4e8 | DefenseClaw marks |
| `--viz-dc-soft` | #64a8cc | #2f7596 | the DefenseClaw "before" step, always a hollow ring |
| `--viz-other` | #8a96a0 | #7f8b95 | every other tool |
| `--viz-zone` | `--viz-dc` at 7% | `--viz-dc` at 10% | a shaded "better" region |
| `--viz-grid` | #e8edf0 | #26313a | gridlines |
| `--viz-axis` | #b3bec6 | #4d5b66 | axis baselines |
| `--viz-ink` | #0a0d10 | #e4e9ed | chart titles, tooltip values |
| `--viz-ink-2` | #36424c | #c3ccd3 | point labels, legends |
| `--viz-ink-3` | #5d6872 | #a9b4bc | ticks, captions, annotations, cascade arrows |
| `--viz-ref` | #36424c | #c3ccd3 | reference lines such as a time limit |

- `--viz-dc-soft` never sits next to `--viz-other` in one chart; the pair is
  too close.
- Text never wears a series color. Labels and values use `--viz-ink*`; the
  colored mark next to them carries the identity.
- There is no ninth series color. More categories become small multiples, a
  table, or "other".

### 2.4 Status

| Status | Token | Icon (lucide) | Word |
| --- | --- | --- | --- |
| Supported, allowed | `--editorial-green` | `Check` | Supported |
| Preview | `--editorial-amber` | `CircleDashed` | Preview |
| Not supported | `--editorial-muted` | `Minus` | Not supported |
| Block | `--editorial-red` | `OctagonX` | Blocked |
| Alert | `--editorial-amber` | `TriangleAlert` | Alert |

Statuses come from `data/support-matrix.ts`. A visual shows them; it never
sets or changes one.

## 3. Typography

Inter for everything. JetBrains Mono only for code, commands, file paths and
the figure columns of tables and row charts.

| Step | Size | Weight, tracking, leading | Use |
| --- | --- | --- | --- |
| Display | clamp(2.441rem, 4.1vw, 3.815rem) | 600, -0.045em, 1.02 | landing hero heading |
| Docs H1 | clamp(2.4rem, 4vw, 4rem) | 570, -0.052em, 1.04 | docs page title |
| Section | clamp(1.953rem, 3.1vw, 3.052rem) | 580, -0.04em, 1.06 | landing section heading |
| Docs H2 | clamp(1.7rem, 2.5vw, 2.35rem) | 590, -0.035em, 1.08 | docs section heading |
| H3 | clamp(1.22rem, 1.7vw, 1.55rem) | 610, -0.022em | sub-sections |
| Stat value | clamp(1.4rem, 2.1vw, 1.75rem) docs, clamp(1.75rem, 2.6vw, 2.25rem) landing | 640, -0.035em, 1.05 | stat strips |
| Lead | 1.125rem | 400, 1.6 | hero lede |
| Body | 1rem | 400, 1.65 | prose |
| UI | 0.875rem | 500 to 650 | buttons, legends, tooltips |
| Caption | 0.8125rem | 400, 1.5 | figure captions, footnotes |
| Chart text | 12px | 500 | ticks, point labels; never smaller |
| Eyebrow | 0.75rem | 650, 0.12em, uppercase | section kickers, sparingly |

- The scale is a major third (1.25) from 1rem.
- Large standalone numbers use proportional figures. Aligned columns, ticks
  and table figures use `tabular-nums`.
- A unit next to a big number is set small (`17 ms`, `USD 0.229`), and a
  number and its unit never break apart (`3.4&nbsp;s`).

## 4. Spacing, radius, elevation

- A 4 px base: 4, 8, 12, 16, 20, 24, 32, 40, 48, 64, 96. Landing sections pad
  `clamp(3.5rem, 6vw, 5.5rem)`; docs figures use `margin-block: 2rem`.
- Surfaces are square. Chips and status pills take 2 px radius, bar ends 4 px,
  markers 50%.
- Focus ring: 2 px `--brand-cisco`, offset 3 px, on every focusable element.
- No shadows on surfaces. `--shadow-pop` is for tooltips and popovers, plus the
  existing terminal shadow.

## 5. Surfaces: each has one job

| Surface | Where | Looks like | Job | Never |
| --- | --- | --- | --- | --- |
| Ruled list | `.editorial-cards`, the landing feature map | hairline grid on the page, no fill | a set of equal links | a single item |
| Stat strip | `<BenchmarkStats>` | sunken band; each stat is a short blue top rule, a big value, a label, a detail line and a link | headline evidence numbers | a number without a link to the section that published it |
| Figure panel | benchmark charts, diagram figures | sunken frame, raised plot area, header, legend, caption, numbers | evidence visuals | decoration |
| Terminal | `.terminal-window`, the install runbook | always dark | commands and CLI output | prose |
| Accent panel | the hero's enterprise link, a "who wrote this page" callout | `--surface-accent` with a 3 px blue left rule | the one caveat or next step a reader must not miss | several in a row |
| Inverse band | the landing benchmark band | full-bleed `--surface-inverse` | one change of rhythm per page | more than one per page |
| Matrix | landing connectors by OS, the support matrix | rows with a mark and a name, status cells with icon and word | who supports what on which OS | status by color alone |

## 6. Charts

STYLE.md section 6 decides whether a chart belongs. Once it does:

### 6.1 Form and marks

- d3-scale and d3-array compute scales and ticks; React renders the SVG or
  HTML; CSS animates. Modular `d3-*` packages only, never the `d3` bundle.
- DefenseClaw is `--viz-dc`; every other tool is `--viz-other`.
- Before and after per item: a dumbbell from a `--viz-dc-soft` hollow ring to
  a `--viz-dc` dot.
- Ranges such as p50 to p95: a 6 px rounded bar between a dot and a ring.
- One value axis per chart: no dual axes, no pies, no 3D. Two measures of a
  different kind get two charts, or one track and a figure column.
- A handful of values, some near zero, is a figure column, not a bar chart.
  Cost per 1,000 calls is a column of the hook-time chart for that reason.
- A score axis is fixed at 0 to 1, so a metric toggle compares like with like.

### 6.2 Axes and grid

- 1 px `--viz-grid` gridlines on the value axis only (both axes on a scatter),
  a `--viz-axis` baseline, 12 px ticks in `--viz-ink-3` with `tabular-nums`.
- A log or square-root axis says so in its title.
- Tick labels stay about 50 px apart. On phones, use fewer ticks or drop every
  other label; never shrink the text.

### 6.3 Labels and annotations

- Label points directly. A collision pass tries several spots around each
  point, then a shorter label; a label that still does not fit is dropped and
  stays in the tooltip and the table. Points on top of each other share one
  label.
- Names in `--viz-ink-2`, DefenseClaw names semibold, with a 3 px surface halo
  (`paint-order: stroke`) so they stay readable over gridlines.
- Values only where they are the story, such as the figure columns of a row
  chart.
- Annotations are 12 px `--viz-ink-3`. A reference line is a dashed 1 px
  `--viz-ref` line with its label.
- Arrows that trace a path between points are thin, dashed and curved, and
  each bends away from the other points of the same path.

### 6.4 Highlight and comparison

- DefenseClaw markers are `--viz-dc` circles with a 2 px surface ring; the
  shipped setup is larger, with a soft halo. A test-only setup that lands on
  another point is described in that point's tooltip instead of drawn.
- Other tools are smaller `--viz-other` circles. Size, fill and label weight
  carry the difference as well as color.
- Confidence intervals: a 1.5 px whisker with 6 px caps in `--viz-dc` at 55%
  opacity, under the marker, only for metrics whose intervals the page
  publishes.
- A shaded "better" region is a `--viz-zone` wash; the legend states its exact
  thresholds.
- A figure that compares DefenseClaw with other tools says in its caption who
  ran the benchmark, and names each tool only next to its published number.

### 6.5 Tooltip and interaction

- One HTML tooltip inside the plot area: `--surface-raised`, 1 px rule,
  `--shadow-pop`, at most 17.5rem wide. A title (0.875rem, semibold), one muted
  note, then rows of value (semibold, tabular) and label (muted) with a
  10 x 2 px key in the series color. It sits beside the point and flips to
  stay inside the plot. Under 520 px it docks across the plot, on the half away
  from the point, and keeps only the two values the point plots.
- The same content shows on hover and on keyboard focus. The tooltip is
  `aria-hidden`; the focused mark carries the full text in its `aria-label`.
  A tooltip is never the only way to read a value.
- Focusable marks use a roving tabindex: one tab stop per chart, arrow keys
  move to the next mark, Home and End jump, Escape closes. Hit areas are at
  least 24 px. Hovering or focusing a mark dims the others to 0.3.
- Metric toggles are `aria-pressed` buttons in a segmented control above the
  plot, with an `aria-live` note that says what changed. A toggle never gives
  an entity a different color.

### 6.6 Text alternative

Every chart is a `<figure>` with:

- a caption that states the takeaway in words and links to the method;
- its numbers as HTML: a row chart is itself a table (ARIA table roles, every
  plotted value printed in its row); a plot keeps a "Show the numbers"
  `<details>` with the full table;
- for an SVG plot, `aria-labelledby` pointing at the figure title, a `<desc>`
  summary, and an `aria-label` on each focusable mark.

### 6.7 Small screens

Below 640 px a row chart puts the name on one line, the track under it and
the figures under the track; a scatter switches to a 4:5 plot area with fewer
ticks; a stat strip becomes two columns. Nothing scrolls sideways at 390 px.

### 6.8 Data

- Benchmark figures live in `data/benchmarks.ts` as strings copied exactly as
  the benchmarks page prints them. `npm run test:benchmark-data` reads that
  page's tables and sentences and fails on any difference, and on a section
  anchor that a chart links to and that no longer exists.
- Each benchmark chart and stat strip names the build its figures came from
  (`CASCADE_BUILD`); the run date stays on the benchmarks page.
- The benchmark components render on the benchmarks page, and on the landing
  page's proof strip and benchmark band. Other docs pages link to the
  benchmarks page instead of showing its numbers.
- Connector and feature statuses come from `data/support-matrix.ts`.

## 7. Motion

| Token | Value | Use |
| --- | --- | --- |
| `--motion-fast` | 120 ms | hover and focus color, underline |
| `--motion-base` | 200 ms | toggles, disclosure, tooltip fade |
| `--motion-data` | 480 ms | marks moving to a new metric |
| `--motion-enter` | 640 ms, 28 ms stagger, at most 12 steps | entrance, once per page view |
| `--ease-out` | cubic-bezier(0.2, 0.6, 0.2, 1) | anything entering or moving |
| `--ease-in-out` | cubic-bezier(0.4, 0, 0.2, 1) | toggles |
| flow dash | 1.4 s linear | the one live path in a diagram, only while in view |
| edge packets | 1.1 s per edge, 0.75 s apart | a Flow's dots, one per edge in reading order; a Sequence's, one per message |
| scene loop | 8 to 14 s, set per scene | a scene's packets and pulses, one story per loop |
| pulse | 1.1 s, opacity 0.75 to 0 | a node's ring when a packet reaches it |

The shared module mirrors these values as `MOTION` in
`components/visual/tokens.ts`.

- A visual enters once, when 15% of it is visible. Annotations and arrows fade
  in after the marks.
- Server-rendered figures follow a `data-animate` contract: `static` is the
  server render and the final state; hydration sets `pending` only when the
  figure is below the fold; `entered` runs the keyframes. A figure already on
  screen stays static.
- Never animate prose, headings, tables, numbers (no count-ups), layout or
  scroll position. No parallax, no carousels, no looping decoration. The
  one loop allowed is data moving through a diagram (section 9.4): it runs
  only in view, stops on hover, focus or Pause, and has a still state.
- `prefers-reduced-motion: reduce` turns every transition and animation off,
  and the final state renders at once.

## 8. Iconography

lucide-react. 16 px in UI and status chips (stroke 2), 20 px on feature tiles
(stroke 1.75), 24 px for section markers (stroke 1.5). An icon sits next to a
word and is `aria-hidden`. Agent marks come from
`components/connector-brand.tsx`; a mark without a visible name carries the
agent's name as its accessible label.

Feature icons: Guardrail `ShieldCheck`, Scanning `ScanSearch`, AI discovery
`Radar`, Sandboxes `Box`, Enterprise `Building2`, Observability `Activity`,
Human approval `Hand`, Policy creator `WandSparkles`, Terminal UI
`SquareTerminal`.

## 9. Diagrams: the scene language

`components/diagram/AUTHORING.md` holds the authoring rules (top to bottom by
default, one idea per diagram, labels are verbs, at most 840 px wide). Every
diagram speaks one language: **places, glyph-led nodes, curved paths, and the
data that moves along them.** A diagram is not a grid of boxes. Its layout
carries meaning: your computer is a soft region with the loopback boundary
drawn inside it, the gateway is the hub, storage has its own forms, and
destinations sit beyond an edge.

Three renderers share it:

| Renderer | Where | What it draws |
| --- | --- | --- |
| `<Scene>`, `SceneViews` | `components/scene/`, through the modules in `components/diagram/architecture/` | hand-composed scenes for a page's main picture, with a story told in steps |
| `<Flow>` | `components/diagram/flow.tsx` | dagre-laid graphs: raised cards with a glyph tile, rounded paths, dots in reading order |
| `<Sequence>` | `components/diagram/sequence.tsx` | who calls whom: the same cards as headers, a dot riding each message in turn |

### 9.1 Nodes per role

A node is a glyph tile and a label. The tile carries the role: a rounded
square with the role color at 11 to 12 % over `--surface-raised`, a 1.5 px
border at about half strength, and the glyph in the role color. In a scene
the label sits beside the tile on the side no path uses; in a Flow the tile
leads the title inside a quiet raised card (surface, hairline, 10 px corners,
no shadow: an SVG filter repaints on every animation frame).

| Role | Scene form | Accent token | Glyph (lucide) |
| --- | --- | --- | --- |
| Agent (Claude Code, Codex, ...) | tile | `--diagram-role-runtime` | `Bot` |
| Connector or hook | tile | `--diagram-role-connector` | `Plug` |
| Gateway | hub: a round core with a blue 1.75 px ring and a soft halo; in a Flow, the emphasized card with a halo | `--diagram-role-control` | `ShieldCheck` |
| Detection layer (rules, decision model, judge) | tile; in a Flow, a card with a second sheet behind it | `--diagram-role-policy` | `Layers` (rules `ListChecks`, decision model `Cpu`, judge `Scale`) |
| Decision | gate: a diamond, its outcomes as chips: allow (`Check`), alert (`TriangleAlert`), block (`OctagonX`) | `--diagram-role-decision` | `GitBranch` |
| External service, destination | endpoint: a dotted ring, beyond the place's edge | `--diagram-zone-external` | `Cloud` |
| Data store (audit log, history) | store: a drum | `--diagram-role-evidence` | (the drum is the mark) |
| Config file | file: a page with a folded corner | `--diagram-role-policy` | (the page is the mark) |
| Operator, admin, user | person: a round tile | `--diagram-role-operator` | `User` |
| Any other component | tile | `--diagram-role-system` | a neutral panel glyph (not from lucide) |

Role color is never the only cue: the glyph or form is always there, and the
caption names the roles.

### 9.2 Paths

Paths are curves: d3 `curveBumpX` and `curveBumpY` (leave and arrive level)
or `curveNatural` in a scene, right angles with 12 px rounded corners in a
Flow. Strokes are 1.5 px; arrowheads are 7 px and the stroke stops at their
base.

| Path | Style | Meaning |
| --- | --- | --- |
| Call | solid 1.5 px `--diagram-edge` | a synchronous call or a write |
| Reply or event | dashed 4 4, same color | a verdict, an event stream, an export |
| Set-up or optional | dotted | set up once, or only when a feature is on |
| Live | `--diagram-accent-blue` 1.75 px over a 7 px track at 13 % | the path the diagram is about |
| Block | `--diagram-outcome-block` 1.75 px | the call is refused here |

The still drawing shows the live path blue, so the meaning never depends on
motion. Path labels are verbs in 11.5 px with a 4 px halo the color of the
ground under them.

### 9.3 Places

| Place | Looks like | Use |
| --- | --- | --- |
| `place` | a 22 px rounded area at 3 % blue over `--diagram-lane-bg`, hairline border, its glyph and name in the top left corner | where things run: your computer, a cluster, a lane |
| trust zone | a place in its zone tone (`--diagram-zone-*`), the tone word in the top right; untrusted dashed, external dotted | the threat model's zones (at most six) |
| `boundary` | a dashed accent ring around what it protects, its name on the ring | loopback, the sandbox supervisor's wall |
| `beyond` | a dotted outline, no fill | the network, the cloud, your destinations |

Paths cross a place's border only where data really does, and never pass
through a place they do not start or end in.

### 9.4 Data in motion

A scene tells one story per loop, in the order the code runs it, and the
step bar under it tells the same story in words.

| Packet | Looks like | Use |
| --- | --- | --- |
| chip | a raised pill: a role-colored dot and real text, the code face for commands and methods (`Bash  cat ~/.ssh/id_rsa`, `session/prompt`) | the payload, on a long path or as a callout |
| verdict | a pill in the outcome color with its icon and word | the answer |
| token | the outcome icon in a 22 px circle | the answer on a short path |
| dot | a 4.5 px dot with a soft 9 px halo | a request, a record, an event |
| pulse | the node's ring brightens and fades | a packet arriving |

- Packets move with SVG animation (SMIL `animateMotion`), so they need no
  script; one clock per drawing keeps them in step. Chips start clear of
  their source and stop clear of the arrowhead.
- The step bar: Play or Pause, the numbered steps with a meter on the
  current one, and the current step's sentence. Selecting a step stops the
  scene on it. On a phone the steps are numbers and the sentence leads with
  the step's title.
- A scene runs only while 20 % of it is in view, and stops while the pointer
  or keyboard focus is on it. A Flow's and a Sequence's dots follow the same
  rules (the lightbox pauses them).
- Under `prefers-reduced-motion: reduce` and in print nothing moves: the
  story's key packets are drawn at their rest points, and the steps are a
  plain list.
- Text on a packet is a real field, command, method or rule name from the
  code. Leave a packet unlabelled rather than invent one.

### 9.5 Labels, phones, captions

- Node titles: one idea, about 22 characters a line at most, sentence case,
  13.5 px semibold; details 12 px in `--diagram-muted`.
- Edge labels: one to three words, verbs.
- Phones get a portrait composition drawn for 350 px, never a squashed
  desktop one. A map with many trust zones uses the phone list instead: the
  same glyph tiles on a spine, grouped by zone.
- Caption: one or two sentences with the takeaway. A diagram without a
  caption is not done. Numbers in a diagram come from a docs page and match
  it.

## 10. Shared implementation contract

### 10.1 Packages

One exact version for the whole site (`npm install --save-exact`, lockfile
committed). Modules that touch the DOM load only in client code, and only when
a visual is on the page.

| Package | Version | Use |
| --- | --- | --- |
| `d3-scale` | 4.0.3 | scales and ticks |
| `d3-array` | 3.2.5 | extents, ticks |
| `d3-shape` | 3.2.0 | edge paths, curves, symbols |
| `d3-selection` | 3.0.0 | hover, focus and keyboard on a drawn visual (client) |
| `d3-transition` | 3.0.1 | first-view draw-in, highlight fades (client) |
| `d3-zoom` | 3.0.0 | pan and zoom in an expanded view (client) |
| `d3-ease` | 3.0.1 | easing that matches `--ease-out` |
| `@types/d3-scale` 4.0.9, `@types/d3-array` 3.2.2, `@types/d3-shape` 3.1.7, `@types/d3-selection` 3.0.11, `@types/d3-transition` 3.0.9, `@types/d3-zoom` 3.0.8, `@types/d3-ease` 3.0.2 | | types (dev) |
| `@fontsource/inter` | 5.3.0 | static WOFF fonts for social cards (dev) |

### 10.2 Modules

| Import | Runs | Holds |
| --- | --- | --- |
| `@/components/visual` | server or client, no hooks, no `window` | role, zone and outcome tokens, `MOTION`, glyphs, `NodeShape`, `EdgeLine` (with its edge packet), `OutcomeChip`, `Legend`, geometry helpers |
| `@/components/scene/scene` | server, with the step bar as a client island | `Scene`, `SceneViews` and the scene layout types |
| `@/components/visual/client` | client only | `VizTooltip` (`.viz-tooltip`), and `loadInteractions()`, which loads `enhanceGraph`, `drawIn` and `attachZoom` on demand |
| `@/components/benchmarks` | server, with client islands | `BenchmarkStats`, `BenchmarkQuadrant`, `BenchmarkSetRecall`, `BenchmarkHeadToHead`, `BenchmarkTimeAndCost` |

Register anything an MDX page uses in `components/mdx-components.tsx`.

### 10.3 Markup contract for interactive drawings

An SVG drawing joins the shared interaction layer with:

- `[data-viz-graph]` on the `<svg>`;
- nodes as `<g data-node-id data-title data-kind data-rank>`;
- edges as `<g data-edge data-from data-to data-rank>`, and edge labels as
  `[data-edge-label][data-from][data-to]`.

`enhanceGraph` sets `.is-hot` on the focused node and its edges and `.is-dim`
on the rest; CSS fades them over `--motion-base`.

### 10.4 Figure frame

`<figure class="... not-prose">` with, in order: a header (title 1rem
semibold, a one-line takeaway in `--viz-ink-3`, controls on the right), the
plot area on `--surface-raised`, the legend (0.8125rem; keys for dot, ring,
whisker, dashed arrow and zone), the caption with the method link, and
"Show the numbers" where the plot is not itself a table.

### 10.5 Loading

The frame, caption and numbers are server-rendered. A plot that needs the
browser is its own chunk (`next/dynamic` with `ssr: false`), fetched when the
figure comes within 320 px of the viewport, inside a plot area whose size comes
from CSS (`aspect-ratio` with a minimum and maximum height), so nothing shifts
when it arrives and a page without a visual loads no visual code.

## 11. Landing page

The landing page tells one story, top to bottom:

1. Hero: what DefenseClaw is in one line, the agents it covers, the commands to
   a first block, the enterprise route, and a guided decision trace.
2. How it works: one scene (`AgentCallFlow`, section 9) of what DefenseClaw
   does with one agent call: the hook asks DefenseClaw, the rules decide, the
   optional judge reviews what they leave open, the answer goes back and the
   decision is recorded and exported. Its blocked call is the hero's.
3. Proof: four benchmark numbers, each linking to the section that published
   it. Each stat names its setup, and its detail line gives the other setup's
   figure, so a rules-only number is never read as the cascade's.
4. Agents: the connectors-by-OS matrix.
5. Feature map: the capabilities in the order a tool call meets them.
6. Benchmark band, the one inverse band: the quality-against-benign-alerts
   chart, a two-line reading, links to the method and the comparison page.
7. Enterprise, stories, closing call to action.

`npm run build` checks every landing link, including `#fragment` targets.

## 12. Social cards and metadata

- Social cards (`app/docs-og/[...slug]/route.tsx`) are 1200 x 630 and dark,
  with the section name, the title and the description. They use static WOFF
  files of Inter; the renderer reads neither WOFF2 nor variable fonts.
- Only the home and benchmarks cards show numbers, from `data/benchmarks.ts`,
  with the build they came from.
- When two pages share a title, the metadata title adds the section name.
- FAQ structured data goes only on a page with a real question-and-answer
  section.

## 13. Build checklist for a visual

STYLE.md section 8 is the review checklist. While building, also check:

- [ ] Only tokens from section 2; no hex, no font family in the component.
- [ ] Figures come from a data file that a test pins to the page.
- [ ] Caption, numbers as HTML, `aria-label` on focusable marks.
- [ ] Shape, size or a word carries each distinction as well as color.
- [ ] Rendered in light and dark at 1440 and 390 px; labels do not collide or
      clip.
- [ ] Keyboard: one tab stop, arrows move, Escape closes, the focus ring shows.
- [ ] `prefers-reduced-motion: reduce` shows the final state at once.
- [ ] `@media (forced-colors: active)` keeps the marks visible.
- [ ] The plot area keeps its size before the chart code arrives.

## 14. Known gaps

- The benchmark scatter draws its own tooltip to the spec in 6.5 instead of
  using `VizTooltip`, and its marks do not carry the `data-node-id` contract
  yet.
- Headless browsers can emulate the forced-colors media query but not the
  forced palette, so forced-colors output needs a check on a real system.
