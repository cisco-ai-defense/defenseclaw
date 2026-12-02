# Diagram authoring guide

The docs site draws diagrams on the server as SVG, from three components:
`<Flow>` (graphs laid out by dagre), `<Sequence>` (who calls whom, in order)
and `<Blueprint>` (hand-placed architecture drawings, used through the
modules in [`architecture/`](./architecture)). This file is the contract
between authors and the engine. Read it before you add or change a diagram.

## Does this diagram earn its place?

Answer the five questions in
[STYLE.md, section 6](../../STYLE.md#6-diagrams-charts-and-visuals) for every
diagram you add, keep or change. If one answer is no, fix the diagram or
remove it, and fix any text that pointed at it.

- [ ] It answers a question this page's reader has (name the question).
- [ ] Every box, arrow and label is true to the code.
- [ ] It is the right kind of diagram.
- [ ] It reads in order and holds one idea (about 10 nodes at most).
- [ ] It works for every reader: light and dark, 390 and 1440 px, keyboard,
      reduced motion, and a text version that says what the picture says.

## Pick the component

| You are drawing | Use |
| --- | --- |
| The path a request takes, with branches or trust zones | `<Flow>` |
| Who calls whom, in order, with replies | `<Sequence>` |
| One subject's architecture, placed by hand: lanes, frames, a side column of outcomes, packets that travel a path, step-through walks or tabs | a module in `architecture/` built on `<Blueprint>` |

Reach for a blueprint only when dagre cannot give the drawing its shape
(a column of outcomes beside the path, zones arranged around a hub,
several views of one subject). It costs more to keep true: every coordinate
is yours.

## Readability rules

These come first. A diagram that follows them reads in a few seconds; one
that does not needs the expanded view and a second look.

1. **One idea per diagram.** If the caption needs "and" twice, split it, or
   give a blueprint one tab per idea (`BlueprintViews`).
2. **Ground truth is the code.** Every box, arrow, label, port, socket,
   path, account and decision branch must match the source. Leave a detail
   out rather than draw it wrong. Name the source files in a comment next
   to the diagram (MDX) or at the top of its module (blueprints).
3. **Plain-language labels.** Say what the thing does ("Checks the command
   against policy"), not its internal type name. Put binary, package and
   function names in the detail line, the note or the caption.
4. **Titles are one idea, details are the rest.** The first line of a node
   is its title; every later line is a smaller, muted detail. Do not break
   one sentence across the title and a detail line.
5. **Arrows are verbs.** Label an edge with what happens along it: `reads`,
   `writes as the user`, `asks`, `blocks`. Keep labels to 1 to 3 words; the
   channel (named pipe, HTTPS) is fine on boundary crossings.
6. **Keep one direction.** Requests flow down (TB) or right (LR). Draw
   replies the same way as the request when you can, dashed; avoid arrows
   that run back up the whole diagram.
7. **No tags on every box.** The role glyph in front of each title already
   says what kind of thing it is. Use `tag` only when it carries meaning,
   such as the identity a component runs as.
8. **Put the role in a note.** A node's `note` is its tooltip and its line in
   the text version: one or two sentences on what it does and why it matters.

## What every diagram gets

All three components render the same markup, and one client layer
([`components/visual/interactions.ts`](../visual/interactions.ts), d3, loaded
only when a figure nears the viewport) adds behaviour to it:

- **Hover or focus a node** to light its arrows and neighbours and dim the
  rest; a tooltip shows its title, detail, role, `note` and arrows.
- **Keyboard**: Tab reaches the drawing, the arrow keys move between nodes,
  Home and End jump, Esc clears, Enter opens the expanded view.
- **Expanded view**: the expand button, a click on the drawing or Enter
  opens it full size, with zoom buttons, wheel or pinch to zoom, drag to
  pan and double-click to fit. Esc closes it and returns focus.
- **Draw-in**: on first view, edges draw from source to target in order.
  A figure already on screen at load does not animate.
- **Text version**: a "Text version of this diagram" outline after the
  caption, generated from the same nodes, zones and edges (and a
  blueprint's walks), so it always matches the picture.
- **Phones**: below 640px the drawing becomes a list, a timeline or a
  portrait drawing (see [Mobile](#mobile)).
- **Reduced motion**: with motion turned off, nothing animates. The still
  drawing always carries the whole meaning.

### Markup contract

Anything that wants this behaviour (a new engine, a hand-built visual)
renders the same attributes:

```text
<svg data-viz-graph> with one <g class="viz-zoom-layer"> around the drawing
  <g data-node-id data-title data-kind data-kind-label data-rank data-note? data-detail?>
  <g data-edge data-from data-to data-rank data-label?>    its first <path> is the stroke
  <foreignObject data-edge-label data-from data-to>        the edge's label
  <g data-lifeline="id">                                   Sequence lifelines
```

Wrap the svg in `DiagramLightbox` ([`lightbox.tsx`](./lightbox.tsx)) for the
figure, caption, tooltip, expanded view and phone fallback.

## `<Flow>`

```mdx
<Flow direction="TB" caption="One sentence that says what the reader learns.">
  <Node id="hook" kind="connector">{`defenseclaw-hook\nruns as the user`}</Node>
  <Node id="gw" kind="gateway" note="Decides on each tool call.">{`Gateway\nallow or block`}</Node>
  <Node id="out" outcomes="allow · alert · block">Verdict</Node>
  <Edge from="hook" to="gw" label="asks" emphasis />
  <Edge from="gw" to="out" label="answers" />
</Flow>
```

| `<Flow>` prop | Default | Use |
| --- | --- | --- |
| `direction` | `LR` | `TB` or `LR`. Choose `TB` unless the graph is a short line ([Sizing](#sizing-budget)). |
| `caption` | | One or two sentences under the drawing. |
| `compact` | off | Tighter dagre spacing and a 256px node cap. Try it before `oversize`. |
| `oversize` | off | Accepts a drawing wider than 1168px (the build fails otherwise). |
| `mobile` | `auto` | Below 640px: `stack`, `scale`, `scroll`, or `auto` (`stack` when the drawing is wider than 460px, else `scale`). |
| `legend` | auto | The key under the drawing, shown with three or more roles or a styled edge; `false` hides it. |
| `animate` | on | The dash that flows along `emphasis` edges while the figure is in view; `false` keeps it still. |
| `kindLabels` | off | Prints every node's role as its tag. For legend-style diagrams only. |
| `fit` | `auto` | `native` keeps full pixel size instead of fitting the column. Rarely right. |

| `<Node>` prop | Use |
| --- | --- |
| `id` | Required, unique in the Flow. |
| children | The text: title on the first line, details after `\n`. |
| `kind` | `agent`, `connector`, `gateway`, `policy`, `datastore`, `operator`, `decision`, `generic` or `external`: the glyph, rail and shape. `gateway` nodes are always emphasized; a `generic` node in an `external` zone draws as `external`. |
| `emphasis` | Blue border and tint, for the one component the diagram is about. |
| `icon` | A glyph name from [`components/visual/glyphs.ts`](../visual/glyphs.ts) when the kind's glyph is not the best cue. |
| `outcomes` | Verdict chips under the title: `"allow · alert · block"` or `["allow", "block"]`. A node whose whole text is verdict words gets chips anyway. |
| `note` | One or two sentences: the tooltip and the text-version line. |
| `tag` | A short tag above the title, only when it carries meaning. |
| `zone` | The zone id, when the node is not nested in its `<Zone>`. |

| `<Edge>` prop | Use |
| --- | --- |
| `from`, `to` | Node ids. |
| `label` | What happens along it, 1 to 3 words. |
| `variant` | `solid` (default, a call), `dashed` (a reply or an event), `dotted` (set up once, or optional), `block` (refused here), `bidirectional` (a real two-way contract). |
| `emphasis` | The path the diagram is about: blue, with a flowing dash while in view. |

### Checklist

- [ ] At most 4 nodes per rank and 6 nodes from root to leaf.
- [ ] Node text at most 2 lines of about 22 characters.
- [ ] Try `direction="TB"`, `compact`, shorter labels and a split before
      `oversize`.

## Zones (trust boundaries)

`<Zone>` groups `<Flow>` nodes into privilege or trust zones: which
component runs as which identity, and which arrows cross a boundary. Use
zones only when the boundary is the point of the diagram.

```mdx
<Flow direction="TB" caption="An arrow that crosses a zone border is a trust boundary.">
  <Zone id="z4" label="Z4 · User session (the user)" tone="untrusted">
    <Node id="agent" kind="agent">AI agent</Node>
    <Node id="hook" kind="connector">defenseclaw-hook</Node>
  </Zone>
  <Zone id="z2" label="Z2 · Gateway" tone="restricted">
    <Node id="gw" kind="gateway">Gateway</Node>
  </Zone>
  <Zone id="z3" label="Z3 · Admin-owned files" tone="protected" />
  <Node id="cfg" zone="z3" kind="policy">Config and policy</Node>
  <Edge from="agent" to="hook" label="runs" />
  <Edge from="hook" to="gw" label="asks" />
  <Edge from="cfg" to="gw" label="read-only" />
</Flow>
```

| `<Zone>` prop | Use |
| --- | --- |
| `id` | Required. |
| `label` | The header text, in the form `Zn · Name (identity)`, at most 32 characters. |
| `tone` | The trust level printed on the header, and the tint. |

| `tone` | Use for | Border |
| --- | --- | --- |
| `trusted` | Platform and admin tooling you rely on | solid |
| `privileged` | Services running as LocalSystem or root | solid |
| `restricted` | Reduced-privilege service identities and sandboxes | solid |
| `protected` | Admin-owned state: config, policy, audit | solid |
| `untrusted` | The user session and anything a prompt can steer | dashed |
| `external` | Third-party services and the network | dotted |

- [ ] At most 6 zones and 5 nodes per zone; at most 3 zones side by side.
- [ ] `direction="TB"`. A zoned chain is never turned into a rail.
- [ ] Do not repeat the trust level in the label: the header already prints
      it (`Z4 · User session (untrusted)` prints "Untrusted" twice).
- [ ] Declare zones most trusted first, and point edges from the zone that
      should sit higher to the one below it; the phone list keeps the
      declaration order.
- [ ] Label every edge that crosses a boundary with its channel.
- [ ] Zones do not nest; a nested `<Zone>` is drawn as a sibling and the
      build warns.

The build also warns, without failing, about an empty zone, a `zone=` that
names no zone, a duplicate id and an unknown tone. `npm run
test:diagram-zones` checks the zone geometry.

## `<Sequence>`

```mdx
<Sequence
  caption="One sentence."
  participants={[
    { id: 'agent', label: 'Agent', kind: 'agent' },
    { id: 'gw', label: 'Gateway', kind: 'gateway', note: 'Decides on each tool call.' },
  ]}
>
  <Message from="agent" to="gw" label="tool call" emphasis />
  <Message from="gw" to="agent" kind="return" label="the verdict" />
  <Message from="gw" to="gw" note label="records the decision" />
</Sequence>
```

| Prop | Use |
| --- | --- |
| `participants` | `{ id, label, kind?, emphasis?, note? }` in column order. |
| `caption`, `oversize`, `legend`, `fit` | As on `<Flow>`. |
| `<Message>` `from`, `to`, `label` | One arrow, top to bottom in source order. |
| `<Message>` `kind` | `sync` (default), `return` (a reply: dashed and lighter), `async` (dotted). |
| `<Message>` `note` | A banner across the active span instead of an arrow, for a grouping callout. |
| `<Message>` `emphasis` | Part of the path the diagram is about. |

- [ ] At most 5 participants, labels at most 16 characters (alias long
      names and give the long form in the caption).
- [ ] Message labels at most 44 characters.
- [ ] Use `kind="return"` for replies, so request and reply pairs read at a
      glance.

## Blueprints

A blueprint is a drawing placed by hand in a fixed coordinate space, in the
same vocabulary as Flow (roles, zones, edge styles, outcome chips). Each
subject is one module in [`architecture/`](./architecture), exported from
[`architecture/index.ts`](./architecture/index.ts) and registered in
`mdx-components.tsx`, so a page uses it like any MDX component:

```mdx
<AdmissionFlow caption="The admission check for one asset." />
<OpenShellSandbox platform="macos" />
```

The modules today: `SystemMap`, `EnterpriseDeployment`, `AdmissionFlow`,
`ObservabilityFlow`, `SubstrateMap`, `OpenShellDeepDive` and `OpenShellSandbox`
(`platform`: `any`, `linux` or `macos`). Each takes an
optional `caption`; keep the page's caption in the MDX.

### `<Blueprint>`

| Prop | Use |
| --- | --- |
| `id` | Short and unique on the page; it names the packet keyframes. |
| `title` | The drawing's accessible name and the expanded view's heading. |
| `caption` | One or two sentences under the drawing. |
| `wide` | The `BpLayout` for the article column and the expanded view. |
| `narrow` | A portrait `BpLayout` for phones. Without one, phones get the list built from the same nodes and edges. |
| `legend` | `LegendItem[]` for the key under the drawing. |
| `walks` | Requests a reader can step through (`BpWalk[]`). |
| `walkLabel` | The label in front of the walk buttons (default "Walk through"). |
| `textExtra` | More text after the generated text version. Rarely needed. |

`BlueprintViews({ id, views, label })` shows several blueprints of one
subject behind tabs, one idea each. Each view is a `<Blueprint>`'s props
plus a tab `label`. The tabs are radio buttons, so they work before any
script loads and with the arrow keys; every view is in the page for search
and print.

### `BpLayout`

| Field | Use |
| --- | --- |
| `width`, `height` | The coordinate space, in px. Keep `width` at 840 or less. |
| `nodes` | `BpNode[]`. |
| `edges` | `BpEdge[]`. |
| `zones` | `BpZone[]`, drawn behind everything. |
| `texts` | `BpText[]`: short muted notes placed on the canvas. |
| `brands` | `BpBrand[]`: a connector's mark from `data/connector-icons.ts`. |
| `packets` | `BpPacket[]`: dots that travel a route while the figure is in view. |
| `loop`, `speed` | One loop of every packet and pulse, in seconds (default 8), and packet speed in px per second (default 210). |
| `order` | Node ids in the order the phone list and the text version read them, when grouping by frame would put them out of order. Nodes left out follow, top to bottom. |

| `BpNode` field | Use |
| --- | --- |
| `id`, `x`, `y`, `w`, `h`, `kind` | Required. `kind` as on Flow. |
| `title`, `detail` | The text: detail lines are separated by `\n`. |
| `note` | The tooltip and the text-version line. |
| `icon`, `tag`, `emphasis`, `outcomes` | As on Flow; `outcomes` is a list of `{ word, tone }` with `tone` `allow`, `alert`, `ask` or `block`. |
| `pill`, `pillTone` | A short pill at the right of the card ("Optional"), `muted` or `accent`. |
| `step` | A number printed in front of the title. |
| `content` | A custom HTML body instead of the text (for example `BpAgentList`, `BpRows`); keep `title` for the tooltip and the text version. |
| `pulse` | Seconds into the loop at which the node lights up as a packet arrives (use `arrivalTime`). |

| `BpZone` field | Use |
| --- | --- |
| `id`, `x`, `y`, `w`, `h`, `label` | Required. |
| `tone` | A trust tone as on Flow, `gateway` (the DefenseClaw gateway frame) or `plain` (a group). |
| `header` | `tab` (default) straddles the top border; `inside` is a header row inside the frame. |
| `sublabel` | Muted text after the label (inside headers only). |
| `icon` | Replaces the tone's glyph. |

| `BpEdge` field | Use |
| --- | --- |
| `points` | The route, as right-angle corners; corners are rounded. |
| `from`, `to` | Node ids. Needed for hover, walks and the text version. |
| `style` | `solid` (default), `dashed`, `dotted`, `live` (the path the diagram follows), `block`, `bidirectional`. |
| `label`, `labelAt`, `labelAnchor`, `labelOn` | The label, where it sits (default: the middle of the longest segment), its anchor, and the fill behind it when it sits on a tinted frame. |
| `arrowStart`, `arrowEnd` | Arrowheads (end on by default). |
| `startDot` | A connector-colored dot where the edge starts. |
| `flow` | The flowing dash; on by default for `live`. |

`BpText` is `{ x, y, text, anchor?, size?, weight?, tone?, caps? }`;
`BpPacket` is `{ route, start?, shape?, tone?, size? }`; `BpBrand` is
`{ id, x, y, size?, label?, labelWidth? }`.

A walk is `{ label, steps }`, and each step is `{ title, text, nodes,
edges? }`, where `nodes` are ids and `edges` are `[from, to]` pairs. The
walk lights those parts, dims the rest and stops the packets; Previous and
Next or the arrow keys step through it, and Esc or "Show everything"
ends it. The steps are also printed in the text version.

Helpers: `arrivalTime(route, point, start, speed)` gives the second a
packet reaches a point, for `pulse`; `travelTime`, `routeFraction` and
`pillWidth` measure routes and pills. `BpAgentList({ title, agents,
footnote })` lists agents with their marks inside a node; `BpRows({ rows })`
lists short rows with optional outcome chips.

### Checklist

- [ ] The module header names the source files the drawing follows.
- [ ] No node, label or zone header overlaps another, and no text leaves
      its box.
- [ ] No edge passes through a node, a zone it does not start or end in, or
      a zone header: enter a zone from the side, or through its top border
      to the right of the header.
- [ ] Edge labels sit in the gaps between nodes, not on them.
- [ ] Each step of a walk names real ids, and its text says what the code
      does at that step.
- [ ] Packets follow a drawn edge, and a node's `pulse` matches the packet
      that reaches it.

## Sizing budget

| Width | Effect |
| --- | --- |
| up to 840px | Full size where the article column is that wide, and scaled only slightly on a laptop screen. |
| 840 to 1168px | Scales to fit; the build-time width gate warns. |
| over 1168px | The build fails unless `oversize` is set; the expanded view is the readable path. |

The gate is [`scripts/check-diagram-widths.ts`](../../scripts/check-diagram-widths.ts);
it runs after `next build`.

## Mobile

Below 640px a diagram becomes a list, a timeline or a smaller drawing.
Every render ships as static HTML and CSS chooses: no script and no
hydration cost. The expand button (always visible on touch) still opens the
drawing at full size.

- `<Flow>` follows `mobile` (see the table above). The list groups nodes
  by zone in declaration order, in reading order, shows each node's
  outcome chips, and lists its arrows as `verb → target`, with the
  target's zone when the arrow crosses a boundary.
- `<Sequence>` shows a numbered timeline: one row per message with a
  `from → to` header (replies marked "reply").
- `<Blueprint>` shows its `narrow` layout, or the same list as Flow, in
  the layout's `order` when it has one.

Because the list is built from node titles and edge labels, a diagram that
follows the readability rules reads well as a list for free.

## Motion

Motion explains movement and nothing else: the draw-in on first view, the
flowing dash on the path the diagram is about, and a blueprint's packets and
pulses. All of it runs only while the figure is in view, and none of it
runs when the reader turns motion off.

## Before you open the pull request

Build the site, then open every page you changed in light and dark mode at
1440 and 390px. Hover and Tab through each changed diagram, step through
its walks, turn on reduced motion, and read its text version against the
picture.
