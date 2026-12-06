# Diagram authoring guide

The docs site draws diagrams on the server as SVG, from three components:
`<Flow>` (graphs laid out by dagre), `<Sequence>` (who calls whom, in order)
and `<Scene>` (hand-composed architecture scenes with data moving through
them, used through the modules in [`architecture/`](./architecture)). This file is the contract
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
| One subject's architecture, composed by hand: places, a hub, a column of outcomes, payloads that move along the paths, a story told in steps, or tabs | a module in `architecture/` built on `<Scene>` |

Reach for a scene when the picture is the page's main answer and dagre
cannot give it its shape (destinations beyond the computer's edge, zones
arranged around a hub, several views of one subject). It costs more to keep
true: every coordinate is yours.

## Readability rules

These come first. A diagram that follows them reads in a few seconds; one
that does not needs the expanded view and a second look.

1. **One idea per diagram.** If the caption needs "and" twice, split it, or
   give a scene one tab per idea (`SceneViews`).
2. **Ground truth is the code.** Every box, arrow, label, port, socket,
   path, account and decision branch must match the source. Leave a detail
   out rather than draw it wrong. Name the source files in a comment next
   to the diagram (MDX) or at the top of its module (scenes).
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
  scene's steps), so it always matches the picture.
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
| `animate` | on | The dash that flows along `emphasis` edges, and the dots that travel the edges in reading order (the live path when there is one, else every call), while the figure is in view; `false` keeps it still. |
| `kindLabels` | off | Prints every node's role as its tag. For legend-style diagrams only. |
| `fit` | `auto` | `native` keeps full pixel size instead of fitting the column. Rarely right. |

| `<Node>` prop | Use |
| --- | --- |
| `id` | Required, unique in the Flow. |
| children | The text: title on the first line, details after `\n`. |
| `kind` | `agent`, `connector`, `gateway`, `policy`, `datastore`, `operator`, `decision`, `generic` or `external`: the glyph tile and the shape. `gateway` nodes are always emphasized; a `generic` node in an `external` zone draws as `external`. |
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

## Scenes

A scene is a drawing composed by hand for its page, in the scene language
of [DESIGN.md, section 9](../../DESIGN.md#9-diagrams-the-scene-language): places,
glyph-led nodes, curved paths, and the data that moves along them. The kit
is [`components/scene/`](../scene). Each subject is one module in
[`architecture/`](./architecture), exported from
[`architecture/index.ts`](./architecture/index.ts) and registered in
`mdx-components.tsx`, so a page uses it like any MDX component:

```mdx
<AdmissionFlow caption="The admission check for one asset." />
<OpenShellSandbox platform="macos" />
```

The modules today: `SystemMap`, `AcpGuardFlow`, `EnterpriseDeployment`,
`AdmissionFlow`, `ObservabilityFlow`, `SubstrateMap`, `OpenShellDeepDive`
and `OpenShellSandbox` (`platform`: `any`, `linux` or `macos`). Each takes an
optional `caption`; keep the page's caption in the MDX.

### `<Scene>`

| Prop | Use |
| --- | --- |
| `id` | Short and unique on the page. |
| `title` | The drawing's accessible name and the expanded view's heading. |
| `caption` | One or two sentences under the drawing. |
| `wide` | The `SceneLayout` for the article column and the expanded view. |
| `narrow` | A portrait `SceneLayout` for phones, composed for 350 px. Without one, phones get the list built from the same nodes and paths (for maps with many trust zones). |
| `loop` | Seconds in one loop of the story; both layouts share it. |
| `steps` | The story the packets tell (`SceneStep[]`): `{ at, title, detail, frame? }`. The bar under the scene lists them; selecting one stops the scene on `frame`. |
| `legend` | `LegendItem[]` for the key under the drawing. Rarely needed. |
| `textExtra` | More text after the generated text version. Rarely needed. |

`SceneViews({ id, views, label })` shows several scenes of one subject
behind tabs, one idea each. Each view is a `<Scene>`'s props plus a tab
`label`. The tabs are radio buttons, so they work before any script loads
and with the arrow keys; every view is in the page for search and print.

### `SceneLayout`

| Field | Use |
| --- | --- |
| `width`, `height` | The coordinate space, in px. Keep `width` at 840 or less (350 for `narrow`). |
| `regions` | `SceneRegion[]`, drawn behind everything: `place` (a soft area: your computer, a trust zone), `boundary` (a dashed line around what it protects, such as loopback) or `beyond` (past an edge of the drawing). A trust `tone` gives a place its fill, border and tone word. |
| `nodes` | `SceneNode[]`. |
| `paths` | `ScenePath[]`. |
| `packets` | `ScenePacket[]`: what moves, and when. |
| `pulses` | `{ node, at, tone? }`: a node's ring lights as a packet reaches it. |
| `texts` | `{ x, y, text, anchor?, tone?, size? }`: short notes on the canvas. |
| `order` | Node ids in the order the text version and the phone list read them. |

| `SceneNode` field | Use |
| --- | --- |
| `id`, `x`, `y`, `role`, `title` | Required. `x`, `y` is the center of the mark; `role` is a Flow kind. |
| `form` | `badge` (default, a glyph tile), `hub` (the gateway), `store` (a drum), `file` (a page), `person`, `endpoint` (a dotted ring, for a destination) or `gate` (a diamond, for a check that decides). |
| `detail` | Muted lines under the title, separated by `\n`. |
| `labelAt` | `below` (default), `right`, `left` or `above`. Put labels on the side no path uses. |
| `glyph`, `size`, `mono` | The glyph (default: the role's), the tile size, the code face for a file or command title. |
| `brands` | Connector marks (`data/connector-icons.ts` ids) under the label. |
| `outcomes`, `outcomesPerRow`, `tone` | Outcome chips under the label; paint the mark in an outcome color. |
| `note` | The tooltip and the text-version line. |
| `hideLabel` | Draw the mark only; label it with a `texts` entry. |

| `ScenePath` field | Use |
| --- | --- |
| `id`, `points` | Required. From the edge of one mark to the edge of the next, in data direction. |
| `from`, `to` | Node ids, for hover and the text version. |
| `curve` | `bumpX` and `bumpY` leave and arrive level; `natural` passes through every point; `linear`. |
| `style` | `call` (default), `reply`, `setup`, `live` (the path the scene is about) or `block`. |
| `label`, `labelAt`, `labelAnchor`, `arrow` | The verb, where it sits (its halo matches the ground under it), its anchor, the arrowhead (on by default). |

| `ScenePacket` field | Use |
| --- | --- |
| `path`, `reverse` | The path it travels, forwards or back. Without a path, `at` places a callout. |
| `start`, `dur`, `hold` | When it sets off, how long it travels, how long it stays at the end. |
| `kind` | `chip` (a labelled payload, such as `Bash  cat ~/.ssh/id_rsa`), `verdict` (an outcome word with its icon), `token` (the outcome icon alone, for short paths) or `dot` (a request, record or event). |
| `tone`, `text`, `mono` | The color (a role or an outcome) and the chip's text. |
| `span` | The part of the path it travels, as fractions; two packets with spans that meet show a swap on the way. By default a chip starts clear of its source and stops clear of the arrowhead. |
| `rest` | Where the packet is drawn when nothing moves (reduced motion, print). Give the packets that tell the story a rest point. |

### Checklist

- [ ] The module header names the source files the drawing follows, and
      every payload, field and command on a chip is a real one.
- [ ] No label, chip or region label overlaps another, and no text leaves
      the drawing at 1440 or 390 px.
- [ ] No path passes through a node, a label, or a zone it does not start
      or end in.
- [ ] Chips never stop on an arrowhead or a node.
- [ ] The steps say what the packets show, in the same order, and the
      caption says the same thing as the picture.
- [ ] The still state (reduced motion) shows the story's key packets.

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
- `<Scene>` shows its `narrow` layout, or the same list as Flow, in the
  layout's `order` when it has one; its step bar becomes a numbered list.

Because the list is built from node titles and edge labels, a diagram that
follows the readability rules reads well as a list for free.

## Motion

Motion explains movement and nothing else: the draw-in on first view, the
dots that travel a Flow's or Sequence's edges in reading order, and a
scene's packets and pulses. All of it runs only while the figure is in view,
stops while the pointer or focus is on the drawing, and none of it runs when
the reader turns motion off; the still drawing carries the whole meaning.

## Before you open the pull request

Build the site, then open every page you changed in light and dark mode at
1440 and 390px. Hover and Tab through each changed diagram, step through
its steps, turn on reduced motion, and read its text version against the
picture.
