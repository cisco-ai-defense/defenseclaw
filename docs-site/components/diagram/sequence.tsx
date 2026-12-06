import * as React from 'react';
import {
  type DiagramKind,
  type MessageKind,
  KIND_TO_STYLE,
  estimateTextWidth,
  ForeignDiv,
  Glyph,
  isDiagramKind,
} from './shared';
import { EdgeLine, NodeShape } from '../visual/primitives';
import type { EdgeStyle } from '../visual/tokens';
import { DiagramLegend, autoLegend } from '../visual/legend';
import { type DiagramFit } from './flow';
import { DiagramLightbox } from './lightbox';

const MESSAGE_MARKER = Symbol.for('defenseclaw.diagram.Message');

export interface ParticipantSpec {
  id: string;
  label: string;
  kind?: DiagramKind;
  emphasis?: boolean;
  // One or two sentences on the participant's role, shown in its tooltip
  // and in the text outline.
  note?: string;
}

export interface MessageProps {
  from: string;
  to: string;
  label?: string;
  kind?: MessageKind;
  // A "note" message renders as a self-contained banner across the
  // active span instead of an arrow — useful for "Sinks fan-out" or
  // similar grouping callouts.
  note?: boolean;
  // Part of the path the diagram is about: blue, and while the figure is
  // in view a dash flows along it (never under reduced motion).
  emphasis?: boolean;
}

// eslint-disable-next-line @typescript-eslint/no-unused-vars
export function Message(_props: MessageProps): React.ReactElement | null {
  return null;
}
(Message as unknown as { __diagramKind: symbol }).__diagramKind = MESSAGE_MARKER;

interface SequenceProps {
  caption?: string;
  participants: ParticipantSpec[];
  // See <Flow>'s `fit` for the full discussion. 'auto' (default) is
  // the right choice almost always — the SVG scales down to fit the
  // article column with no upscaling beyond natural.
  fit?: DiagramFit;
  // Marks the diagram as one we know is wider than the article
  // column. Suppresses the build-time width gate's hard-fail.
  oversize?: boolean;
  // The key under the drawing; false hides it.
  legend?: boolean;
  children?: React.ReactNode;
}

interface ResolvedParticipant extends ParticipantSpec {
  // X coordinate of the lifeline center.
  x: number;
  // Width of the participant pill at the top of the diagram.
  pillW: number;
  pillH: number;
}

interface ResolvedMessage extends MessageProps {
  fromIdx: number;
  toIdx: number;
}

const PILL_PAD_X = 12;
// Room for the role glyph in front of the label (14px + 8px gap).
const PILL_ICON_SPACE = 22;
// Two lines of 12.5px text: a long participant label wraps instead of
// being cut off with an ellipsis.
const PILL_HEIGHT = 50;
const PILL_MIN_WIDTH = 104;
const PILL_MAX_WIDTH = 168;
const COL_MIN_GAP = 150;
// Cap how wide any single column gap can grow. Without this, one
// 60-char message label can push every other column outward and
// blow the whole diagram past the article column. When a label
// exceeds this, the chip ellipses inside its foreignObject — the
// authoring guide tells writers to alias overlong labels into the
// surrounding prose anyway.
const COL_MAX_GAP = 164;
const TOP_MARGIN = 24;
const PILL_MARGIN_BOTTOM = 24;
const MESSAGE_GAP = 54;
const BOTTOM_MARGIN = 30;
const SIDE_MARGIN = 24;
// The step numbers' column at the left edge; notes start right of it.
const STEP_COLUMN = 22;
const CHIP_MIN_WIDTH = 40;
const CHIP_MAX_WIDTH = 300;
// Message labels are 12px semibold; participant labels 12.5px.
const CHIP_FONT = 12;
const PILL_FONT = 12.5;
// 6px padding a side plus 8px of safety for the estimate.
const CHIP_PAD_X = 20;
// Same chip-width estimator used inside the renderer (see
// SequenceLabelChip below). Hoisted so the layout stage can reserve
// the right amount of space per column without rendering yet.
const SEQ_STEP = 0.85;
const SEQ_DUR = 0.75;

function estimateChipWidth(label: string): number {
  return Math.ceil(
    Math.min(CHIP_MAX_WIDTH, Math.max(CHIP_MIN_WIDTH, estimateTextWidth(label, CHIP_FONT) + CHIP_PAD_X)),
  );
}

// Filter Message children out of the JSX tree, ignoring whitespace
// and any stray <p>s the MDX renderer might inject.
function readMessages(children: React.ReactNode, idIndex: Map<string, number>): ResolvedMessage[] {
  const out: ResolvedMessage[] = [];
  React.Children.forEach(children, (child) => {
    if (!React.isValidElement(child)) return;
    const marker = (child.type as unknown as { __diagramKind?: symbol }).__diagramKind;
    if (marker !== MESSAGE_MARKER) return;
    const props = child.props as MessageProps;
    const fromIdx = idIndex.get(props.from);
    const toIdx = idIndex.get(props.to);
    if (fromIdx === undefined || toIdx === undefined) return;
    out.push({
      ...props,
      fromIdx,
      toIdx,
    });
  });
  return out;
}

export function Sequence({
  caption,
  participants,
  fit = 'auto',
  oversize = false,
  legend,
  children,
}: SequenceProps) {
  if (participants.length === 0) {
    return (
      <SequenceContainer caption={caption}>
        <p style={{ color: 'var(--color-fd-muted-foreground)', fontSize: 14 }}>
          (Empty Sequence — add at least one participant.)
        </p>
      </SequenceContainer>
    );
  }

  // Resolve pill widths from the label characters.
  const pillWidths = participants.map((p) =>
    Math.min(
      PILL_MAX_WIDTH,
      Math.max(PILL_MIN_WIDTH, Math.ceil(estimateTextWidth(p.label, PILL_FONT) + PILL_PAD_X * 2 + PILL_ICON_SPACE + 6)),
    ),
  );

  const idIndex = new Map(participants.map((p, i) => [p.id, i]));
  const messages = readMessages(children, idIndex);

  // Per-column gaps. Each gap is sized to the widest label that
  // actually spans that column pair — clamped to keep absurdly long
  // labels from ballooning the whole layout. This replaces the old
  // global `colGap = max(MIN, widestPill + 32)`, where one verbose
  // participant label inflated every column. Now a long label only
  // pushes its own columns outward.
  const colGaps: number[] = [];
  for (let i = 0; i < participants.length - 1; i++) {
    // Each column needs room for both pills' overhang past their
    // lifelines and any message label whose chip spans this gap.
    const pillContribution = (pillWidths[i] + pillWidths[i + 1]) / 2 + 14;
    let widestSpanningLabel = 0;
    for (const m of messages) {
      const a = Math.min(m.fromIdx, m.toIdx);
      const b = Math.max(m.fromIdx, m.toIdx);
      // A note's banner spans every column between its endpoints.
      // An arrow's chip floats centered between its endpoints, so
      // it only contributes if the chip would visually overlap this
      // column boundary — but for layout purposes treating it the
      // same way is conservatively correct.
      if (m.label && i >= a && i < b) {
        widestSpanningLabel = Math.max(
          widestSpanningLabel,
          estimateChipWidth(m.label) / Math.max(1, b - a),
        );
      }
    }
    const desired = Math.max(
      COL_MIN_GAP,
      Math.max(pillContribution, widestSpanningLabel + 12),
    );
    colGaps.push(Math.min(COL_MAX_GAP, desired));
  }

  // Cumulative x positions: each lifeline sits at the running sum of
  // the previous column gaps, offset by the leading pill's half
  // width and the side margin.
  const lifelineXs: number[] = [];
  for (let i = 0; i < participants.length; i++) {
    if (i === 0) {
      lifelineXs.push(SIDE_MARGIN + pillWidths[0] / 2);
    } else {
      lifelineXs.push(lifelineXs[i - 1] + colGaps[i - 1]);
    }
  }

  const resolved: ResolvedParticipant[] = participants.map((p, i) => ({
    ...p,
    // Gateway lifelines are always emphasized — same convention as <Flow>.
    emphasis: Boolean(p.emphasis) || p.kind === 'gateway',
    x: lifelineXs[i],
    pillW: pillWidths[i],
    pillH: PILL_HEIGHT,
  }));

  // Total width: last lifeline x + half its pill + side margin.
  // Round up so the natural width is a whole pixel — the build-time
  // width gate, the data-* attrs, and downstream max-width: ${w}px
  // CSS all read better as integers.
  const lastIdx = participants.length - 1;
  const selfMessageRight = messages.reduce((right, message) => {
    if (message.fromIdx !== message.toIdx || !message.label) return right;
    const labelRight = lifelineXs[message.fromIdx] + 34 + estimateChipWidth(message.label) + SIDE_MARGIN;
    return Math.max(right, labelRight);
  }, 0);
  const totalWidth = Math.ceil(
    Math.max(
      lifelineXs[lastIdx] + pillWidths[lastIdx] / 2 + SIDE_MARGIN,
      selfMessageRight,
    ),
  );
  const lifelineTop = TOP_MARGIN + PILL_HEIGHT + PILL_MARGIN_BOTTOM;
  const totalHeight =
    lifelineTop +
    Math.max(40, messages.length * MESSAGE_GAP) +
    BOTTOM_MARGIN;

  const ariaLabel = caption ?? 'Sequence diagram';
  const messageStyle = (m: ResolvedMessage): EdgeStyle =>
    m.emphasis ? 'live' : m.kind === 'return' ? 'dashed' : m.kind === 'async' ? 'dotted' : 'solid';
  const legendItems =
    legend === false
      ? []
      : autoLegend(
          resolved.map((p) => (isDiagramKind(p.kind) ? p.kind : 'generic')),
          messages.filter((m) => !m.note).map(messageStyle),
        );

  // Same three-mode contract as <Flow>. 'native' keeps natural
  // pixels (parent figure scrolls); 'scale'/'auto' use viewBox plus
  // a max-width cap so the SVG shrinks-to-fit but never upscales.
  const sizeStyle: React.CSSProperties =
    fit === 'native'
      ? {
          margin: '0 auto',
          maxWidth: 'none',
          width: totalWidth,
          height: totalHeight,
        }
      : {
          margin: '0 auto',
          width: '100%',
          height: 'auto',
          maxWidth: totalWidth,
        };
  const svgAttrs =
    fit === 'native'
      ? { width: totalWidth, height: totalHeight }
      : ({} as { width?: number; height?: number });

  const seqLoop = Math.max(4, 0.4 + messages.length * SEQ_STEP + 1.4);
  const svg = (
    <svg
      viewBox={`0 0 ${totalWidth} ${totalHeight}`}
      {...svgAttrs}
      style={sizeStyle}
      role="img"
      aria-label={ariaLabel}
      preserveAspectRatio="xMidYMid meet"
      // Hidden inline on phones (global.css, figure[data-mobile=stack])
      // — the timeline list renders the same information stacked
      // vertically. Both renders ship in the same SSR HTML; no JS for
      // the swap, and the expanded view still shows this drawing.
      className="fd-seq-svg"
      data-viz-graph=""
    >
      <g className="viz-zoom-layer">
      {/*
        Animation cadence (gated on the parent figure's
        `data-animate="entered"`, so SSR paints the final state until
        JS hydrates and the diagram scrolls into view):
          1. Pills fade-down in column order:    i  * 50ms
          2. Lifelines scaleY together once pills are settled:
                                                  participants.length * 50 + 80ms
          3. Messages slide-in row-by-row:       lifelinesEnd + i * 90ms
          4. Each message's label fades in 200ms after the message.
      */}
      {/* Lifelines first so messages render on top. All lifelines
          scaleY downward simultaneously once every pill has landed. */}
      {resolved.map((p) => (
        <line
          key={`lifeline-${p.id}`}
          className="fd-seq-lifeline"
          data-lifeline={p.id}
          x1={p.x}
          x2={p.x}
          y1={lifelineTop}
          y2={totalHeight - BOTTOM_MARGIN + 8}
          style={{
            stroke: p.emphasis
              ? 'color-mix(in oklab, var(--diagram-accent-blue) 70%, var(--diagram-canvas))'
              : 'var(--diagram-border-strong)',
            strokeWidth: p.emphasis ? 2 : 1,
            strokeDasharray: p.emphasis ? undefined : '3 5',
            animationDelay: `${participants.length * 50 + 80}ms`,
          }}
        />
      ))}

      {/* Participant pills */}
      {resolved.map((p, i) => (
        <ParticipantPill
          key={`pill-${p.id}`}
          rank={i}
          p={p}
          animationDelay={`${i * 50}ms`}
        />
      ))}

      {/* Step numbers in the left margin match the numbered phone
          timeline, so a reader can say "step 4" in either view. */}
      {messages.map((_, index) => {
        const y = lifelineTop + 28 + index * MESSAGE_GAP;
        return (
          <text
            key={`row-${index}`}
            className="fd-seq-row-guide"
            x={6}
            y={y + 4}
            aria-hidden="true"
            style={{
              fill: 'var(--diagram-row-number)',
              fontFamily: 'var(--font-sans), system-ui, sans-serif',
              fontSize: '11px',
              fontWeight: 600,
              fontVariantNumeric: 'tabular-nums',
            }}
          >
            {index + 1}
          </text>
        );
      })}

      {/* Messages. A dot rides each message in turn, so the loop reads
          as the order of the calls. */}
      {messages.map((m, i) => {
        const y = lifelineTop + 28 + i * MESSAGE_GAP;
        // Messages animate after every lifeline has finished drawing
        // (participants.length * 50 + 80ms breather + 240ms scaleY
        // duration), then stagger one per row at 90ms.
        const messagesStartMs = participants.length * 50 + 80 + 240;
        const messageDelay = `${messagesStartMs + i * 90}ms`;
        const labelDelay = `${messagesStartMs + i * 90 + 200}ms`;
        if (m.note) {
          return (
            <SequenceNote
              key={`m-${i}`}
              attrs={{ 'data-edge': '', 'data-from': m.from, 'data-to': m.to, 'data-rank': i, 'data-label': m.label }}
              y={y}
              x1={Math.min(resolved[m.fromIdx].x, resolved[m.toIdx].x)}
              x2={Math.max(resolved[m.fromIdx].x, resolved[m.toIdx].x)}
              diagramWidth={totalWidth}
              label={m.label ?? ''}
              animationDelay={messageDelay}
              labelAnimationDelay={labelDelay}
            />
          );
        }
        return (
          <SequenceArrow
            key={`m-${i}`}
            packet={{
              begin: 0.4 + i * SEQ_STEP,
              dur: SEQ_DUR,
              loop: seqLoop,
              color: messageStyle(m) === 'dashed' ? 'var(--diagram-edge-strong)' : messageStyle(m) === 'live' ? 'var(--diagram-accent-blue)' : 'var(--diagram-role-runtime)',
            }}
            attrs={{ 'data-edge': '', 'data-from': m.from, 'data-to': m.to, 'data-rank': i, 'data-label': m.label }}
            y={y}
            from={resolved[m.fromIdx]}
            to={resolved[m.toIdx]}
            label={m.label}
            edgeStyle={messageStyle(m)}
            diagramWidth={totalWidth}
            animationDelay={messageDelay}
            labelAnimationDelay={labelDelay}
          />
        );
      })}
      </g>
    </svg>
  );

  return (
    <DiagramLightbox
      caption={caption}
      naturalWidth={totalWidth}
      naturalHeight={totalHeight}
      ariaLabel={ariaLabel}
      oversize={oversize}
      mobile={messages.length > 0 ? 'stack' : 'scale'}
      legend={legendItems.length > 0 ? <DiagramLegend items={legendItems} /> : undefined}
      textAlternative={<SequenceOutline participants={resolved} messages={messages} />}
      mobileFallback={
        <SequenceTimelineList
          participants={resolved}
          messages={messages}
          ariaLabel={ariaLabel}
        />
      }
    >
      {svg}
    </DiagramLightbox>
  );
}

// Mobile-only render: the same sequence rendered as a vertical
// timeline of cards, one per message. Hidden on `sm:` breakpoints
// and above; visible below 640px. Since both renders ship in the
// same SSR HTML, the swap is pure CSS — no JS, no layout shift, no
// hydration cost.
function SequenceTimelineList({
  participants,
  messages,
  ariaLabel,
}: {
  participants: ResolvedParticipant[];
  messages: ResolvedMessage[];
  ariaLabel: string;
}) {
  if (messages.length === 0) {
    return null;
  }
  return (
    <ol
      role="list"
      aria-label={`${ariaLabel} (timeline view)`}
      className="diagram-timeline not-prose"
    >
      {messages.map((m, i) => {
        const from = participants[m.fromIdx];
        const to = participants[m.toIdx];
        const isNote = Boolean(m.note);
        // Always read "from → to"; a reply is marked in words, not by
        // flipping the arrow (which made "Policy ← Gateway" read as
        // the gateway sending to the policy).
        const kindNote = m.kind === 'return' ? 'reply' : m.kind === 'async' ? 'async' : undefined;
        return (
          <li
            key={`tl-${i}`}
            className={`diagram-timeline-row${isNote ? ' is-note' : ''}`}
          >
            <div className="diagram-timeline-meta">
              <span className="diagram-timeline-step tabular-nums">
                {i + 1}
              </span>
              {isNote ? (
                <span className="font-medium text-fd-foreground">
                  Note · {from.label}
                  {from.id !== to.id ? ` → ${to.label}` : ''}
                </span>
              ) : (
                <span className="font-medium text-fd-foreground">
                  {from.label}{' '}
                  <span aria-hidden className="text-fd-muted-foreground">
                    →
                  </span>
                  <span className="sr-only"> to </span>{' '}
                  {to.label}
                  {kindNote && <span className="diagram-timeline-kind">{kindNote}</span>}
                </span>
              )}
            </div>
            {m.label && (
              <p className="diagram-timeline-copy">{m.label}</p>
            )}
          </li>
        );
      })}
    </ol>
  );
}

function SequenceContainer({
  caption,
  children,
}: {
  caption?: string;
  children: React.ReactNode;
}) {
  return (
    <figure className="diagram-figure my-8 not-prose">
      <div className="diagram-canvas overflow-x-auto">
        {children}
      </div>
      {caption && (
        <figcaption className="diagram-caption">
          {caption}
        </figcaption>
      )}
    </figure>
  );
}

function ParticipantPill({
  p,
  rank,
  animationDelay,
}: {
  p: ResolvedParticipant;
  rank: number;
  // Per-participant entrance delay; gated on the parent figure's
  // `data-animate="entered"`, so SSR paints the pill in its final
  // state until JS hydrates and the diagram scrolls into view.
  animationDelay?: string;
}) {
  const kind: DiagramKind = isDiagramKind(p.kind) ? p.kind : 'generic';
  const style = KIND_TO_STYLE[kind];
  const x = p.x - p.pillW / 2;
  const y = TOP_MARGIN;
  return (
    <g
      className="fd-seq-pill"
      data-kind={kind}
      data-node-id={p.id}
      data-title={p.label}
      data-kind-label={style.label}
      data-note={p.note}
      data-rank={rank}
      style={animationDelay ? { animationDelay } : undefined}
    >
      <NodeShape x={x} y={y} width={p.pillW} height={p.pillH} kind={kind} emphasis={p.emphasis} />
      <foreignObject x={x} y={y} width={p.pillW} height={p.pillH}>
        <ForeignDiv
          style={{
            width: '100%',
            height: '100%',
            display: 'flex',
            flexDirection: 'row',
            alignItems: 'center',
            justifyContent: 'center',
            gap: '7px',
            padding: `${style.shape === 'cylinder' ? 9 : 6}px ${PILL_PAD_X}px 6px ${PILL_PAD_X + 2}px`,
            boxSizing: 'border-box',
            fontFamily: 'var(--font-sans), system-ui, sans-serif',
            fontSize: '12.5px',
            fontWeight: p.emphasis ? 650 : 600,
            lineHeight: 1.2,
            color: 'var(--diagram-text)',
            letterSpacing: '-0.01em',
            textAlign: 'left',
          }}
        >
          <span
            aria-hidden
            style={{
              display: 'inline-flex',
              flex: '0 0 auto',
              color: p.emphasis ? 'var(--diagram-accent-blue)' : style.accent,
            }}
          >
            <Glyph name={style.glyph} size={15} strokeWidth={1.9} />
          </span>
          <span
            style={{
              minWidth: 0,
              overflow: 'hidden',
              overflowWrap: 'anywhere',
              display: '-webkit-box',
              WebkitLineClamp: 2,
              WebkitBoxOrient: 'vertical',
            }}
          >
            {p.label}
          </span>
        </ForeignDiv>
      </foreignObject>
    </g>
  );
}

function SequenceArrow({
  y,
  from,
  to,
  label,
  edgeStyle,
  diagramWidth,
  animationDelay,
  labelAnimationDelay,
  attrs,
  packet,
}: {
  attrs?: Record<string, string | number | undefined>;
  packet?: { begin: number; dur: number; loop: number; color: string };
  y: number;
  from: ResolvedParticipant;
  to: ResolvedParticipant;
  label?: string;
  edgeStyle: EdgeStyle;
  // Labels are kept inside [20, diagramWidth - 6] (clear of the step
  // numbers) so a label wider than its arrow never runs off the drawing.
  diagramWidth: number;
  // Row-staggered entrance delay; gated on the parent figure's
  // `data-animate="entered"`. The label fades in 200ms later so it
  // never lands before the line it sits on.
  animationDelay?: string;
  labelAnimationDelay?: string;
}) {
  // Self-message: a small loop on the right side of the lifeline.
  if (from.id === to.id) {
    const cx = from.x;
    const r = 14;
    return (
      <g className="fd-seq-message" {...attrs} style={animationDelay ? { animationDelay } : undefined}>
        <EdgeLine
          className="fd-seq-line"
          points={[
            { x: cx + 4, y },
            { x: cx + r * 1.6, y },
            { x: cx + r * 1.6, y: y + r * 2 },
            { x: cx + 4, y: y + r * 2 },
          ]}
          style={edgeStyle}
          flow={edgeStyle === 'live' && !packet}
          radius={10}
          packet={packet}
        />
        {label && (
          <SequenceLabelChip
            x={cx + r * 2 + 6}
            y={y + r}
            label={label}
            anchor="start"
            diagramWidth={diagramWidth}
            animationDelay={labelAnimationDelay}
          />
        )}
      </g>
    );
  }

  // Pull arrow endpoints in slightly so they don't kiss the lifeline.
  const dir = to.x > from.x ? 1 : -1;
  const x1 = from.x + dir * 5;
  const x2 = to.x - dir * 4;

  return (
    <g className="fd-seq-message" {...attrs} style={animationDelay ? { animationDelay } : undefined}>
      <EdgeLine
        className="fd-seq-line"
        points={[
          { x: x1, y },
          { x: x2, y },
        ]}
        style={edgeStyle}
        flow={edgeStyle === 'live' && !packet}
        packet={packet}
      />
      {label && (
        <SequenceLabelChip
          x={(x1 + x2) / 2}
          y={y - 16}
          label={label}
          anchor="middle"
          emphasis={edgeStyle === 'live'}
          diagramWidth={diagramWidth}
          animationDelay={labelAnimationDelay}
        />
      )}
    </g>
  );
}

function SequenceLabelChip({
  x,
  y,
  label,
  anchor,
  emphasis,
  diagramWidth,
  animationDelay,
}: {
  x: number;
  y: number;
  label: string;
  anchor: 'start' | 'middle' | 'end';
  emphasis?: boolean;
  diagramWidth: number;
  animationDelay?: string;
}) {
  const w = estimateChipWidth(label);
  const h = 22;
  const offsetX = anchor === 'middle' ? -w / 2 : anchor === 'end' ? -w : 0;
  const left = Math.max(20, Math.min(x + offsetX, diagramWidth - 6 - w));
  return (
    <foreignObject
      className="fd-seq-message-label"
      x={left}
      y={y - h / 2}
      width={w}
      height={h}
      style={animationDelay ? { animationDelay } : undefined}
    >
      <ForeignDiv
        style={{
          width: '100%',
          height: '100%',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          padding: '0 6px',
          boxSizing: 'border-box',
          fontFamily: 'var(--font-sans), system-ui, sans-serif',
          fontSize: '12px',
          fontWeight: emphasis ? 640 : 560,
          lineHeight: 1.15,
          color: emphasis ? 'var(--diagram-accent-blue-text)' : 'var(--diagram-edge-label)',
          background: 'var(--diagram-canvas)',
          borderRadius: '2px',
          whiteSpace: 'nowrap',
          overflow: 'hidden',
          textOverflow: 'ellipsis',
        }}
      >
        {label}
      </ForeignDiv>
    </foreignObject>
  );
}

function SequenceNote({
  y,
  x1,
  x2,
  diagramWidth,
  label,
  animationDelay,
  labelAnimationDelay,
  attrs,
}: {
  attrs?: Record<string, string | number | undefined>;
  y: number;
  x1: number;
  x2: number;
  diagramWidth: number;
  label: string;
  animationDelay?: string;
  labelAnimationDelay?: string;
}) {
  const padding = 14;
  // When the note spans a single participant (x1 === x2), give the
  // banner a sensible width based on the label rather than collapsing
  // it to zero.
  const minWidth = Math.max(120, Math.min(280, label.length * 6.6 + padding * 2));
  const naturalWidth = x2 - x1 + padding * 2;
  // Stay inside the canvas and clear of the step numbers on the left.
  const minLeft = STEP_COLUMN;
  const maxRight = diagramWidth - 6;
  const width = Math.min(Math.max(naturalWidth, minWidth), maxRight - minLeft);
  const left = Math.max(minLeft, Math.min((x1 + x2) / 2 - width / 2, maxRight - width));
  const height = 32;
  return (
    <g className="fd-seq-message" {...attrs} style={animationDelay ? { animationDelay } : undefined}>
      <rect
        x={left}
        y={y - height / 2}
        width={width}
        height={height}
        rx={2}
        ry={2}
        style={{
          fill: 'var(--diagram-note-bg)',
          stroke: 'color-mix(in oklab, var(--diagram-accent-amber) 55%, var(--diagram-border))',
          strokeWidth: 1,
        }}
      />
      <rect x={left} y={y - height / 2} width={3} height={height} style={{ fill: 'var(--diagram-accent-amber)' }} />
      <foreignObject
        className="fd-seq-message-label"
        x={left}
        y={y - height / 2}
        width={width}
        height={height}
        style={labelAnimationDelay ? { animationDelay: labelAnimationDelay } : undefined}
      >
        <ForeignDiv
          style={{
            width: '100%',
            height: '100%',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            padding: '0 12px',
            boxSizing: 'border-box',
            fontFamily: 'var(--font-sans), system-ui, sans-serif',
            fontSize: '12px',
            fontWeight: 500,
            color: 'var(--diagram-text)',
            textAlign: 'center',
          }}
        >
          {label}
        </ForeignDiv>
      </foreignObject>
    </g>
  );
}

// The text version of a Sequence: participants with their roles, then the
// numbered messages, collapsed under the caption.
function SequenceOutline({
  participants,
  messages,
}: {
  participants: ResolvedParticipant[];
  messages: ResolvedMessage[];
}) {
  if (messages.length === 0) return null;
  return (
    <details className="diagram-text">
      <summary>Text version of this diagram</summary>
      <p className="diagram-text-zone">Participants</p>
      <ul>
        {participants.map((p) => (
          <li key={p.id}>
            <strong>{p.label}</strong>
            <span className="diagram-text-role"> ({KIND_TO_STYLE[isDiagramKind(p.kind) ? p.kind : 'generic'].label.toLowerCase()})</span>
            {p.note && <span>. {p.note}</span>}
          </li>
        ))}
      </ul>
      <p className="diagram-text-zone">Messages, in order</p>
      <ol>
        {messages.map((m, i) => {
          const from = participants[m.fromIdx];
          const to = participants[m.toIdx];
          if (m.note) {
            return (
              <li key={i}>
                Note{from.id !== to.id ? ` across ${from.label} to ${to.label}` : ` on ${from.label}`}: {m.label}
              </li>
            );
          }
          const kind = m.kind === 'return' ? ' (reply)' : m.kind === 'async' ? ' (async)' : '';
          return (
            <li key={i}>
              {from.label} to {to.label}
              {kind}
              {m.label ? `: ${m.label}` : ''}
            </li>
          );
        })}
      </ol>
    </details>
  );
}
