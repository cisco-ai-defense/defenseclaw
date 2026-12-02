// The scene language (DESIGN.md section 9): a diagram drawn as places,
// glyph-led nodes and curved paths, with the data that moves along them.
// A scene is plain data, laid out by hand for its page, once landscape
// for the article column and once portrait for phones.
import type { GlyphName, VisualRole, ZoneTone } from '../visual/tokens';

export type ScenePoint = readonly [number, number];

// place: a soft area the reader is "in" (your computer, the cluster).
// boundary: a dashed line drawn around something it protects (loopback).
// beyond: what lies past an edge of the drawing (the network, a cloud).
export type RegionKind = 'place' | 'boundary' | 'beyond';

export interface SceneRegion {
  id: string;
  x: number;
  y: number;
  w: number;
  h: number;
  kind?: RegionKind;
  // Corner radius; half the height or more draws a capsule or a circle.
  r?: number;
  label: string;
  sublabel?: string;
  glyph?: GlyphName;
  // A trust tone colors the label and border; default neutral.
  tone?: ZoneTone | 'accent';
  // Where the label sits: inside the top left corner (default), centered
  // on the top edge, or centered on the bottom edge.
  labelAt?: 'corner' | 'top' | 'bottom';
}

// badge: a rounded glyph tile with its label. hub: the larger round node a
// scene is built around (the gateway). store: a drum (a database). file: a
// page with a folded corner (a config file). person: a round tile.
// endpoint: a small round tile with a dotted ring, for a destination
// outside the drawing's place.
// gate: a diamond, for a check that decides.
export type NodeForm = 'badge' | 'hub' | 'store' | 'file' | 'person' | 'endpoint' | 'gate';

export interface SceneNode {
  id: string;
  // Center of the node's mark.
  x: number;
  y: number;
  role: VisualRole;
  form?: NodeForm;
  glyph?: GlyphName;
  title: string;
  // Muted lines under the title, separated by \n.
  detail?: string;
  // Title in the code face (file names, commands).
  mono?: boolean;
  labelAt?: 'right' | 'left' | 'below' | 'above';
  // The tile's width (badge, person, endpoint) or the hub's diameter.
  size?: number;
  // A one-line role note for the tooltip and the text version.
  note?: string;
  // Draw the mark only; the title stays for the tooltip and the text
  // version (a node labelled by a SceneText nearby).
  hideLabel?: boolean;
  // Connector marks (data/connector-icons.ts ids) in a row under the label.
  brands?: string[];
  // Outcome chips in a row under the label (an icon and the word).
  outcomes?: { word: string; tone: 'allow' | 'alert' | 'ask' | 'block' }[];
  // Wrap the chips after this many (a narrow composition).
  outcomesPerRow?: number;
  // Paint the mark in an outcome color instead of the role's.
  tone?: 'allow' | 'alert' | 'ask' | 'block';
}

// call: a request or a write. reply: a verdict, an event, an export.
// setup: set up once, or only when a feature is on. live: the path this
// scene is about. block: refused here.
export type PathStyle = 'call' | 'reply' | 'setup' | 'live' | 'block';

export interface ScenePath {
  id: string;
  from?: string;
  to?: string;
  // From the edge of one mark to the edge of the next, in data direction.
  points: ScenePoint[];
  // bumpX and bumpY leave and arrive level (horizontal or vertical);
  // natural passes through every point.
  curve?: 'bumpX' | 'bumpY' | 'natural' | 'linear';
  style?: PathStyle;
  label?: string;
  labelAt?: ScenePoint;
  labelAnchor?: 'start' | 'middle' | 'end';
  // Draw the arrowhead (default true).
  arrow?: boolean;
}

export type PacketTone = VisualRole | 'allow' | 'alert' | 'block' | 'accent';

export interface ScenePacket {
  // The path it travels (a ScenePath id), forwards or back. Without a
  // path the packet is a callout: it appears at `at` for `dur` seconds.
  path?: string;
  at?: ScenePoint;
  reverse?: boolean;
  // Seconds into the loop when it sets off, and how long it travels.
  start: number;
  dur?: number;
  // Seconds it stays at the end of the path before it fades.
  hold?: number;
  // chip: a labelled payload. verdict: an outcome word with its icon.
  // token: the outcome icon alone, small enough to travel a short path.
  // dot: a small request, record or event.
  kind?: 'chip' | 'verdict' | 'token' | 'dot';
  tone?: PacketTone;
  text?: string;
  mono?: boolean;
  // The part of the path it travels, as fractions (default: clear of both
  // ends). Two packets with spans that meet show a swap on the way.
  span?: [number, number];
  // Where the packet is drawn when nothing moves (reduced motion, print).
  // Leave it out for packets the still drawing does not need.
  rest?: ScenePoint;
}

// A node's ring lights when a packet reaches it.
export interface ScenePulse {
  node: string;
  at: number;
  tone?: PacketTone;
}

export interface SceneText {
  x: number;
  y: number;
  text: string;
  anchor?: 'start' | 'middle' | 'end';
  tone?: 'muted' | 'text' | 'accent';
  size?: number;
}

export interface SceneLayout {
  width: number;
  height: number;
  regions?: SceneRegion[];
  nodes: SceneNode[];
  paths: ScenePath[];
  packets?: ScenePacket[];
  pulses?: ScenePulse[];
  texts?: SceneText[];
  // Node ids in reading order for the text version.
  order?: string[];
}

// One beat of the story the packets tell. The control bar lists the
// steps; selecting one stops the scene on it.
export interface SceneStep {
  // Seconds into the loop when the step begins.
  at: number;
  title: string;
  detail: string;
  // The moment to stop on when a reader selects the step (default at + 1).
  frame?: number;
}
