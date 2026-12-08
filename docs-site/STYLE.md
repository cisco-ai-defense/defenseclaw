# DefenseClaw docs style guide

This is the contract for every page under `docs-site/content/docs/`, whoever
writes it: a maintainer, a contributor or an AI agent. Read it before you write
or review a docs change. `npm run lint:style` enforces the mechanical rules;
the review checklist at the end covers the rest.

The site has one job: help a reader install, run and trust DefenseClaw. Every
sentence, table and picture should serve that job, or come out.

## 1. Truth first

- **The code is the source of truth.** Before you write a claim, read the code
  it describes: flags, keys, defaults, paths, exit codes, error text, event
  names. If the page and the code disagree, fix the page.
- **Describe the released product.** A page on `main` describes the latest
  release. Behavior that only exists on a release branch goes in that branch's
  docs, not on `main`.
- **Never invent a number.** Keep a number only if it is a constant in the code
  (cite the constant in the PR) or a published benchmark result. Never use a
  timing you measured once. If you can't back it, use plain words: "a few
  seconds", "about a minute".
- **Say each fact once.** If another page already explains it, write one
  sentence and link there. Copies drift.
- **State real limits.** A known limit gets one plain sentence saying what does
  not work and what the reader can do. It gets no history, no blame and no
  workaround that weakens security.

## 2. What never goes on a public page

The lint fails the build on most of these.

| Never write | Why |
| --- | --- |
| What was tested, where, or when: "tested on", "verified live", "checked live", "Recorded on", "captured on", "certified", "pending a native run" | Pages state product facts, not our test log. Use a **Preview** label instead (section 3). |
| Internal ids, lane, host or machine names (`GAP-…`, `TST-…`, test VM names) | Readers can't use them, and they leak internal process. |
| Secrets, real IP addresses, account ids, real user names or UPNs | Use `example.com`, `corp.example.com`, `contoso`, `192.0.2.x`, `10.x`, `127.0.0.1`. |
| Marketing words: seamless, powerful, robust, effortless, cutting-edge, world-class, best-in-class, next-generation, state-of-the-art, revolutionary, supercharge, unleash, empower | They say nothing a reader can check. |
| Release history that doesn't change what a reader does today ("before 1.0.4 …", "since 1.0.6 …") | Put it in the changelog. If it still matters, write it as a current fact: "A rollback to 1.0.3 or earlier needs `defenseclaw setup codex` afterwards." |
| Pre-1.0 upgrade paths, retired flags, removed connectors, removed config keys | 1.0 is the baseline. Only the Upgrade page talks about leaving a removed feature. |
| Cisco Secure Client content outside `enterprise/secure-client.mdx` | Secure Client is a Cisco product. The open-source and standalone pages describe only the standalone product. Where a reader truly needs it, one pointer line: "Cisco Secure Client deployments: see [Secure Client](/docs/enterprise/secure-client)." The Hermes prompt-hook section states its narrow fail-closed boundary because the per-user and standalone prompt claim would otherwise cover Secure Client too. |
| Commit trailers or tool footers: "Co-Authored-By", "Generated with …" | Not part of the docs. |
| MDX comments that track work (`needs-live-capture`, `regression-check`, TODO) | Use an issue. |

## 3. Status labels

Four words, one meaning each. Use them the same way in prose, tables and the
support matrix.

| Label | Meaning |
| --- | --- |
| **Supported** | The code allows it and it is part of the release's full test pass. |
| **Preview** | The code allows it, but it isn't fully proven yet. It may change. |
| **Unsupported** | The code refuses it, or it is known not to work. Never write "not certified". |
| **Not offered** | This edition doesn't include the feature. |

How to write Preview:

- After a heading or a list or table item name: `### Okta sign-in (Preview)`.
- At the top of a Preview section: one sentence, starting with `**Preview.**`,
  that says what is not settled.
- Never explain why something is Preview in terms of testing.

Support-matrix cells come from `data/support-matrix.ts`. Never edit a status
in MDX by hand (see `README.md`, "Support matrix data").

## 4. Voice

- Plain words and short sentences. Most sentences under 25 words.
- Talk to the reader ("you"), in the present tense, with active verbs:
  "Run `defenseclaw doctor`", not "`defenseclaw doctor` should be run".
- Lead with what the reader does. Background and edge cases come after the
  main path.
- Name things the way the product does: the CLI command, the config key, the
  TUI label. Put commands, keys, paths and values in backticks.
- No filler ("simply", "just", "easily", "note that", "it is important to").
- No hype and no fear. State what DefenseClaw does and doesn't do.
- One term per idea. Don't rotate synonyms for variety.

## 5. Page shapes

**No walls of text.** A paragraph has at most 3 to 4 short sentences. If it
runs longer, split it or turn it into a list or a table.

| Content | Use |
| --- | --- |
| Steps | A numbered list, or `<Steps>` with a `### Title` in each `<Step>` |
| Options, per-OS or per-connector facts, flags, exit codes, limits | A table |
| Conditions or cases | Bullets, one fact each |
| Per-OS variants of the same task | `<Tabs items={[...]}>` |
| Troubleshooting and rare cases | `<Accordions>`, one `<Accordion title="Symptom">` each, with a **Fix.** and a **Check.** line; rare cases last |
| The one thing a reader must not miss | One `<Callout>` (`info` or `warn`), at most one per section |

Templates:

- **Task page:** what it is (1 to 2 sentences), before you start, steps, check
  that it worked, undo, limits, next.
- **Concept page:** the problem, how DefenseClaw handles it (one picture if it
  helps), what you control, limits, where to go next.
- **Reference page:** complete, mostly tables, no tutorial text. Link to the
  task page for how-to.

Every page has a `title` and a one-sentence `description` in its frontmatter,
and a `meta.json` entry. The description is also the search snippet, the meta
description and the `llms.txt` summary, so write a one-sentence `description`
of 160 characters or fewer that leads with what the reader can do. Keep heading
text stable: other pages link to its
anchor. If you rename a heading, fix the inbound links or add a redirect in
`lib/redirects.ts`.

## 6. Diagrams, charts and visuals

A picture is part of the text. It goes through the same truth and review rules,
and it has to earn its place.

Before you add, keep or change a visual, answer these. If any answer is no,
fix the visual or remove it.

1. **Does it answer a question this page's reader has?** Name the question,
   for example "where does my prompt go?" A visual that repeats the paragraph
   next to it, or a similar diagram nearby, comes out.
2. **Is every box, arrow, label and number true to the code?** Leave a detail
   out rather than draw it wrong. Don't add boxes for balance.
3. **Is it the right kind?** Flow for a path a request takes, sequence for who
   calls whom in order, layers for architecture, a timeline for events over
   time, a state machine for modes, a chart only for real data.
4. **Does it read in order?** It follows the story of the page, top to bottom
   or left to right, and has one idea. Past about 10 nodes, split it.
5. **Does it work for every reader?** Light and dark mode, a 390 px phone and a
   1440 px desktop, keyboard focus, reduced motion (no animation), and a text
   outline or caption that says the same thing as the picture.

Then follow the build rules:

- Diagrams use `<Flow>` and `<Sequence>`. Follow
  [`components/diagram/AUTHORING.md`](components/diagram/AUTHORING.md).
- Charts and interactive visuals use the shared tokens, shapes, colors per role
  and motion timing from [`DESIGN.md`](DESIGN.md). Don't hard-code colors or
  fonts.
- Animation explains movement (a request along a path). It never decorates, and
  it stops for readers who turn motion off.
- Charts show only published data, labelled with the build they came from.
  Benchmark numbers appear only on the benchmarks page and the landing page.
  Both read the same data file, and each landing-page number names its setup
  and build and links to the benchmarks page.
- A change to layout, components, diagrams or the landing page needs a rendered
  preview that a maintainer opens before it merges. Text-only changes don't.

## 7. Making a change

1. Read the page, the pages that link to it, and the code it describes.
2. Write the change. Remove dead or stale text you come across on the page and
   say why in the commit message.
3. Run the gates from `docs-site/`:

   ```bash
   npm run lint:style
   npm run validate-links
   npm run validate-snippets
   npm run test:docs-claims
   npm run build
   ```

4. If a docs test pins a phrase you changed on purpose, update the test in the
   same change and say why. Don't keep a wrong sentence to keep a test green.
5. Fill in the review checklist below in the PR.

## 8. Review checklist (paste into the PR)

```markdown
- [ ] Every changed claim checked against the code (files named in the PR)
- [ ] No test talk, internal ids, hosts, secrets or real addresses
- [ ] Status words follow the four labels; Preview written the standard way
- [ ] No number without a code constant or published result behind it
- [ ] Each fact said once; links instead of copies
- [ ] Paragraphs of 4 sentences or fewer; tables, steps and accordions where they fit
- [ ] Every visual answers a reader question, is true to the code, and was checked rendered (light, dark, phone, keyboard, reduced motion)
- [ ] Stale or retired text on touched pages removed
- [ ] `npm run lint:style`, `validate-links`, `validate-snippets` and `build` pass
```

## 9. Keeping this guide alive

- When a reviewer catches the same problem twice, add it here, and add a lint
  rule if a pattern can catch it without false hits.
- A lint rule that fires on correct product text gets fixed or narrowed, never
  bypassed with a blanket exception. A page that must break a rule, such as the
  Upgrade page naming a removed connector, is listed by name in the rule's
  allowlist in `scripts/lint-docs-style.ts`, with the reason.
