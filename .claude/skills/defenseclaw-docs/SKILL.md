---
name: defenseclaw-docs
description: Use for any change to the DefenseClaw docs site (docs-site/content/docs, its components, diagrams, charts and landing page) and for reviewing a docs PR. It gives the workflow that keeps public pages true to the code and consistent over time - read the code first, write to docs-site/STYLE.md, check every visual earns its place, preview visual changes, run the style lint and the docs gates - plus the mistakes this site has already made. Product code changes that also touch docs start with defenseclaw-develop and use this skill for the page work.
---

# DefenseClaw docs

The docs site is public and it is the canonical operator manual. Every page
must stay true to the code, readable and consistent, however many people and
agents edit it. The rules live in `docs-site/STYLE.md`. This skill is the
workflow around them. If the skill and STYLE.md disagree, STYLE.md wins; fix
the skill.

## Workflow for a page change

1. **Read before you write.** Read the page, the pages that link to it, and the
   code it describes: CLI options in `cli/defenseclaw`, Go flags and defaults
   in `internal/` and `cmd/`, config keys, exit codes, error text. Note the
   file for every claim you change; the PR names them.
2. **Pick the branch.** Text true for the latest release goes to `main`. Text
   about behavior that only exists on a release branch goes to that branch.
   Split hunk by hunk when one page has both.
3. **Write to STYLE.md.** Plain words, short sentences, tables and steps over
   prose, one fact once, the four status labels, no test talk, no internal ids.
4. **Remove what is stale** on the page as you go: retired features, old
   flags, removed connectors, history that no longer changes what a reader
   does. Say why in the commit message.
5. **Check every visual** with the five questions in STYLE.md section 6. Keep a
   short note per visual in the PR: kept, rewritten or removed, and why. Never
   convert or restyle diagrams in bulk without opening each one.
6. **Preview visual changes.** Layout, components, diagrams, charts and the
   landing page need a rendered preview (`npm run build` and serve `out/`) that
   a maintainer opens and approves before merge. Check light and dark, 390 px
   and 1440 px, keyboard and reduced motion.
7. **Run the gates** from `docs-site/`: `npm run test:docs-style`,
   `npm run validate-links`, `npm run validate-snippets`,
   `npm run test:docs-claims`, `npm run test:docs-py`, `npm run build`. Pages
   are also read by tests outside docs-site: run the cli tests that read docs
   (`grep -l docs-site cli/tests/test_*.py`) and every Go package whose tests
   read pages (`grep -rlE 'docs-site|\.mdx' --include='*_test.go' internal cmd`),
   on Linux and, for Windows-only tests, Windows. A docs test that pins a
   phrase you changed on purpose gets updated in the same change, with the
   reason.
8. **Paste the review checklist** from STYLE.md section 8 into the PR and tick
   it.

## Reviewing a docs PR

- Sample the changed claims and check each one against the code. One wrong
  claim means the author checks them all.
- Read the rendered page, not only the diff. Walls of text, broken tables,
  duplicate diagrams and missing Preview labels show only there.
- For each new or changed visual, ask the STYLE.md section 6 questions. "Looks
  nice" is not a reason to keep it.

## Mistakes this site has already made

| Mistake | Rule now |
| --- | --- |
| Test-log text on public pages ("Recorded on", "checked live", "certified", test hosts) | Product facts only; Preview label instead. Lint rule `test-talk`, `internal-id`. |
| Cisco Secure Client notes spread across open-source pages | Secure Client lives on `enterprise/secure-client.mdx` only. Lint rule `secure-client`. |
| Measured timings and burst numbers presented as facts | Only constants in the code or published benchmark results; benchmark numbers only on the benchmarks and landing pages. |
| Mode names that don't exist ("managed-strict") | Use the names the code uses. Lint rule `retired-mode`. |
| Support-matrix statuses edited by hand in MDX | Statuses come from `docs-site/data/support-matrix.ts` (see `docs-site/README.md`). |
| Version-tagged headings and "before 1.0.x" stories | Current facts only; history goes to `CHANGELOG.md`. |
| Walls of text on enterprise and reference pages | Paragraphs of 4 sentences or fewer; tables, steps, accordions. |
| Diagrams that repeat the paragraph, or show boxes the code doesn't have | Each visual answers a reader question and is true to the code, or it comes out. |
| The same fact on three pages, each slightly different | Say it once and link. |
| A docs rewrite passed the docs-site gates but broke Go and cli tests that read the pages | Run the cli and Go docs-reading tests too (workflow step 7). |

## Keeping the rules alive

When a review catches the same problem twice, add it to STYLE.md and, if a
pattern can catch it without false hits, to `docs-site/scripts/lint-docs-style.ts`
with a unit case in `docs-site/scripts/test-docs-style.ts`. Add a row to the
table above.
