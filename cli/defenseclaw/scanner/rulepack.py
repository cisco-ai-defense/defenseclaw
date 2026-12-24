# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

"""Rule-pack overlay scanner — honors the configured ``guardrail.rule_pack`` at scan time.

**Finding R4.** The Go gateway loads a rule pack (``guardrail.rule_pack``, or a
``custom_packs`` entry; ``internal/guardrail/rulepack.go::LoadRulePack``) and
applies its regex rules to LLM traffic at runtime. The install-time Python
scanners (skill / mcp / plugin) historically ignored that pack, so a custom or
``strict`` rule pack never influenced what ``defenseclaw skill|mcp|plugin scan``
flagged. This module closes that gap: when an operator has configured a rule
pack, the SAME pack's detection rules are applied to the artifact text the
scanners inspect, so scan-time triage lines up with what the gateway would
catch on traffic. The gateway's install watcher applies the same pack to a
skill with ``internal/guardrail/artifact_scan.go``; keep the two selections in
step (GAP-0065).

Faithful-but-bounded scope choices (documented for the integrator who sequences
this against the scanner-flip — see session notes):

* We honor the **configured** ``effective_rule_pack_dir(connector)`` and the
  ``guardrail.rules`` layers of its scope (``protections``, ``enable``,
  ``disable`` and ``severity_overrides``, applied as the gateway composes them;
  ``suppressions`` and ``sensitive_tools`` describe traffic). When there is
  neither (the built-in default, ``""``) the MCP and plugin scans add NO
  overlay, so their default-install results are unchanged. A skill scan acts
  on the default pack instead (``default_pack=True``), because the gateway's
  install watcher scans every skill with the pack its scope resolves to, the
  default one included: both give one verdict (GAP-0164).
* We apply ``rules/*.yaml`` (precise, severity-carrying regex rules) plus the
  regex pattern families in ``rules/local-patterns.yaml``
  (``injection_regexes``, ``pii_data_regexes``). The raw substring phrase lists
  (``injection`` / ``pii_requests`` / ``secrets`` / ``exfiltration``) are
  intentionally skipped: they are high-false-positive on static prose / source,
  and the precise ``rules/*.yaml`` already cover secrets / commands / paths.
  Flipping this on is a one-line change if a 1:1 traffic match is later wanted.
* ``suppressions.yaml`` / ``sensitive-tools.yaml`` / ``judge/*.yaml`` are
  traffic- and LLM-oriented and are not applied to static artifacts here.
* ``steering.yaml`` is read into :attr:`RulePack.steering` as the gateway keeps
  it; steering never changes a finding.
* The data-loss/PII record rules (the ``enterprise-data`` category and the
  ``pii_data_regexes`` family) are skipped too: they find personal data in
  traffic, and on source code they match field names and example numbers in
  help text (GAP-2168).

The overlay is wired into the scan commands via :func:`maybe_wrap`, which wraps
the underlying scanner so every ``scan()`` call site picks up the overlay with
no per-call-site edits. When no rule pack is configured ``maybe_wrap`` returns
the inner scanner untouched, so the common path has zero behavior change.
"""

from __future__ import annotations

import bisect
import logging
import math
import os
import re
import time
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, TypeAlias

import yaml

from defenseclaw.models import Finding
from defenseclaw.scanner.plugin_scanner.helpers import PySource, python_source
from defenseclaw.scanner.plugin_scanner.self_identity import is_first_party_self_target

try:  # Python 3.11+
    from re import _parser as _sre_parse
except ImportError:  # pragma: no cover - Python 3.10
    import sre_parse as _sre_parse

_log = logging.getLogger(__name__)

# Bounds for the on-disk walk so a pathological target (huge monorepo, vendored
# deps) can't turn a scan into a filesystem crawl. These are deliberately
# generous — the goal is a safety valve, not a tuned limit.
_MAX_FILE_BYTES = 512 * 1024
_MAX_FILES = 2000
_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache"}
# Extensions we never read as text (binaries / archives / media). Anything not
# listed is attempted as UTF-8 and skipped if it fails to decode.
_BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz",
    ".tar", ".tgz", ".bz2", ".xz", ".7z", ".so", ".dylib", ".dll", ".bin",
    ".wasm", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mov", ".mp3", ".wav",
    ".jar", ".class", ".pyc", ".o", ".a",
}

# Local-patterns regex families we apply, with the severity / id / tag the
# overlay finding carries. Substring families are intentionally omitted (see
# module docstring).
_REGEX_FAMILIES = {
    "injection_regexes": ("HIGH", "RP-INJECTION", "Prompt-injection pattern", "prompt-injection"),
}
# Rule categories that describe data in traffic, not artifact code (GAP-2168).
_TRAFFIC_DATA_CATEGORIES = frozenset({"enterprise-data"})
_GO_UNICODE_SCALAR_ESCAPE = re.compile(
    r"(?P<slashes>\\+)x\{(?P<codepoint>[0-9A-Fa-f]{1,6})\}"
)
_GO_POSIX_CLASS = re.compile(r"\[:(?P<negated>\^?)(?P<name>[a-z]+):\]")
# Go regexp/syntax's POSIX classes are ASCII, including [:word:] and [:space:].
_POSIX_ASCII_CLASSES = {
    "alnum": "A-Za-z0-9", "alpha": "A-Za-z", "ascii": r"\x00-\x7f",
    "blank": r"\t ", "cntrl": r"\x00-\x1f\x7f", "digit": "0-9",
    "graph": r"\x21-\x7e", "lower": "a-z", "print": r"\x20-\x7e",
    "punct": r"\x21-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e",
    "space": r"\x09-\x0d ", "upper": "A-Z", "word": "A-Za-z0-9_",
    "xdigit": "A-Fa-f0-9",
}

# A literal prefilter (GAP-2070): every match of a rule must contain certain
# ASCII literals, e.g. ``ignore`` and one of ``previous|prior``. A node is a
# lower-case literal or an ("and"|"or", [nodes]) tuple. Checking it with
# ``in`` on the folded text is far cheaper than a full ``re.search``, and a
# rule whose literals are absent cannot match, so results are unchanged.
_Required: TypeAlias = "str | tuple[str, list]"
_REPEATS = {"MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"}
# The only non-ASCII characters that ``re.IGNORECASE`` matches to an ASCII
# letter. Folding them first keeps the prefilter exact for (?i) rules.
_ASCII_CASE_FOLD = {0x130: "i", 0x131: "i", 0x17F: "s", 0x212A: "k"}

# Windowed search (GAP-2070): in a file over _WINDOW_MIN_TEXT characters a
# rule is searched only in the lines around its anchor literals (every match
# contains one), and only in windows that hold all of the rule's required
# literals. Python's re otherwise walks every position of a 400 KB adapter
# for each prose rule. A window is _WINDOW_SLACK characters on each side of
# the anchor, widened to whole lines, plus the rule's reach (the most lines a
# match can cross, :func:`_line_reach`) and one more line on each side; blank
# lines do not count. Small files and rules without a usable anchor or with
# an unbounded reach get a plain search.
_WINDOW_MIN_TEXT = 4096
_WINDOW_SLACK = 512
_ANCHOR_MIN_LEN = 3
# A rule whose matches may cross more lines than this gets a plain search.
_WINDOW_MAX_REACH = 32
# A rule whose anchors hit more often than this gets a plain search: the
# windows would cover most of the text anyway.
_WINDOW_MAX_HITS = 4096
_NEWLINE = re.compile("\n")
# The first non-blank character of each line that has one.
_NON_BLANK_LINE = re.compile(r"^[^\S\n]*\S", re.MULTILINE)
_MAXREPEAT = _sre_parse.MAXREPEAT
# Categories that cannot match a newline; any other may.
_NO_NEWLINE_CATEGORIES = {
    "CATEGORY_DIGIT", "CATEGORY_WORD", "CATEGORY_NOT_SPACE", "CATEGORY_NOT_LINEBREAK",
    "CATEGORY_UNI_DIGIT", "CATEGORY_UNI_WORD", "CATEGORY_UNI_NOT_SPACE", "CATEGORY_UNI_NOT_LINEBREAK",
}
_SPACE_CATEGORIES = {"CATEGORY_SPACE", "CATEGORY_UNI_SPACE"}

# The C loader parses the default pack several times faster than the pure
# Python one (GAP-2070); same safe semantics.
_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


@dataclass
class _CompiledRule:
    rule_id: str
    pattern: re.Pattern[str]
    title: str
    severity: str
    confidence: float
    tags: list[str]
    category: str
    # Literals every match contains (None: no prefilter).
    required: _Required | None = None
    # Literals one of which every match contains (None: plain search).
    anchors: list[str] | None = None
    # Most non-blank lines a match can cross (:func:`_line_reach`), for the
    # size of a search window.
    reach: int = 0
    # Rules whose expression is a write/append/delete of a path. On Python
    # source a hit counts only when the matched value reaches a write call:
    # a file name in a data list or a message is not an access (GAP-2069,
    # GAP-2124).
    path_write: bool = False


@dataclass(frozen=True)
class SteeringEntry:
    """Mirrors ``guardrail.SteeringEntry``."""

    id: str
    instead: str
    finding_pattern: str = ""
    why: str = ""
    note: str = ""
    preventive: bool = False


@dataclass(frozen=True)
class SourceSteering:
    """Mirrors ``guardrail.SourceSteering``."""

    source: str
    why: str
    instead: str
    task_continues: bool = True


@dataclass
class PackSteering:
    """A pack's ``steering.yaml`` as the gateway keeps it. ``invalid`` lists
    what it leaves out, worded as ``guardrail.SteeringIssue`` is.
    ``unchecked`` names the gateway's checks this reading did not make on
    what it kept (STEERING_UNCHECKED), "" when it kept nothing: a display
    states it rather than call the steering valid."""

    entries: list[SteeringEntry] = field(default_factory=list)
    sources: list[SourceSteering] = field(default_factory=list)
    invalid: list[str] = field(default_factory=list)
    unchecked: str = ""


@dataclass
class RulePack:
    """A compiled rule pack ready to match against artifact text."""

    source_dir: str
    rules: list[_CompiledRule] = field(default_factory=list)
    # None when the pack has no steering.yaml: the built-in text applies.
    steering: PackSteering | None = None

    def is_empty(self) -> bool:
        return not self.rules

    def scan_text(self, text: str, *, location: str = "", python: bool = False) -> list[Finding]:
        """Return one finding per matching rule (first hit), with line number.

        Python source is matched raw, comments and docstrings included, as
        the gateway's install watcher matches it, so ``skill scan`` and
        install admission report the same hits (GAP-0488). With *python*
        set, only a ``path_write`` rule reads the source with comments and
        docstrings blanked: its matched value must reach a write call
        (GAP-2069, GAP-2124), which the watcher checks too. The view is
        built only when such a rule hits.
        """
        if not text:
            return []
        doc = _is_doc(location)
        folded = _fold(text)
        py: PySource | None | bool = False  # False: not built yet
        code = text
        lines = _LineIndex(text)
        findings: list[Finding] = []
        for rule in self.rules:
            if rule.required is not None and not _holds(rule.required, folded):
                continue
            # A path-write rule in documentation is a mention of the file, not
            # an access (internal/guardrail scanArtifactText, GAP-0364).
            if doc and rule.path_write:
                continue
            source = text
            if rule.category == _COMMAND_CATEGORY:
                # Search each line directly: ^ and $ must apply to each
                # command line, as in the Go install watcher (GAP-0641).
                match_start = _first_line_match(rule.pattern, text)
            else:
                m = _search(rule, text, folded, lines)
                match_start = m.start() if m is not None else None
            if match_start is not None and python and rule.path_write:
                if py is False:
                    py = python_source(text)
                    code = text if py is None else "\n".join(py.code)
                if py is not None:
                    source = code
                    m = next(
                        (
                            hit
                            for hit in rule.pattern.finditer(source)
                            if py.path_written(source.count("\n", 0, hit.start()))
                        ),
                        None,
                    )
                    match_start = m.start() if m is not None else None
            if match_start is None:
                continue
            line_no = source.count("\n", 0, match_start) + 1
            loc = f"{location}:{line_no}" if location else ""
            findings.append(
                Finding(
                    id=rule.rule_id,
                    severity=rule.severity,
                    title=rule.title,
                    description=(
                        f"Matched guardrail rule-pack rule {rule.rule_id} "
                        f"(category={rule.category}, confidence={rule.confidence:g}). "
                        f"Source pack: {self.source_dir}"
                    ),
                    location=loc,
                    scanner="rule-pack",
                    tags=list(rule.tags),
                    rule_id=rule.rule_id,
                    line_number=line_no,
                )
            )
        return findings

    def scan_path(self, path: str) -> list[Finding]:
        """Walk *path* (file or dir) and apply :meth:`scan_text` to text files."""
        findings: list[Finding] = []
        if os.path.islink(path):
            # A linked file is skipped; a skill folder given as a link is
            # scanned as the folder it names (GAP-0891). Links inside it
            # stay skipped below.
            if not os.path.isdir(path):
                return findings
            path = os.path.realpath(path)
        if os.path.isfile(path):
            text = _read_text(path)
            if text is not None:
                findings.extend(
                    self.scan_text(text, location=os.path.basename(path), python=_is_python(path))
                )
            return findings

        if not os.path.isdir(path):
            return findings

        seen = 0
        for root, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
            for fname in files:
                if seen >= _MAX_FILES:
                    _log.debug("rule-pack overlay hit file cap (%d) under %s", _MAX_FILES, path)
                    return findings
                full = os.path.join(root, fname)
                if os.path.islink(full):
                    continue
                text = _read_text(full)
                if text is None:
                    continue
                seen += 1
                rel = os.path.relpath(full, path)
                findings.extend(self.scan_text(text, location=rel, python=_is_python(fname)))
        return findings


RulePackOverlayCache: TypeAlias = dict[str, RulePack]


# The command-line rules' category (rules/commands.yaml).
_COMMAND_CATEGORY = "command"
_DOC_EXTS = frozenset({".md", ".mdx", ".markdown", ".txt", ".rst"})


def _is_doc(location: str) -> bool:
    """A documentation file other than the skill's own SKILL.md."""
    path = location.rsplit(":", 1)[0] if location.count(":") and location.rsplit(":", 1)[1].isdigit() else location
    if os.path.splitext(path)[1].lower() not in _DOC_EXTS:
        return False
    return path.replace("\\", "/").lower() != "skill.md"


def _first_line_match(pattern: re.Pattern[str], text: str) -> int | None:
    """Return the offset of the first match within one line of *text*."""
    start = 0
    while start <= len(text):
        end = text.find("\n", start)
        stop = len(text) if end < 0 else end
        m = pattern.search(text[start:stop])
        if m is not None:
            return start + m.start()
        if end < 0:
            return None
        start = end + 1
    return None


def _is_python(path: str) -> bool:
    return path.casefold().endswith(".py")


def _fold(text: str) -> str:
    """Lower-case *text* so ASCII literals match it as ``re.IGNORECASE`` does."""
    if text.isascii() or not any(chr(c) in text for c in _ASCII_CASE_FOLD):
        return text.lower()
    return text.translate(_ASCII_CASE_FOLD).lower()


def _holds(node: _Required, folded: str) -> bool:
    if isinstance(node, str):
        return node in folded
    op, kids = node
    # Plain loops: this runs per rule and file, and generator overhead
    # showed up in the GAP-2070 profile.
    want = op != "and"
    for k in kids:
        if (k in folded if isinstance(k, str) else _holds(k, folded)) is want:
            return want
    return not want


def _search(
    rule: _CompiledRule, text: str, folded: str, lines: _LineIndex | None = None
) -> re.Match[str] | None:
    """``rule.pattern.search(text)``, limited to anchor windows in big files.

    *lines* is the line index of *text*, shared by the rules of one scan.
    """
    if rule.anchors is None or len(text) < _WINDOW_MIN_TEXT or len(folded) != len(text):
        return rule.pattern.search(text)
    spans: list[tuple[int, int]] = []
    for lit in rule.anchors:
        i = folded.find(lit)
        while i >= 0:
            if len(spans) >= _WINDOW_MAX_HITS:
                return rule.pattern.search(text)
            spans.append((i, i + len(lit)))
            i = folded.find(lit, i + 1)
    if not spans:
        return None
    if lines is None or lines.text is not text:
        lines = _LineIndex(text)
    spans.sort()
    windows: list[list[int]] = []
    for lo, hi in spans:
        # Whole lines, the lines a match can cross and one more line on each
        # side, so a match that spans a long line and the next one (a CSV
        # header and a row) fits.
        lo = lines.back(max(lo - _WINDOW_SLACK, 0), rule.reach + 1)
        hi = lines.forward(min(hi + _WINDOW_SLACK, len(text)), rule.reach + 1)
        if windows and lo <= windows[-1][1]:
            windows[-1][1] = max(windows[-1][1], hi)
        else:
            windows.append([lo, hi])
    for lo, hi in windows:
        if rule.required is not None and not _holds(rule.required, folded[lo:hi]):
            continue
        m = rule.pattern.search(text, lo, hi)
        if m is not None:
            return m
    return None


class _LineIndex:
    """The newline and non-blank line offsets of a text, built on first use.

    A window then grows by bisection, whatever lies between: walking line by
    line rescanned a long run of blank lines (or a long line) for every
    anchor hit, so the cost grew with hits times lines.
    """

    __slots__ = ("text", "_newlines", "_non_blank")

    def __init__(self, text: str) -> None:
        self.text = text
        self._newlines: list[int] | None = None
        self._non_blank: list[int] = []

    def _index(self) -> list[int]:
        if self._newlines is None:
            self._newlines = [m.start() for m in _NEWLINE.finditer(self.text)]
            self._non_blank = [m.start() for m in _NON_BLANK_LINE.finditer(self.text)]
        return self._newlines

    def _line_start(self, pos: int) -> int:
        newlines = self._index()
        k = bisect.bisect_left(newlines, pos)
        return newlines[k - 1] + 1 if k else 0

    def _line_end(self, pos: int) -> int:
        """The offset of the newline that ends the line at *pos*, or -1."""
        newlines = self._index()
        k = bisect.bisect_left(newlines, pos)
        return newlines[k] if k < len(newlines) else -1

    def back(self, pos: int, lines: int) -> int:
        """The start of the line *lines* non-blank lines before the one at *pos*."""
        start = self._line_start(pos)
        if lines <= 0 or start == 0:
            return start
        before = bisect.bisect_left(self._non_blank, start)
        return self._non_blank[before - lines] if before >= lines else 0

    def forward(self, pos: int, lines: int) -> int:
        """The end of the line *lines* non-blank lines after the one at *pos*."""
        end = self._line_end(pos)
        if end < 0:
            return len(self.text)
        if lines <= 0:
            return end
        k = bisect.bisect_right(self._non_blank, end) + lines - 1
        if k >= len(self._non_blank):
            return len(self.text)
        stop = self._line_end(self._non_blank[k])
        return len(self.text) if stop < 0 else stop


def _prefilter(pattern: re.Pattern[str]) -> tuple[_Required | None, list[str] | None, int]:
    """The required literals, anchors and reach of *pattern* (one parse)."""
    try:
        parsed = _sre_parse.parse(pattern.pattern)
    except Exception:  # noqa: BLE001 - no prefilter is always safe
        return None, None, 0
    try:
        required = _required_seq(parsed)
    except Exception:  # noqa: BLE001
        required = None
    try:
        reach, _ = _line_reach(parsed, bool(pattern.flags & re.DOTALL))
    except Exception:  # noqa: BLE001 - unknown reach: plain search
        reach = None
    if reach is None or reach > _WINDOW_MAX_REACH:
        return required, None, 0
    return required, _anchors(required, pattern), reach


def _line_reach(items, dotall: bool) -> tuple[int | None, bool]:
    """How many non-blank lines a match of the parsed *items* can cross.

    Returns (reach, blank): reach is the most newlines a match, its
    lookarounds included, can hold outside runs of whitespace, and None when
    that is unbounded or unknown (``(?s)a.*b``, ``(?s:a.*b)``, ``a[^#]*b``,
    ``a(?:.*\\n)*b``, ``a(?=[\\s\\S]*b)``, a backreference); blank is True
    when the items match only whitespace. A run of whitespace (``\\s+``)
    crosses blank lines only, which windows do not count, so it adds one
    (GAP-1316).
    """
    total, blank = 0, True
    for op, av in items:
        reach, part_blank = _item_reach(getattr(op, "name", str(op)), av, dotall)
        if reach is None:
            return None, False
        total += reach
        blank = blank and part_blank
    return (min(total, 1) if blank else total), blank


def _item_reach(name: str, av, dotall: bool) -> tuple[int | None, bool]:
    if name == "LITERAL":
        return (1 if av == 10 else 0), chr(av).isspace()
    if name == "NOT_LITERAL":
        return (0 if av == 10 else 1), False
    if name == "ANY":
        return (1 if dotall else 0), False
    if name == "IN":
        return _class_reach(av)
    if name == "CATEGORY":
        cat = getattr(av, "name", str(av))
        return (0 if cat in _NO_NEWLINE_CATEGORIES else 1), cat in _SPACE_CATEGORIES
    if name == "AT":
        return 0, True
    if name == "SUBPATTERN":
        _group, add, remove, sub = av
        if add & re.DOTALL:
            dotall = True
        if remove & re.DOTALL:
            dotall = False
        return _line_reach(sub, dotall)
    if name == "ATOMIC_GROUP":
        return _line_reach(av, dotall)
    if name in _REPEATS:
        _lo, hi, sub = av
        reach, blank = _line_reach(sub, dotall)
        if reach is None or reach == 0 or blank:
            return reach, blank
        if hi == _MAXREPEAT:
            return None, False
        return reach * hi, False
    if name in ("BRANCH", "GROUPREF_EXISTS"):
        alts = av[1] if name == "BRANCH" else [b for b in av[1:] if b is not None]
        best, blank = 0, True
        for alt in alts:
            reach, alt_blank = _line_reach(alt, dotall)
            if reach is None:
                return None, False
            best, blank = max(best, reach), blank and alt_blank
        return best, blank
    if name in ("ASSERT", "ASSERT_NOT"):
        # A lookaround reads text past the match; it is not a run.
        reach, _ = _line_reach(av[1], dotall)
        return reach, False
    return None, False  # a backreference or an unknown node


def _class_reach(items) -> tuple[int, bool]:
    negate, newline, blank = False, False, True
    for op, av in items:
        name = getattr(op, "name", str(op))
        if name == "NEGATE":
            negate, blank = True, False
        elif name == "LITERAL":
            newline = newline or av == 10
            blank = blank and chr(av).isspace()
        elif name == "RANGE":
            newline = newline or av[0] <= 10 <= av[1]
            blank = False
        elif name == "CATEGORY":
            cat = getattr(av, "name", str(av))
            newline = newline or cat not in _NO_NEWLINE_CATEGORIES
            blank = blank and cat in _SPACE_CATEGORIES
        else:
            return 1, False  # unknown: it may match a newline
    return (1 if newline != negate else 0), blank


def _anchors(node: _Required | None, pattern: re.Pattern[str]) -> list[str] | None:
    """A literal set one of which every match contains, for :func:`_search`.

    None when there is no such set of usable literals, or when the pattern
    has an end anchor (``$`` / ``\\Z`` without MULTILINE) that a window's end
    would satisfy falsely. :func:`_prefilter` calls it only for a pattern
    whose matches cross a bounded number of lines.
    """
    if node is None:
        return None
    if "\\Z" in pattern.pattern or "\\z" in pattern.pattern:
        return None
    if "$" in pattern.pattern and not pattern.flags & re.MULTILINE:
        return None
    if isinstance(node, str):
        return [node] if len(node) >= _ANCHOR_MIN_LEN or not node.isascii() else None
    op, kids = node
    sets = [_anchors(k, pattern) for k in kids]
    if op == "or":
        if any(a is None for a in sets):
            return None
        return [lit for a in sets for lit in a]
    usable = [a for a in sets if a is not None]
    if not usable:
        return None
    # Prefer the child with the longest shortest literal: rarer in text.
    return max(usable, key=lambda a: (min(len(x) for x in a), -len(a)))


def _uncased(cp: int) -> bool:
    c = chr(cp)
    return cp >= 0x80 and c.lower() == c == c.upper()


def _required_seq(items) -> _Required | None:
    parts: list = []
    run: list[str] = []

    def flush() -> None:
        if run:
            parts.append("".join(run).lower())
            run.clear()

    for op, av in items:
        name = getattr(op, "name", str(op))
        if name == "LITERAL" and (av < 0x80 or _uncased(av)):
            run.append(chr(av))
            continue
        flush()
        sub = None
        if name == "IN" and av and all(getattr(o, "name", "") == "LITERAL" and _uncased(v) for o, v in av):
            # A set of uncased non-ASCII characters, such as zero-width
            # spaces: rare in text, so a good prefilter.
            sub = ("or", [chr(v) for _, v in av])
        elif name == "SUBPATTERN":
            sub = _required_seq(av[-1])
        elif name == "ATOMIC_GROUP":
            sub = _required_seq(av)
        elif name in _REPEATS and av[0] >= 1:
            sub = _required_seq(av[2])
        elif name == "BRANCH":
            alts = [_required_seq(b) for b in av[1]]
            if all(a is not None for a in alts):
                sub = ("or", alts)
        if sub is not None:
            parts.append(sub)
    flush()
    if not parts:
        return None
    return parts[0] if len(parts) == 1 else ("and", parts)


def _read_text(path: str) -> str | None:
    """Read *path* as UTF-8 text, or None if binary / too large / unreadable."""
    if os.path.splitext(path)[1].lower() in _BINARY_EXTS:
        return None
    try:
        if os.path.getsize(path) > _MAX_FILE_BYTES:
            return None
        with open(path, "rb") as fh:
            data = fh.read(_MAX_FILE_BYTES + 1)
        if len(data) > _MAX_FILE_BYTES:
            return None
        if os.path.basename(path).casefold() == "skill.md" and data.startswith((b"\xff\xfe", b"\xfe\xff")):
            from defenseclaw.skill_discovery import decode_skill_text

            return decode_skill_text(data)
        return data.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None


@dataclass(frozen=True)
class RulesLayer:
    """One ``guardrail.rules`` block, reduced to what changes file rules."""

    protections: tuple[str, ...] = ()
    enable: tuple[str, ...] = ()
    disable: tuple[str, ...] = ()
    severity_overrides: tuple[tuple[str, str], ...] = ()

    def __bool__(self) -> bool:
        return bool(self.protections or self.enable or self.disable or self.severity_overrides)


def load_rule_pack(dir_path: str, layers: Sequence[RulesLayer] = ()) -> RulePack:
    """Load and compile a rule pack from *dir_path*, with *layers* applied.

    Mirrors the Go loader's graceful degradation: a missing directory, missing
    files, or an unparseable / wrong-version YAML yields an empty (or partial)
    pack rather than raising. An invalid regex is logged and skipped, matching
    ``rulepack.go::checkPattern``. *layers* are the ``guardrail.rules`` blocks
    of the scope, applied in order as ``guardrail.Compose`` does.
    """
    pack = RulePack(source_dir=dir_path)
    if not dir_path or not os.path.isdir(dir_path):
        return pack
    pack.steering = load_pack_steering(dir_path)

    rules_dir = os.path.join(dir_path, "rules")
    if not os.path.isdir(rules_dir):
        return pack

    files: list[tuple[str, dict]] = []
    for entry in sorted(os.listdir(rules_dir)):
        if not entry.endswith(".yaml"):
            continue
        full = os.path.join(rules_dir, entry)
        try:
            with open(full, encoding="utf-8") as fh:
                raw = yaml.load(fh, Loader=_YAML_LOADER) or {}
        except (OSError, yaml.YAMLError) as exc:
            _log.debug("rule-pack: skip %s (parse error: %s)", full, exc)
            continue
        if not isinstance(raw, dict) or raw.get("version") != 1:
            _log.debug("rule-pack: skip %s (missing/unsupported version)", full)
            continue
        files.append((entry, raw))

    rule_files = [(name, raw) for name, raw in files if name != "local-patterns.yaml"]
    for layer in layers:
        rule_files = _apply_rules_layer(rule_files, layer)
    for name, raw in rule_files:
        _compile_rules_file(raw, pack)
    for name, raw in files:
        if name == "local-patterns.yaml":
            _compile_local_patterns(raw, pack)

    return pack


# A custom pack's steering.yaml replaces the built-in steering text whole
# (internal/guardrail/steering.go). Go/RE2 pattern validity and the lint of
# the text against the rules stay with the Go validator
# (rulepack_validation.py), so an entry only those refuse is kept here and
# PackSteering.unchecked says so.
STEERING_FILE = "steering.yaml"
STEERING_UNCHECKED = (
    "steering_unchecked: not checked here: each finding_pattern as a Go regular expression, each text "
    "against the pack's rules, and the session note's 1600-byte cap; the gateway checks these and leaves out "
    "an entry that fails them, or its session note line, as steering_invalid"
)
MIN_STEERING_TEXT_BYTES = 16
MAX_STEERING_TEXT_BYTES = 200
_STEERING_ID = re.compile(r"[A-Z0-9][A-Z0-9_.-]{0,63}")
_STEERING_SOURCES = frozenset({
    "block_list", "mcp_admission", "asset_policy", "emergency_stop", "oversize", "malformed",
    "evaluation_fault", "judge_unavailable", "cascade_review", "proxy_uninspectable", "proxy_refused_history",
})
# The keys of an entry and the exact YAML type of each: the Go decoder
# refuses a coerced scalar (yamlNodeMatchesType).
_STEERING_ENTRY_TYPES = {"id": str, "finding_pattern": str, "instead": str, "why": str, "note": str, "preventive": bool}
_SOURCE_STEERING_TYPES = {"source": str, "why": str, "instead": str, "task_continues": bool}
# Go's strings.TrimSpace set (Unicode White_Space). str.strip() would also
# take U+001C to U+001F, which Go keeps and then refuses.
_GO_SPACE = (
    "\t\n\v\f\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u2028\u2029\u202f\u205f\u3000"
)
# Control, format, line separator (U+2028) and paragraph separator (U+2029)
# characters, which JSON encoders escape.
_STEERING_REFUSED_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})


def load_pack_steering(dir_path: str) -> PackSteering | None:
    """The steering of the pack in *dir_path*, or None when it has no
    ``steering.yaml``. A file the gateway cannot use steers nothing and is
    one issue (``decodeSteeringFile``)."""
    full = os.path.join(dir_path, STEERING_FILE)
    if not os.path.isfile(full):
        return None
    try:
        with open(full, "rb") as fh:
            documents = list(yaml.compose_all(fh.read().decode("utf-8"), Loader=_SteeringYAMLLoader))
        if len(documents) != 1:
            raise _SteeringSchemaError
        doc = _steering_value(documents[0], _STEERING_SCHEMA)
    except (OSError, UnicodeDecodeError, yaml.YAMLError, _SteeringSchemaError):
        return PackSteering(
            invalid=[f"steering_invalid steering: the pack's {STEERING_FILE} does not match the steering schema"]
        )
    if doc.get("version") != 1:
        return PackSteering(invalid=[f"steering_invalid steering: the pack's {STEERING_FILE} must declare version: 1"])

    steering = PackSteering()
    ids: set[str] = set()
    for position, raw in enumerate(doc.get("steering", [])):
        entry = SteeringEntry(
            id=raw.get("id", ""),
            finding_pattern=raw.get("finding_pattern", ""),
            instead=raw.get("instead", "").strip(_GO_SPACE),
            why=raw.get("why", "").strip(_GO_SPACE),
            note=raw.get("note", "").strip(_GO_SPACE),
            preventive=raw.get("preventive", False),
        )
        reason = _steering_entry_issue(entry)
        if not reason and entry.id in ids:
            reason = "id repeats an earlier entry"
        if reason:
            subject = entry.id if _STEERING_ID.fullmatch(entry.id) else f"entry {position}"
            steering.invalid.append(f"steering_invalid {subject}: {reason}")
            continue
        ids.add(entry.id)
        steering.entries.append(entry)
    sources: set[str] = set()
    for position, raw in enumerate(doc.get("source_steering", [])):
        source = SourceSteering(
            source=raw.get("source", ""),
            why=raw.get("why", "").strip(_GO_SPACE),
            instead=raw.get("instead", "").strip(_GO_SPACE),
            task_continues=raw.get("task_continues", True),
        )
        reason = _source_steering_issue(source)
        if not reason and source.source in sources:
            reason = "source repeats an earlier entry"
        if reason:
            subject = f"source {source.source}" if source.source in _STEERING_SOURCES else f"entry {position}"
            steering.invalid.append(f"steering_invalid {subject}: {reason}")
            continue
        sources.add(source.source)
        steering.sources.append(source)
    if steering.entries or steering.sources:
        steering.unchecked = STEERING_UNCHECKED
    return steering


_STEERING_SCHEMA = {"version": int, "steering": [_STEERING_ENTRY_TYPES], "source_steering": [_SOURCE_STEERING_TYPES]}
_YAML_TAG = "tag:yaml.org,2002:"


class _SteeringSchemaError(Exception):
    """steering.yaml holds what ``decodeStrictYAML`` refuses."""


class _SteeringYAMLLoader(yaml.SafeLoader):
    """Composes steering.yaml as yaml.v3 parses it: a plain scalar takes the
    tag ``_go_scalar`` gives it, and an alias is refused
    (``yamlNodeMatchesType``), so an anchor is only a name."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise yaml.composer.ComposerError(None, None, "an alias", self.peek_event().start_mark)
        self.anchors = {}
        return super().compose_node(parent, index)

    def resolve(self, kind, value, implicit):
        if kind is yaml.ScalarNode and implicit[0]:
            return _YAML_TAG + _go_scalar(value)[0]
        return super().resolve(kind, value, implicit)


def _steering_value(node: yaml.Node, expected: Any) -> Any:
    """*node* as ``decodeStrictYAML`` decodes it into *expected*: a mapping of
    field types, a one-item list of one, or str, bool or int. Raises
    _SteeringSchemaError where it refuses: an unknown or repeated key, a key or
    value of another YAML type, or an int outside Go's int."""
    if isinstance(expected, dict):
        if not isinstance(node, yaml.MappingNode):
            raise _SteeringSchemaError
        out = {}
        for key, value in node.value:
            if not isinstance(key, yaml.ScalarNode) or key.tag != _YAML_TAG + "str":
                raise _SteeringSchemaError
            if key.value not in expected or key.value in out:
                raise _SteeringSchemaError
            out[key.value] = _steering_value(value, expected[key.value])
        return out
    if isinstance(expected, list):
        if not isinstance(node, yaml.SequenceNode):
            raise _SteeringSchemaError
        return [_steering_value(item, expected[0]) for item in node.value]
    if not isinstance(node, yaml.ScalarNode):
        raise _SteeringSchemaError
    if node.tag == _YAML_TAG + "str":
        if expected is not str:
            raise _SteeringSchemaError
        return node.value
    tag, value = _go_scalar(node.value)
    if node.tag != _YAML_TAG + tag or expected is not {"bool": bool, "int": int}.get(tag):
        raise _SteeringSchemaError
    if expected is int and not -(1 << 63) <= value < 1 << 63:
        raise _SteeringSchemaError
    return value


# yaml.v3's resolve.go: the plain scalars with a fixed tag, the float form it
# tries after an integer, and the ASCII digits of each base strconv reads.
_GO_SCALARS: dict[str, tuple[str, Any]] = {
    **dict.fromkeys(("true", "True", "TRUE"), ("bool", True)),
    **dict.fromkeys(("false", "False", "FALSE"), ("bool", False)),
    **dict.fromkeys(("", "~", "null", "Null", "NULL"), ("null", None)),
    **dict.fromkeys(
        (".nan", ".NaN", ".NAN", ".inf", ".Inf", ".INF", "+.inf", "+.Inf", "+.INF", "-.inf", "-.Inf", "-.INF"),
        ("float", None),
    ),
    "<<": ("merge", None),
}
_GO_FLOAT = re.compile(r"[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?")
_GO_DOT_FLOAT = re.compile(r"\.[0-9]+(?:[eE][-+]?[0-9]+)?")
_GO_DIGITS = {2: "01", 8: "01234567", 10: "0123456789", 16: "0123456789abcdefABCDEF"}
# parseTimestamp's layouts: a date, then a T or t time with a zone, or a
# space and a time without one.
_GO_TIMESTAMP = re.compile(
    r"([0-9]{4})-([0-9][0-9]?)-([0-9][0-9]?)"
    r"(?:([Tt ])([0-9][0-9]?):([0-9][0-9]?):([0-9][0-9]?)(?:[.,][0-9]+)?(Z|[-+]([0-9]{2}):([0-9]{2}))?)?"
)


def _go_scalar(value: str) -> tuple[str, Any]:
    """The tag (``str``, ``bool``, ``int``, ``float``, ``null``,
    ``timestamp`` or ``merge``) and value yaml.v3 resolves plain *value* to.
    Its YAML 1.2 core schema leaves ``yes``, ``on`` and ``no`` strings, reads
    ``0o1`` and ``0_1`` as 1, and has no base-60 numbers."""
    if value in _GO_SCALARS:
        return _GO_SCALARS[value]
    if value[0] == ".":
        if _GO_DOT_FLOAT.fullmatch(value) and math.isfinite(float(value)):
            return "float", float(value)
        return "str", value
    if value[0] not in "0123456789+-":
        return "str", value
    if _go_timestamp(value):
        return "timestamp", value
    plain = value.replace("_", "")
    number = _go_parse_int(plain, 0)
    if number is None:
        number = _go_parse_uint(plain, 0)
    if number is not None:
        return "int", number
    if _GO_FLOAT.fullmatch(plain) and math.isfinite(float(plain)):
        return "float", float(plain)
    for prefix, base in (("0b", 2), ("0o", 8)):
        if plain.startswith(prefix):
            number = _go_parse_int(plain[2:], base)
            if number is None:
                number = _go_parse_uint(plain[2:], base)
        elif plain.startswith("-" + prefix):
            number = _go_parse_int("-" + plain[3:], base)
        if number is not None:
            return "int", number
    return "str", value


def _go_parse_uint(text: str, base: int) -> int | None:
    """``strconv.ParseUint(text, base, 64)``; base 0 reads a 0b, 0o, 0x or 0 prefix."""
    if not text:
        return None
    if base == 0:
        base = 10
        if text[0] == "0":
            prefix = text[1] if len(text) >= 3 and text[1] in "bBoOxX" else ""
            base = {"": 8, "b": 2, "o": 8, "x": 16}[prefix.lower()]
            text = text[1 + len(prefix) :]
    if any(ch not in _GO_DIGITS[base] for ch in text):
        return None
    number = int(text, base) if text else 0
    return number if number < 1 << 64 else None


def _go_parse_int(text: str, base: int) -> int | None:
    """``strconv.ParseInt(text, base, 64)``."""
    negative = text[:1] == "-"
    magnitude = _go_parse_uint(text[1:] if text[:1] in ("+", "-") else text, base)
    if magnitude is None or magnitude > (1 << 63) - (not negative):
        return None
    return -magnitude if negative else magnitude


def _go_timestamp(value: str) -> bool:
    """Whether yaml.v3 reads *value* as a timestamp: one of parseTimestamp's
    layouts, with the ranges ``time.Parse`` checks."""
    match = _GO_TIMESTAMP.fullmatch(value)
    if not match:
        return False
    year, month, day, separator, hour, minute, second, zone, zone_hour, zone_minute = match.groups()
    if separator is not None and (zone is None) != (separator == " "):
        return False
    month_days = 29 if int(year) % 4 == 0 and (int(year) % 100 != 0 or int(year) % 400 == 0) else 28
    month_days = {2: month_days, 4: 30, 6: 30, 9: 30, 11: 30}.get(int(month), 31)
    if not 1 <= int(month) <= 12 or not 1 <= int(day) <= month_days:
        return False
    if separator is None:
        return True
    if zone_hour is not None and (int(zone_hour) > 24 or int(zone_minute) > 60):
        return False
    return int(hour) < 24 and int(minute) < 60 and int(second) < 60


def _steering_entry_issue(entry: SteeringEntry) -> str:
    """``checkSteeringEntry`` without the checks the Go validator owns."""
    if not _STEERING_ID.fullmatch(entry.id):
        return "id must be 1 to 64 upper-case letters, digits, '_', '.' or '-', starting with a letter or digit"
    if not entry.instead:
        return "instead is required"
    if not entry.finding_pattern and not entry.preventive:
        return "finding_pattern is required unless the entry is preventive"
    return _steering_text_issue(("instead", entry.instead), ("why", entry.why), ("note", entry.note))


def _source_steering_issue(source: SourceSteering) -> str:
    """``checkSourceSteering`` without the checks the Go validator owns."""
    if source.source not in _STEERING_SOURCES:
        return "source is not one DefenseClaw steers"
    if not source.why or not source.instead:
        return "why and instead are required"
    return _steering_text_issue(("why", source.why), ("instead", source.instead))


def _steering_text_issue(*fields: tuple[str, str]) -> str:
    """Why the gateway refuses the first of *fields* it refuses, or "" (``checkSteeringText``)."""
    for name, text in fields:
        if not text:
            continue
        try:
            size = len(text.encode("utf-8"))
        except UnicodeEncodeError:
            return f"{name} is not valid UTF-8"
        if any(unicodedata.category(ch) in _STEERING_REFUSED_CATEGORIES for ch in text):
            return f"{name} contains a control, format or line separator character"
        if size < MIN_STEERING_TEXT_BYTES:
            return f"{name} is shorter than {MIN_STEERING_TEXT_BYTES} bytes, too short to strip from scanned text"
        if size > MAX_STEERING_TEXT_BYTES:
            return f"{name} exceeds {MAX_STEERING_TEXT_BYTES} bytes"
    return ""


def _apply_rules_layer(files: list[tuple[str, dict]], layer: RulesLayer) -> list[tuple[str, dict]]:
    """``guardrail.Compose`` for one layer: protections, enable, disable, severity overrides."""
    from defenseclaw import policy_catalog

    # Work on copies: the parsed files are only this call's.
    files = [(name, {**raw, "rules": [dict(rule) for rule in raw.get("rules") or [] if isinstance(rule, dict)]})
             for name, raw in files]
    for protection in layer.protections:
        incoming = policy_catalog.load_rule_files(policy_catalog.protection_pack_dir(protection))
        ids = {
            str(rule.get("id", "")).strip()
            for _, raw in incoming
            for rule in raw.get("rules") or []
            if isinstance(rule, dict)
        }
        for _, raw in files:
            raw["rules"] = [rule for rule in raw["rules"] if str(rule.get("id", "")).strip() not in ids]
        for name, raw in incoming:
            added = [dict(rule) for rule in raw.get("rules") or [] if isinstance(rule, dict)]
            target = next((existing for existing_name, existing in files if existing_name == name), None)
            if target is None:
                files.append((name, {**raw, "rules": added}))
            else:
                target["rules"].extend(added)
    switches = {**{rid: True for rid in layer.enable}, **{rid: False for rid in layer.disable}}
    overrides = dict(layer.severity_overrides)
    for _, raw in files:
        for rule in raw["rules"]:
            rule_id = str(rule.get("id", "")).strip()
            if rule_id in switches:
                rule["enabled"] = switches[rule_id]
            if rule_id in overrides:
                rule["severity"] = overrides[rule_id]
    return files


def _compile_rules_file(raw: dict, pack: RulePack) -> None:
    """Compile a ``rules/<category>.yaml`` file into the pack."""
    category = str(raw.get("category", "") or "rule")
    if category in _TRAFFIC_DATA_CATEGORIES:
        return
    for rule in raw.get("rules", []) or []:
        if not isinstance(rule, dict):
            continue
        # Tool-call-only rules are evaluated only at an authenticated tool
        # boundary. Static artifact scanning cannot establish that context.
        if rule.get("tool_call_only") is True:
            continue
        # ``enabled: false`` disables a single rule; absent / true keeps it.
        if rule.get("enabled") is False:
            continue
        pattern = rule.get("pattern", "")
        rule_id = str(rule.get("id", "") or "")
        if not pattern or not rule_id:
            continue
        compiled = _compile(pattern, rule_id)
        if compiled is None:
            continue
        expression = str(rule.get("expression", "") or "")
        required, anchors, reach = _prefilter(compiled)
        pack.rules.append(
            _CompiledRule(
                rule_id=rule_id,
                pattern=compiled,
                title=str(rule.get("title", "") or rule_id),
                severity=str(rule.get("severity", "MEDIUM") or "MEDIUM").upper(),
                confidence=float(rule.get("confidence", 0.0) or 0.0),
                tags=[str(t) for t in (rule.get("tags") or [])],
                category=category,
                required=required,
                anchors=anchors,
                reach=reach,
                path_write="f.paths" in expression
                and "f.commands" not in expression
                and any(f"PATH_ACCESS_{a}" in expression for a in ("WRITE", "APPEND", "DELETE")),
            )
        )


def _compile_local_patterns(raw: dict, pack: RulePack) -> None:
    """Compile the regex pattern families of ``rules/local-patterns.yaml``."""
    for family, (severity, id_prefix, title, tag) in _REGEX_FAMILIES.items():
        patterns = raw.get(family) or []
        if not isinstance(patterns, list):
            continue
        for idx, pattern in enumerate(patterns):
            if not pattern:
                continue
            rule_id = f"{id_prefix}-{idx}"
            compiled = _compile(str(pattern), rule_id)
            if compiled is None:
                continue
            required, anchors, reach = _prefilter(compiled)
            pack.rules.append(
                _CompiledRule(
                    rule_id=rule_id,
                    pattern=compiled,
                    title=title,
                    severity=severity,
                    confidence=0.0,
                    tags=[tag],
                    category="local-pattern",
                    required=required,
                    anchors=anchors,
                    reach=reach,
                )
            )


def _compile(pattern: str, rule_id: str) -> re.Pattern[str] | None:
    # Translate RE2 scalar escapes and POSIX classes that Python re interprets
    # differently. The gateway's strict Go loader validates the source pattern.
    translated = _translate_go_posix_classes(_translate_go_unicode_scalar_escapes(pattern))
    try:
        return re.compile(translated)
    except re.error as exc:
        _log.debug("rule-pack: invalid regex in %s (%s): %s", rule_id, exc, pattern)
        return None


def _translate_go_posix_classes(pattern: str) -> str:
    """Translate RE2 POSIX classes to Python character-class fragments."""

    def _fragment(match: re.Match[str]) -> str:
        name = match.group("name")
        fragment = _POSIX_ASCII_CLASSES[name]
        if match.group("negated"):
            included = re.compile(f"[{fragment}]")
            remaining = [code for code in range(128) if not included.fullmatch(chr(code))]
            ranges = []
            start = end = remaining[0] if remaining else -1
            for code in remaining[1:]:
                if code == end + 1:
                    end = code
                else:
                    ranges.append((start, end))
                    start = end = code
            if start >= 0:
                ranges.append((start, end))
            fragment = "".join(
                rf"\x{lo:02x}" + (rf"-\x{hi:02x}" if hi != lo else "")
                for lo, hi in ranges
            ) + r"\x80-\U0010ffff"
        return fragment

    parts = []
    in_class = False
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == "\\" and index + 1 < len(pattern):
            parts.append(pattern[index:index + 2])
            index += 2
            continue
        if char == "[" and in_class:
            match = _GO_POSIX_CLASS.match(pattern, index)
            if match and match.group("name") in _POSIX_ASCII_CLASSES:
                parts.append(_fragment(match))
                index = match.end()
                continue
        if char == "[" and not in_class:
            in_class = True
        elif char == "]" and in_class:
            in_class = False
        parts.append(char)
        index += 1
    return "".join(parts)


def _translate_go_unicode_scalar_escapes(pattern: str) -> str:
    """Translate valid Go ``\\x{...}`` scalar escapes for Python ``re``."""

    def _replace(match: re.Match[str]) -> str:
        slashes = match.group("slashes")
        # An even-length run escapes every backslash, so none remains to
        # introduce the apparent ``\x{...}`` token at the end of the run.
        # For an odd-length run, preserve the escaped pairs and translate only
        # the final, unescaped scalar token.
        if len(slashes) % 2 == 0:
            return match.group(0)
        value = int(match.group("codepoint"), 16)
        if value > 0x10FFFF or 0xD800 <= value <= 0xDFFF:
            return match.group(0)
        return slashes[:-1] + re.escape(chr(value))

    return _GO_UNICODE_SCALAR_ESCAPE.sub(_replace, pattern)


def _resolve_dir(cfg, connector: str | None) -> str:
    """Resolve the effective rule-pack dir; honor it only when set (R4 scope)."""
    gc = getattr(cfg, "guardrail", None)
    if gc is None or not hasattr(gc, "effective_rule_pack_dir"):
        return ""
    return gc.effective_rule_pack_dir(connector or "") or ""


def _layer_of(block: Any) -> RulesLayer:
    """The file-relevant part of a ``guardrail.rules`` block (tolerates duck-typed configs)."""

    def names(value: Any) -> tuple[str, ...]:
        if not isinstance(value, (list, tuple)):
            return ()
        return tuple(text for item in value if (text := str(item).strip()))

    overrides = getattr(block, "severity_overrides", None)
    return RulesLayer(
        protections=names(getattr(block, "protections", None)),
        enable=names(getattr(block, "enable", None)),
        disable=names(getattr(block, "disable", None)),
        severity_overrides=(
            tuple(sorted((str(rid).strip(), str(sev).strip().upper()) for rid, sev in overrides.items()))
            if isinstance(overrides, dict)
            else ()
        ),
    )


def _rule_layers(cfg, connector: str | None) -> tuple[RulesLayer, ...]:
    """The ``guardrail.rules`` layers of *connector*'s scope that change file rules.

    The global block comes first, then the connector's own (profile scopes
    apply to users, which a scan has none of).
    """
    gc = getattr(cfg, "guardrail", None)
    if gc is None:
        return ()
    blocks = [getattr(gc, "rules", None)]
    override = getattr(gc, "_connector_override", None)
    if connector and callable(override):
        try:
            blocks.append(getattr(override(connector), "rules", None))
        except Exception:  # pragma: no cover - defensive
            pass
    return tuple(layer for layer in map(_layer_of, blocks) if layer)


def _resolve_pack(
    cfg, connector: str | None, *, default_pack: bool = False
) -> tuple[str, tuple[RulesLayer, ...]]:
    """The pack directory and ``guardrail.rules`` layers a scan applies; ``("", ())`` for none.

    ``default_pack`` makes a scope that selects nothing act on the default
    pack, as the gateway's install watcher does for a skill.
    """
    layers = _rule_layers(cfg, connector)
    dir_path = _resolve_dir(cfg, connector)
    if not dir_path and (layers or (default_pack and getattr(cfg, "guardrail", None) is not None)):
        # guardrail.rules alone act on the default pack, as in the gateway.
        from defenseclaw import policy_catalog

        dir_path = policy_catalog.preset_pack_dir(cfg, "default")
    return dir_path, layers


def _active_connector(cfg, connector: str | None) -> str | None:
    if connector:
        return connector
    if hasattr(cfg, "active_connector"):
        try:
            return cfg.active_connector()
        except Exception:  # pragma: no cover - defensive
            return None
    return None


def overlay_findings(
    cfg,
    connector: str | None = None,
    *,
    path: str | None = None,
    text: str | None = None,
) -> list[Finding]:
    """Load the effective rule pack and return findings for *path* and/or *text*.

    Returns ``[]`` when no rule pack or ``guardrail.rules`` is configured or the
    pack is empty — callers can extend their result findings unconditionally.
    """
    resolved = _active_connector(cfg, connector)
    dir_path, layers = _resolve_pack(cfg, resolved)
    if not dir_path:
        return []
    pack = load_rule_pack(dir_path, layers)
    if pack.is_empty():
        return []
    findings: list[Finding] = []
    if path:
        findings.extend(pack.scan_path(path))
    if text:
        findings.extend(pack.scan_text(text, location="(definition)"))
    return findings


def text_from_mcp_server(target: str, server_entry) -> str:
    """Flatten an MCP server registration to scannable text.

    MCP scan targets are URLs / server names rather than filesystem paths, so we
    feed the rule pack the server's command line, args, env values and url —
    the parts a malicious registration would hide a reverse shell, exfil URL or
    leaked secret in.
    """
    parts: list[str] = [target or ""]
    if server_entry is not None:
        parts.append(getattr(server_entry, "name", "") or "")
        parts.append(getattr(server_entry, "command", "") or "")
        parts.extend(str(a) for a in (getattr(server_entry, "args", None) or []))
        env = getattr(server_entry, "env", None) or {}
        if isinstance(env, dict):
            parts.extend(f"{k}={v}" for k, v in env.items())
        parts.append(getattr(server_entry, "url", "") or "")
    return "\n".join(p for p in parts if p)


class RulePackOverlayScanner:
    """Wraps a scanner so each ``scan()`` result also carries rule-pack findings.

    The wrapped scanner's behavior is preserved verbatim; we only append findings
    from the configured rule pack. The overlay never raises into the caller — a
    failure there is logged and the underlying scan result is returned intact.
    """

    def __init__(self, inner, pack: RulePack, connector: str | None) -> None:
        self.inner = inner
        self.pack = pack
        self.connector = connector

    def name(self) -> str:
        return self.inner.name()

    def __getattr__(self, item):
        # Transparently expose any other attribute/method of the wrapped scanner
        # so callers that reach past the Scanner protocol keep working.
        return getattr(self.inner, item)

    def scan(self, target, *args, **kwargs):
        result = self.inner.scan(target, *args, **kwargs)
        started = time.monotonic()
        try:
            self._apply_overlay(result, target, kwargs)
        except Exception as exc:  # pragma: no cover - defensive
            _log.debug("rule-pack overlay failed for %r: %s", target, exc)
        # The reported scan duration covers the overlay too (GAP-2070).
        if isinstance(getattr(result, "duration", None), timedelta):
            result.duration += timedelta(seconds=time.monotonic() - started)
        return result

    def _apply_overlay(self, result, target, kwargs) -> None:
        # The plugin scanner's exact self-identity exclusion also covers the
        # optional rule-pack overlay. Without this guard the base scanner would
        # return clean while the overlay immediately re-scanned the same
        # bundled runtime and recreated the self-hits.
        if (
            isinstance(target, str)
            and not kwargs.get("include_self", False)
            and is_first_party_self_target(
                target,
                trusted_paths=kwargs.get("trusted_self_paths") or (),
            )
        ):
            return
        new: list[Finding]
        if isinstance(target, str) and os.path.exists(target):
            new = self.pack.scan_path(target)
        else:
            text = text_from_mcp_server(
                target if isinstance(target, str) else "",
                kwargs.get("server_entry"),
            )
            new = self.pack.scan_text(text, location="(definition)") if text else []
        if not new:
            return
        existing = {(f.id, f.location) for f in result.findings}
        for f in new:
            if (f.id, f.location) not in existing:
                # Canonical v8 attributes nested findings to the parent scan
                # producer; retain the overlay engine as finding metadata.
                provenance = f"analyzer:{f.scanner}" if f.scanner else ""
                if provenance and provenance not in f.tags:
                    f.tags.append(provenance)
                f.scanner = result.scanner
                result.findings.append(f)


def maybe_wrap(
    inner,
    cfg,
    connector: str | None = None,
    *,
    pack_cache: RulePackOverlayCache | None = None,
    default_pack: bool = False,
):
    """Wrap *inner* with the rule-pack overlay iff a rule pack or ``guardrail.rules`` is configured.

    Returns *inner* unchanged when neither is set (or the pack is empty), so the
    common no-rule-pack path has zero behavior change and pays no extra disk reads.
    ``default_pack=True`` (the skill scan) wraps with the default pack when
    nothing is selected, as the gateway's install watcher does (GAP-0164).
    Fan-out callers can provide a per-operation *pack_cache*: it de-duplicates
    identical effective directories while preserving an explicit connector
    lookup, so one peer's pack can never bleed into another peer's scan.
    """
    resolved = _active_connector(cfg, connector)
    dir_path, layers = _resolve_pack(cfg, resolved, default_pack=default_pack)
    if not dir_path:
        return inner
    cache_key = os.path.normcase(
        os.path.realpath(os.path.abspath(os.path.expanduser(dir_path)))
    )
    if layers:
        cache_key += f"#{layers!r}"
    if pack_cache is not None and cache_key in pack_cache:
        pack = pack_cache[cache_key]
    else:
        pack = load_rule_pack(dir_path, layers)
        if pack_cache is not None:
            pack_cache[cache_key] = pack
    if pack.is_empty():
        return inner
    return RulePackOverlayScanner(inner, pack, resolved)
