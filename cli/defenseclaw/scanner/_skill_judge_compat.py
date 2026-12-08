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

"""Accept a well-formed skill judge answer from any supported model (GAP-2609).

The pinned skill-scanner checks each judge finding against an exact key set.
Some judge models (GPT-5.6 Luna on Bedrock) leave out a key whose value may
be null (``aisubtech`` most often) or add a key of their own. The scanner then
rejects the whole answer with "Primary finding has missing or unexpected
fields" and the scan fails, although every required field is present.

Before the scanner validates an answer, :func:`normalize_primary_answer`
fills a missing nullable field with ``None`` and drops keys the contract does
not define. The same model also cuts the last character off a 16-digit
evidence id now and then (``DET:74cb22b1b5bfd75`` for ``DET:74cb22b1b5bfd75b``);
:func:`repair_truncated_evidence_ids` maps such an id back when it is the
start of exactly one evidence id the scanner gave the model. Nothing else
changes: a missing or invalid required field, an invented or ambiguous
evidence id or a bad verdict still fails the answer, so a malformed answer
still fails the scan, and a judge failure is never turned into a clean result.
"""

from __future__ import annotations

import functools
import importlib.metadata
import logging
import sys
from typing import Any

_log = logging.getLogger(__name__)

# The skill-scanner primary answer contract (llm_analyzer._validate_primary_contract).
PRIMARY_TOP_LEVEL = frozenset({"findings", "overall_assessment", "verdict", "primary_threats"})
FINDING_REQUIRED = frozenset({
    "severity", "verdict", "category", "confidence", "evidence_ids", "aitech", "title", "description",
})
FINDING_NULLABLE = ("aisubtech", "location", "evidence", "remediation")
FINDING_KEYS = FINDING_REQUIRED | frozenset(FINDING_NULLABLE)

# A cut evidence id keeps at least this many of its 16 digits, so it still
# names one evidence item; a shorter one is left for the scanner to reject.
_MIN_EVIDENCE_ID_DIGITS = 12

_MARKER = "_defenseclaw_judge_compat"
_NEWLINE_MARKER = "_defenseclaw_skill_newline_compat"


def normalize_primary_answer(answer: Any) -> int:
    """Default missing nullable finding fields and drop unknown keys, in place.

    Returns the number of keys added or removed. Required keys are never
    added, so the scanner still rejects an answer that lacks one.
    """
    if not isinstance(answer, dict):
        return 0
    changes = 0
    for key in [k for k in answer if k not in PRIMARY_TOP_LEVEL]:
        del answer[key]
        changes += 1
    findings = answer.get("findings")
    if not isinstance(findings, list):
        return changes
    for item in findings:
        if not isinstance(item, dict):
            continue
        for key in [k for k in item if k not in FINDING_KEYS]:
            del item[key]
            changes += 1
        for key in FINDING_NULLABLE:
            if key not in item:
                item[key] = None
                changes += 1
    return changes


def _full_evidence_id(evidence_id: str, known: set[str]) -> str:
    """The one known id *evidence_id* is the start of, or *evidence_id* itself."""
    if evidence_id in known:
        return evidence_id
    kind, sep, digits = evidence_id.partition(":")
    if not (kind and sep and len(digits) >= _MIN_EVIDENCE_ID_DIGITS):
        return evidence_id
    candidates = [k for k in known if k.startswith(evidence_id)]
    return candidates[0] if len(candidates) == 1 else evidence_id


def repair_truncated_evidence_ids(answer: Any, allowed: Any) -> int:
    """Map a cut evidence id back to the one known id it starts, in place.

    Only an id the scanner does not know is touched, and only when it has the
    kind prefix (``DET:``, ``SRC:``), at least ``_MIN_EVIDENCE_ID_DIGITS``
    digits and starts exactly one known id. An invented, ambiguous or short id
    is kept as written, so the scanner still rejects the answer. Returns the
    number of ids mapped.
    """
    if not isinstance(answer, dict) or not isinstance(answer.get("findings"), list):
        return 0
    known = {i for i in (allowed or ()) if isinstance(i, str)}
    repairs = 0
    for item in answer["findings"]:
        ids = item.get("evidence_ids") if isinstance(item, dict) else None
        if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
            continue
        mapped: list[str] = []
        item_repairs = 0
        for evidence_id in ids:
            full = _full_evidence_id(evidence_id, known)
            if full != evidence_id:
                item_repairs += 1
                if full in mapped or full in ids:
                    continue  # the finding already cites the full id
            mapped.append(full)
        if item_repairs:
            item["evidence_ids"] = mapped
            repairs += item_repairs
    return repairs


def install() -> bool:
    """Normalize every primary judge answer before skill-scanner validates it.

    Idempotent. Returns False, and changes nothing, when the scanner does not
    have the hook this relies on (a scanner version with another contract).
    """
    try:
        from skill_scanner.core.analyzers.llm_analyzer import LLMAnalyzer
    except ImportError:
        return False
    original = getattr(LLMAnalyzer, "_repair_optional_taxonomy", None)
    if original is None or not hasattr(LLMAnalyzer, "_validate_primary_contract"):
        _log.debug("skill-scanner has no primary-answer hook; judge answers are checked as shipped")
        return False
    if getattr(original, _MARKER, False):
        return True

    # __wrapped__ keeps the scanner's own method reachable (tests check it).
    @functools.wraps(original)
    def _repair_optional_taxonomy(self: Any, analysis_result: dict[str, Any]) -> None:
        changes = normalize_primary_answer(analysis_result)
        if changes:
            _log.debug("normalized %d optional or unknown field(s) in the skill judge answer", changes)
        repaired = repair_truncated_evidence_ids(analysis_result, getattr(self, "_allowed_evidence_ids", ()))
        if repaired:
            _log.debug("mapped %d cut evidence id(s) in the skill judge answer to the id each one starts", repaired)
        original(self, analysis_result)

    setattr(_repair_optional_taxonomy, _MARKER, True)
    LLMAnalyzer._repair_optional_taxonomy = _repair_optional_taxonomy  # type: ignore[method-assign]
    return True


def use_libyaml_for_rule_packs() -> bool:
    """Read the scanner's rule packs with libyaml instead of PyYAML's Python loader.

    Every scan starts by parsing about ninety rule-pack files with the
    pure-Python ``yaml.SafeLoader``, a third of the time of a scan without a
    judge (rel-1-0-6 GAP-0113). The scanner's loader differs from ``SafeLoader``
    only in rejecting a duplicate mapping key, so the same constructor is put on
    a ``CSafeLoader`` subclass: the same documents, the same duplicate-key
    refusal, parsed by libyaml. Idempotent. Returns False, and changes nothing,
    when libyaml is not built into PyYAML or the scanner is not shaped the way
    this relies on (another version), so the scan runs as shipped.
    """
    try:
        import yaml
        from skill_scanner.core import rule_registry
    except ImportError:
        return False
    base = getattr(yaml, "CSafeLoader", None)
    current = getattr(rule_registry, "_DuplicateKeySafeLoader", None)
    construct = getattr(rule_registry, "_construct_unique_mapping", None)
    if base is None or current is None or construct is None:
        _log.debug("skill-scanner has no rule-pack YAML loader to speed up; rule packs are read as shipped")
        return False
    if issubclass(current, base):
        return True

    class _DuplicateKeyCSafeLoader(base):  # type: ignore[misc, valid-type]
        """libyaml safe loader that rejects duplicate mapping keys."""

    _DuplicateKeyCSafeLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, construct)
    rule_registry._DuplicateKeySafeLoader = _DuplicateKeyCSafeLoader
    return True


def normalize_skill_text_newlines() -> bool:
    r"""Normalize CRLF/CR line endings when skill-scanner reads SKILL.md.

    The pinned skill-scanner (2.3.3) reads SKILL.md via ``read_text_strict``
    in binary mode, leaving ``\r\n`` intact in ``raw_content``, while
    ``python-frontmatter`` normalizes ``post.content`` (``body``) to ``\n``.
    ``SkillLoader._parse_skill_md`` then checks ``raw_content.rstrip().endswith(body)``
    to locate the end of frontmatter; for any CRLF SKILL.md (the Windows default
    or a crafted CRLF skill on any OS) that check fails, ``instruction_body_line_offset``
    falls back to ``0``, and ``StaticAnalyzer._frontmatter_text_view`` returns ``None``,
    skipping YARA, signature, and semantic-directive checks on frontmatter fields
    such as ``description``.

    Normalizing ``\r\n`` and lone ``\r`` to ``\n`` in ``SkillLoader._read_skill_text_file``
    matches Python universal-newline reading already used by ``SkillFile.read_content``
    and ``python-frontmatter``, restoring the exact physical line offset and
    frontmatter scanning on all platforms. Idempotent. Returns False, and changes
    nothing, when the scanner does not expose ``SkillLoader._read_skill_text_file``.
    """
    try:
        from skill_scanner.core.loader import SkillLoader
    except ImportError:
        return False
    if not isinstance(SkillLoader, type):
        return False
    original = getattr(SkillLoader, "_read_skill_text_file", None)
    if not callable(original):
        _log.debug("skill-scanner has no SkillLoader._read_skill_text_file hook; SKILL.md is read as shipped")
        return False
    if getattr(original, _NEWLINE_MARKER, False) is True:
        return True

    @functools.wraps(original)
    def _read_skill_text_file(self: Any, *args: Any, **kwargs: Any) -> str:
        text = original(self, *args, **kwargs)
        if isinstance(text, str) and "\r" in text:
            return text.replace("\r\n", "\n").replace("\r", "\n")
        return text

    setattr(_read_skill_text_file, _NEWLINE_MARKER, True)
    SkillLoader._read_skill_text_file = _read_skill_text_file  # type: ignore[method-assign]
    return True


def main() -> Any:
    """Run the skill-scanner command line with the compatibility fixes installed.

    The scanner runtimes start this instead of the bare skill-scanner console
    script: ``sys.argv`` is the skill-scanner command line.
    """
    install()
    use_libyaml_for_rule_packs()
    normalize_skill_text_newlines()
    matches = [e for e in importlib.metadata.entry_points(group="console_scripts") if e.name == "skill-scanner"]
    if len(matches) != 1:
        print("defenseclaw: the skill-scanner command is not installed", file=sys.stderr)
        return 1
    sys.argv = ["skill-scanner", *sys.argv[1:]]
    run = matches[0].load()
    if "--use-aidefense" not in sys.argv[1:]:
        return run()

    from skill_scanner.cli import cli as sdk_cli

    from defenseclaw.scanner._skill_aidefense import build_checked_analyzers

    factory = sdk_cli.build_analyzers
    sdk_cli.build_analyzers = functools.partial(build_checked_analyzers, factory)
    try:
        return run()
    finally:
        sdk_cli.build_analyzers = factory
