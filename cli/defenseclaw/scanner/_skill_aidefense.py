# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Require complete coverage from the pinned skill SDK's AI Defense analyzer."""

from __future__ import annotations

import logging
import os
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

from defenseclaw.config import cisco_ai_defense_api_base


class SkillAIDefenseIncompleteError(RuntimeError):
    """A requested AI Defense analyzer could not complete the skill scan."""


@dataclass
class _Analysis:
    failed: bool = False


_current_analysis: ContextVar[_Analysis | None] = ContextVar("_current_aidefense_analysis", default=None)


def _capture_error(record: logging.LogRecord) -> bool:
    analysis = _current_analysis.get()
    if analysis is not None and record.levelno >= logging.ERROR:
        # The SDK logs exceptions that it turns into partial findings. Keep
        # the failure signal and suppress raw provider responses and paths.
        analysis.failed = True
        return False
    return True


def build_checked_analyzers(factory, /, *args, **kwargs):
    """Ensure the factory starts AI Defense when requested and errors surface."""
    if not kwargs.get("use_aidefense"):
        return factory(*args, **kwargs)
    if endpoint := kwargs.get("aidefense_api_url") or os.getenv("AI_DEFENSE_API_URL"):
        kwargs["aidefense_api_url"] = cisco_ai_defense_api_base(endpoint)

    analyzers = factory(*args, **kwargs)
    for analyzer in analyzers:
        if analyzer.get_name() == "aidefense_analyzer":
            _check_analysis(analyzer)
            return analyzers

    raise SkillAIDefenseIncompleteError(
        "the skill scan is incomplete: Cisco AI Defense analyzer did not start. Check its configuration and API key."
    )


def _check_analysis(analyzer: Any) -> None:
    from skill_scanner.core.analyzers import aidefense_analyzer

    logger = aidefense_analyzer.logger
    logger.addFilter(_capture_error)
    analyze = analyzer.analyze
    make_request = analyzer._make_api_request

    async def checked_request(*args, **kwargs):
        # Terminal errors and exhausted retries can yield None; malformed
        # successful responses can be non-objects without raising either.
        response = None
        try:
            response = await make_request(*args, **kwargs)
            return response
        finally:
            if not isinstance(response, dict) and (analysis := _current_analysis.get()) is not None:
                analysis.failed = True

    def checked_analyze(skill):
        analysis = _Analysis()
        token = _current_analysis.set(analysis)
        try:
            findings = analyze(skill)
        except Exception:
            analysis.failed = True
        finally:
            _current_analysis.reset(token)
        if analysis.failed:
            raise SkillAIDefenseIncompleteError("the skill scan is incomplete: Cisco AI Defense analyzer failed")
        return findings

    analyzer._make_api_request = checked_request
    analyzer.analyze = checked_analyze
