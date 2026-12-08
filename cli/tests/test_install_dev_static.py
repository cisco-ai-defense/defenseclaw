# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INSTALL_DEV = ROOT / "scripts" / "install-dev.sh"
MAKEFILE = ROOT / "Makefile"


def _make_target_prerequisites(text: str, target: str) -> list[str]:
    logical_lines: list[str] = []
    pending = ""
    for physical_line in text.splitlines():
        line = physical_line.rstrip()
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        logical_lines.append(pending + line.lstrip() if pending else line)
        pending = ""
    if pending:
        logical_lines.append(pending.rstrip())

    prerequisites: list[str] = []
    matched = False
    for line in logical_lines:
        if line.startswith("\t") or line.lstrip().startswith("#"):
            continue
        declaration = line.split(";", 1)[0]
        target_expression, separator, prerequisite_expression = declaration.partition(":")
        if separator and target in target_expression.split():
            matched = True
            prerequisites.extend(
                token for token in prerequisite_expression.split() if token != "|"
            )

    assert matched, f"missing Make target: {target}"
    return prerequisites


def test_make_target_prerequisites_handle_complete_rule_syntax() -> None:
    text = (
        "# sample: ignored\n"
        "sample: pycli \\\n"
        "  extra\n"
        "sample: repeated | order-only\n"
    )

    assert _make_target_prerequisites(text, "sample") == [
        "pycli",
        "extra",
        "repeated",
        "order-only",
    ]


def test_dev_install_syncs_openclaw_embed_before_go_build() -> None:
    text = INSTALL_DEV.read_text(encoding="utf-8")
    sync = 'make -C "${REPO_ROOT}" sync-openclaw-extension'
    build = 'GOOS="${OS}" GOARCH="${ARCH_NORMALIZED}" go build'
    assert sync in text
    assert build in text
    assert text.index(sync) < text.index(build)


def test_optional_developer_entry_points_do_not_abort_make_install() -> None:
    text = MAKEFILE.read_text(encoding="utf-8")

    assert (
        '"$(CURDIR)/$(VENV_BIN)/litellm$(EXE)" "$(INSTALL_DIR)/litellm$(EXE)" || true;'
        in text
    )
    assert '"$$src" "$(INSTALL_DIR)/$$tool$(EXE)" || true;' in text


def test_make_python_recipes_use_cross_platform_venv_path() -> None:
    text = MAKEFILE.read_text(encoding="utf-8")

    assert "$(VENV)/bin/python" not in text
    assert '$(VENV_BIN)/python$(EXE) -m pytest -n auto --dist=worksteal cli/tests -q' in text


def test_noninteractive_quickstart_adds_newly_detected_connectors_safely() -> None:
    text = MAKEFILE.read_text(encoding="utf-8")
    quickstart = text[text.index("\nquickstart:") : text.index("\n# Post-install interactive prompt")]
    init_command = '"$$dc_bin" init --non-interactive --yes'
    setup_guard = 'if ! "$$dc_bin" setup --add-detected --yes --restart; then'

    first_init = quickstart.index(init_command)
    no_tty_init = quickstart.index(init_command, first_init + len(init_command))
    no_tty_setup = quickstart.index(setup_guard, no_tty_init)
    setup_failure = quickstart[no_tty_setup : quickstart.index("\n\t\t\tfi; \\", no_tty_setup)]
    assert "Could not add newly detected connectors" in setup_failure
    # GAP-1148: name the re-run, not an unrelated discovery command.
    assert "defenseclaw setup --add-detected --yes" in setup_failure
    assert "agent discover --refresh" not in quickstart
    assert "exit 1;" in setup_failure


def test_make_all_migrates_existing_data_before_setup() -> None:
    # GAP-1468: make all over a release home must refresh the seeded rule
    # packs (and the config schema) the way the release upgrade's migrate does.
    text = MAKEFILE.read_text(encoding="utf-8")
    all_target = text[text.index("\nall:") : text.index("\n\n", text.index("\nall:"))]
    assert all_target.index("_source-dev-install") < all_target.index("source-migrate")
    assert all_target.index("source-migrate") < all_target.index("quickstart")
    recipe = text[text.index("\nsource-migrate:") : text.index("\npath:")]
    assert '[ -f "$$data_dir/config.yaml" ]' in recipe
    assert '"$(INSTALL_DIR)/defenseclaw$(EXE)" migrate' in recipe
    assert "exit 1;" in recipe


def test_make_all_restarts_a_running_gateway_it_replaced() -> None:
    # GAP-1575: a second make all left the old gateway running on the replaced
    # binary and still said "installed and ready".
    text = MAKEFILE.read_text(encoding="utf-8")
    all_target = text[text.index("\nall:") : text.index("\n\n", text.index("\nall:"))]
    assert all_target.index("source-migrate") < all_target.index("source-restart-gateway")
    assert all_target.index("source-restart-gateway") < all_target.index("quickstart")
    recipe = text[text.index("\nsource-restart-gateway:") : text.index("\npath:")]
    status = recipe.index('"$(INSTALL_DIR)/$(GATEWAY)$(EXE)" status')
    assert status < recipe.index('"$(INSTALL_DIR)/$(GATEWAY)$(EXE)" restart')
    assert "defenseclaw-gateway restart" in recipe
    hint = text[text.index("\ngateway-install:") : text.index("\nplugin-install:")]
    assert 'pgrep -x "$(GATEWAY)"' not in hint


def test_windows_make_all_stops_the_running_gateway_before_replacing_it() -> None:
    # GAP-1784: Windows renamed the running gateway's file aside and the
    # account could no longer stop or restart the process left on it.
    text = MAKEFILE.read_text(encoding="utf-8")
    install = text[text.index("\n_source-dev-install:") : text.index("\ncli-install:")]
    windows = install[install.index("ifeq ($(OS),Windows_NT)") : install.index("dev-publish-gateway")]
    assert windows.index('"$(INSTALL_DIR)/$(GATEWAY)$(EXE)" stop') < windows.index('touch "$(SOURCE_GATEWAY_STOPPED)"')
    assert "then build again" in windows and "exit 1;" in windows
    restart = text[text.index("\nsource-restart-gateway:") : text.index("\npath:")]
    marker = restart.index('[ -f "$(SOURCE_GATEWAY_STOPPED)" ]')
    assert marker < restart.index('"$(INSTALL_DIR)/$(GATEWAY)$(EXE)" start') < restart.index('$(EXE)" restart')


def test_make_all_keeps_an_existing_config_instead_of_rerunning_first_run() -> None:
    text = MAKEFILE.read_text(encoding="utf-8")
    quickstart = text[text.index("\nquickstart:") : text.index("\n# Post-install interactive prompt")]
    keep = quickstart.index('elif [ -z "$${PROFILE:-}" ] && [ -f "$$cfg_file" ]; then')

    # Only an explicit CONNECTOR runs init before the existing-config check;
    # the TTY and no-TTY init paths come after it.
    assert quickstart.index('"$$dc_bin" init \\') > keep
    assert quickstart.index('"$$dc_bin" init --non-interactive --yes', quickstart.index("--connector")) > keep
    branch = quickstart[keep : quickstart.index("\t\telif ", keep + 1)]
    assert '"$$dc_bin" setup --add-detected --yes --restart' in branch
    assert " init " not in branch.replace("defenseclaw init", "")


def test_local_make_workflow_uses_one_test_ready_python_environment() -> None:
    text = MAKEFILE.read_text(encoding="utf-8")
    pycli = text[text.index("\npycli:") : text.index("\ndev-pycli:")]

    assert "uv sync --frozen --python 3.12" in pycli
    assert "--no-dev" not in pycli
    assert "pycli" in _make_target_prerequisites(text, "dev-pycli")

    for target in (
        "cli-test",
        "cli-test-cov",
        "tui-test",
        "py-connector-matrix-test",
        "test-verbose",
        "test-file",
        "check-audit-actions",
        "check-audit-no-raw-literals",
        "check-error-codes",
        "check-schemas",
        "telemetry-generate",
        "telemetry-check",
        "check-observability-v8-hard-cut",
        "check-grafana-dashboards",
        "check-llm-catalog",
        "py-lint",
    ):
        assert "pycli" in _make_target_prerequisites(text, target)


def test_skip_install_never_publishes_unclaimed_shared_cli() -> None:
    text = INSTALL_DEV.read_text(encoding="utf-8")
    install_cli = text[
        text.index("install_python_cli()") : text.index("build_go_gateway()")
    ]

    guard = install_cli.index('if [[ "${SKIP_INSTALL:-false}" == false ]]')
    publish = install_cli.index("source_install_ownership publish-cli")
    alternate = install_cli.index("else", guard)
    skipped = install_cli.index("Skipping shared CLI publication (--skip-install)")
    assert guard < publish < alternate < skipped
    assert 'SKIP_INSTALL="${skip_install}"' in text
    assert "export SKIP_INSTALL" in text


def test_make_all_does_not_invent_a_connector_when_skipping_openclaw() -> None:
    # GAP-2050: an unset CONNECTOR was echoed as "CONNECTOR=codex".
    text = MAKEFILE.read_text(encoding="utf-8")
    assert "CONNECTOR:-codex" not in text
    start = text.index("\nmaybe-openclaw-plugin-install:")
    recipe = text[start : text.index("\n\n", start)]
    assert "echo" not in recipe
    assert "OpenClaw plugin skipped (set CONNECTOR=openclaw to install it)" in text
