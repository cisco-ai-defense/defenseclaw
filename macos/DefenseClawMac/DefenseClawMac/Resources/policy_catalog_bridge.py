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

# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0
"""Read-only projection of the selected runtime's TUI policy model.

Never applies commands. Intents are returned to the native confirmation view,
which dispatches them through CLIRunner and Activity. No config/secret dump.
"""
import json
import sys


def read_steering(model, config):
    """Read every scope's steering into *model*, as ``guardrail steer list`` does."""
    from concurrent.futures import ThreadPoolExecutor

    from defenseclaw import config_inspect
    from defenseclaw.config import config_path_for_data_dir

    path = str(config_path_for_data_dir(config.data_dir))

    def read(connector):
        try:
            return config_inspect.steering_report(config_path=path, connector=connector).payload
        except config_inspect.ConfigInspectError as error:
            return error

    connectors = list({"", *map(model.command_connector, model.postures)})
    # Each read starts one gateway process, so they run side by side.
    with ThreadPoolExecutor(4) as pool:
        for connector, answer in zip(connectors, pool.map(read, connectors)):
            if isinstance(answer, Exception):
                model.set_steering_error(connector, f"Can't read the steering: {str(answer).rstrip('.')}.")
            else:
                model.apply_steering_output(connector, 0, json.dumps(answer))


def snapshot(config, sandbox_json="", sandbox_error=""):
    from defenseclaw.tui.policy_panel import read_policy_catalog
    from defenseclaw.tui.services import policy_state as p

    read = read_policy_catalog(config)
    model = p.PoliciesPanelModel()
    model.set_config(config)
    model.apply_policies(read.policies)
    model.apply_packs(read.global_pack, read.connectors, read.packs)
    model.apply_protection(read.postures, read.protection, pack_rules=read.pack_rules,
                           families=read.families, chains=read.chains, pack_bases=read.pack_bases)
    if sandbox_json:
        model.apply_sandbox_json(sandbox_json)
    else:
        model.set_sandbox_error(sandbox_error or "Sandbox pack catalog unavailable")
    steerable = "steering" in model.views()  # a runtime before 1.0.15 has no steering
    if steerable:
        read_steering(model, config)

    def action(intent, group, consequence="", weaker=False):
        return dict(title=intent.label, group=group, arguments=list(intent.args),
                    consequence=consequence or intent.hint, weaker=weaker, mutation=True)

    def steering_actions(key):
        """The change a key of the TUI asks for: ``t`` the scope's steering, ``space`` the selected entry."""
        asked = model.handle_key(key)
        if asked.kind != "toggle_steering" or asked.connector in model.steering_errors:
            return []
        from defenseclaw.tui.policy_panel import steering_change_modal
        preview = steering_change_modal(model, asked.connector, asked.entry, asked.enable)
        lines = [preview.summary, *(line for line in preview.details if not line.startswith("Runs: "))]
        intent = p.steering_intent(enable=asked.enable, entry=asked.entry, connector=asked.connector)
        return [dict(action(intent, "Steering", "\n".join(lines)), title=preview.title.rstrip("?"))]

    def steering_table():
        """The TUI's columns with whole IDs and texts, and the state beside the ID."""
        return ("Entry", "State", "Told to do instead", "From"), [
            (row.title, row.state, row.text, model.steering_source(row.entry) if row.entry else "-")
            for row in model.steering_table_rows()
        ]

    def pack_actions(connector):
        result = []
        for pack in read.packs:
            value = pack.name if pack.kind == "preset" else pack.path
            overrides = model.override_connectors() if not connector else ()
            detail = f"Use {pack.name} ({pack.path}) for {connector or 'all connectors'}."
            if overrides:
                detail += " Clears connector pack overrides: " + ", ".join(overrides) + "."
            detail += " Explicit guardrail thresholds remain in effect. Validate the pack before changing it."
            result.append(action(p.use_pack_intent(value, connector), "Rule pack", detail,
                                 p.pack_weakens(model.packs_for_scope(connector), pack.name)))
            result[-1]["validationArguments"] = ["guardrail", "validate-pack", pack.path, "--json"]
            result.append(dict(title="Validate " + pack.name, group="Validate pack",
                               arguments=["guardrail", "validate-pack", pack.path, "--json"],
                               consequence="Validate without changing policy.", weaker=False, mutation=False))
        return result

    def actions():
        if model.view == "posture":
            row = model.selected_scope()
            if row is None:
                return []
            connector = model.command_connector(row)
            scope = connector or "global"
            out = []
            for mode in ("observe", "action"):
                detail = f"Change {scope} from {row.mode} to {mode}. Observe records findings without blocking tool calls."
                if not connector:
                    detail += " Connectors with their own mode keep it."
                out.append(action(p.mode_intent(mode, connector), "Mode", detail, p.mode_weakens(row.mode, mode)))
            for kind, levels in (("block", p.TOOL_BLOCK_LEVELS), ("alert", p.TOOL_ALERT_LEVELS)):
                for level in (*levels, p.INHERIT):
                    change = model.level_change(kind, row, level)
                    detail = "\n".join(f"{e.scope}: block {e.before.block_at} → {e.after.block_at}; alert {e.before.alert_at} → {e.after.alert_at}" for e in change.effects)
                    if change.keep_own:
                        detail += "\nKeep own values: " + ", ".join(change.keep_own)
                    detail += "\nThese levels govern tool calls, prompts, completions and LLM traffic in this scope."
                    out.append(action(p.level_intent(kind, level, connector), "Guardrail " + kind + " level", detail, bool(change.weakened())))
            for level in p.HILT_LEVELS:
                # Reuse the selected runtime's actual consequence preview: an
                # unscoped hilt command can change every connector override.
                from defenseclaw.tui.policy_panel import hilt_change_modal
                try:
                    from defenseclaw.enforce import asset_lists as _asset_lists
                    secure = bool(_asset_lists.is_secure_client(config))
                except Exception:  # noqa: BLE001 - older runtimes have no secure-client notion here
                    secure = False
                try:
                    preview = hilt_change_modal(model, row, level, secure_client=secure)
                except TypeError:  # runtime before 1.0.7: no secure_client keyword
                    preview = hilt_change_modal(model, row, level)
                targets = (model.approval_targets(row) if hasattr(model, "approval_targets") else
                           ((row,) if connector else tuple(model.postures)))
                weakened = any(p.hilt_weakens(str(target.hilt or "off"), level) for target in targets)
                detail = "\n".join(part for part in
                                   (preview.summary, *preview.details, preview.consequence) if part)
                out.append(action(p.hilt_intent(level, connector), "Human approval", detail, weakened))
            if steerable:
                out += steering_actions("t")
            return out + pack_actions(model.connector_of(row))
        if model.view == "optin":
            pack = model.selected_protection()
            if pack is None or pack.status != "selectable":
                return []
            enable = pack.name not in model.scope_protection()
            connector = model.connector_of(model.selected_scope())
            return [action(p.protection_intent(pack.name, enable=enable, connector=connector),
                           "Protection", f"{'Enable' if enable else 'Disable'} {pack.title} for {connector or 'global'}. "
                           + pack.summary + " Existing custom rules are preserved by the runtime.", not enable)]
        if model.view == "steering":
            return steering_actions("space")
        if model.view == "policies":
            row = model.selected_policy()
            if row is None:
                return []
            active = model.active_policy()
            changes = [f"{label}: {old} → {new}" for label, old, new in p.policy_comparison(active, row)]
            changes += list(p.policy_side_effects(row))
            out = [action(p.activate_intent(row.name), "Activate", "\n".join(changes), bool(p.policy_weakenings(active, row)))]
            for kind, levels in (("block", p.BLOCK_LEVELS), ("alert", p.ALERT_LEVELS)):
                before = getattr(row, kind + "_at")
                for level in levels:
                    selected_policy = "" if row.active else row.name
                    effect = ("Changes the live global level for tool calls, prompts, completions and LLM traffic."
                              if row.active else "Saves this inactive policy; takes effect when activated.")
                    out.append(action(p.threshold_intent(kind, level, selected_policy), "Policy " + kind + " level",
                                      f"{row.name}: {kind} {before} → {level}. {effect}",
                                      p.threshold_weakens(before, level)))
            return out
        if model.view == "packs":
            row = model.selected_pack_row()
            return pack_actions("" if row.connector == "global" else row.connector) if row else []
        return []

    views = []
    scopes = [row.scope for row in model.postures] or ["global"]
    for scope_index, scope in enumerate(scopes):
        for view in model.views():
            if scope_index and view not in ("optin", "steering", "families"):
                continue
            model.set_view(view)
            model.detail_open = True
            model.scope_index = scope_index
            columns, values = steering_table() if view == "steering" else model.table(width=180)
            rows = []
            for index, cells in enumerate(values):
                # Chain domain headings are informational and have no actions.
                if view == "posture":
                    model.scope_index = index
                else:
                    model.cursors[view] = index
                row = dict(id=str(index), cells=list(cells), detail=model.detail_text() or " · ".join(cells), actions=actions())
                if view == "steering":
                    row["id"] = cells[0]  # a change moves its entry, and the selection stays on it
                    if not row["actions"]:
                        why = model.handle_key("space").hint.replace(" (s)", "")  # the TUI's scope key
                        row["detail"] += "\n\nCan't be turned on or off here. " + why
                rows.append(row)
            errors = [read.error if view == "policies" else "",
                      read.pack_error if view == "packs" else "",
                      read.posture_error if view in ("posture", "optin", "families", "chains") else "",
                      model.sandbox_error if view == "sandbox_packs" else "",
                      model.steering_error() if view == "steering" else ""]
            shown = dict(id=view, scope=scope if view in ("optin", "steering", "families") else "",
                         title=p.VIEW_TITLES[view], columns=list(columns), rows=rows, status="", actions=[],
                         empty=model.empty_state(), error="; ".join(x for x in errors if x))
            if view == "steering":
                refusal = model.steering_refusal()  # not steered here, or not readable: no switch to offer
                status = "" if refusal else model.headline().removeprefix(f"Scope: {scope} ▾  ·  ")
                shown.update(status=status[:1].upper() + status[1:], actions=steering_actions("t"),
                             empty=shown["empty"] or refusal)
            views.append(shown)
    if not steerable:
        views.append(dict(id="steering", scope="", title="Steering", columns=[], rows=[], status="", actions=[], error="",
                          empty="This DefenseClaw runtime has no steering. Update it to see and change "
                                "what a blocked agent is told."))
    return dict(scopes=scopes, views=views)


if __name__ == "__main__":
    from defenseclaw import config as dc_config
    payload = json.loads(sys.stdin.read() or "{}")
    try:
        result = snapshot(dc_config.load(), payload.get("sandbox_json", ""), payload.get("sandbox_error", ""))
    except ModuleNotFoundError as error:
        if error.name not in ("defenseclaw.tui.policy_panel", "defenseclaw.tui.services.policy_state"):
            raise
        sys.exit("The selected DefenseClaw runtime does not include the Policies catalog. "
                 "Choose a compatible DefenseClaw CLI in Settings > Connection. "
                 "Update source installations with Git and make all; use the runtime updater for packaged installations.")
    print("DCPOLICY:" + json.dumps(result))
