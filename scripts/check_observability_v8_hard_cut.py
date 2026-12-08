#!/usr/bin/env python3
"""Prove that the released observability runtime has no live v7 owner.

This is deliberately a semantic allowlist, not a checked-in inventory of line
counts or file hashes. Additive generated families do not change the proof.
Only a new use of a retired runtime API, config field, writer, sink, or direct
provider does.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOTS = ("internal", "cmd", "cli/defenseclaw")
SOURCE_SUFFIXES = {".go", ".py", ".sh"}
ADDITIONAL_RUNTIME_SOURCES = (
    ".github/workflows/e2e.yml",
    "scripts/test-e2e-cli.py",
    "packaging/macos/install.sh",
    "packaging/macos/lib/installer_lib.sh",
    "scripts/test-macos-enterprise-packaging.sh",
)

# These implementations have no valid target-runtime use. Their presence is a
# hard failure even when no current caller happens to reference them.
REMOVED_RUNTIME_PATHS = (
    # The legacy openshell-sandbox (0.0.x) standalone integration, its
    # cleanup command and its API bind shim (the config_version 9 migration
    # resets what the shim read). The OpenShell 0.1 integration's command
    # lives in internal/cli/sandbox.go again.
    "cli/defenseclaw/commands/cmd_init_sandbox.py",
    "cli/defenseclaw/commands/cmd_setup_sandbox.py",
    "cli/defenseclaw/sandbox_legacy.py",
    "internal/config/legacy_openshell.go",
    "internal/audit/openshell_metrics_v8.go",
    "internal/cli/policy_diff.go",
    "internal/enforce/mcp_enforcer.go",
    "internal/enforce/sandbox.go",
    # The 0.0.x openshell-sandbox runtime package (removed in #893). The
    # directory is the sandbox layer again since 1.0.12, so only its files are named.
    "internal/sandbox/endpoints.go",
    "internal/sandbox/install.go",
    "internal/sandbox/network_policy.go",
    "internal/sandbox/openshell.go",
    "internal/sandbox/policy.go",
    "internal/sandbox/endpoints_test.go",
    "internal/sandbox/install_test.go",
    "internal/sandbox/network_policy_test.go",
    "internal/sandbox/openshell_test.go",
    "cli/defenseclaw/tui/services/gateway_events.py",
    "internal/audit/sinkconfig",
    "internal/audit/sinks",
    "internal/gateway/audit_bridge.go",
    "internal/gateway/jsonl_kill_switch.go",
    "internal/gateway/raw_telemetry.go",
    "internal/gatewaylog/writer.go",
    "internal/gatewaylog/pretty.go",
    "internal/gatewaylog/validator.go",
    "internal/scanner/gateway_writer_ctx.go",
    "internal/telemetry/global_provider.go",
    "internal/telemetry/runtime.go",
)


@dataclass(frozen=True)
class Rule:
    name: str
    pattern: re.Pattern[str]
    explanation: str
    allowed_prefixes: tuple[str, ...] = ()
    include_tests: bool = True
    suffixes: tuple[str, ...] = (".go", ".py")


# Exact compatibility boundaries: the strict YAML entrypoint that rejects a v7
# key, and the one-way upgrade conversion. Runtime callsites outside these paths
# fail.
LEGACY_CONFIG_BOUNDARIES = (
    "internal/config/yaml_v8.go",
    "cli/defenseclaw/migrations.py",
    "cli/defenseclaw/observability/v8_migration.py",
)

# The v8 compiler keeps a route that still selects a retired event or action
# and warns, naming it (retired_selector_value); these are the only places the
# retired names may appear.
REMOVED_SELECTOR_REJECTION = (
    "internal/config/observability_v8_compile.go",
    "internal/config/observability_v8_compile_test.go",
)

RULES = (
    Rule(
        "openshell-exit-metric",
        re.compile(r"\bRecordOpenShellExitMetric\b|\bopenShellExit\b|\bdefenseclaw\.openshell\.exit\b"),
        "the metric.defenseclaw.openshell.exit family and its legacy counter were retired with the "
        "openshell-sandbox (0.0.x) integration",
        # The v8 compiler names it only to warn about a route that selects it.
        allowed_prefixes=REMOVED_SELECTOR_REJECTION,
    ),
    Rule(
        "init-sandbox-audit-action",
        re.compile(r"[\"']init-sandbox[\"']|\bActionInitSandbox\b|\bACTION_INIT_SANDBOX\b"),
        "the init-sandbox audit action was retired with the openshell-sandbox (0.0.x) integration",
        # The v8 compiler names it only to warn about a route that selects it.
        allowed_prefixes=REMOVED_SELECTOR_REJECTION,
    ),
    Rule(
        "legacy-openshell-sandbox-runtime",
        re.compile(
            r"\bsandbox\.(?:OpenShell|NewWithFallback|ParseOpenShellPolicy)\b|"
            r"\btype\s+(?:OpenShell\s+struct|OpenShellPolicy\b)|"
            r"\bfunc\s+(?:NewWithFallback|ParseOpenShellPolicy|VerifyOpenShellBinary|StripPolicyHeader)\b|"
            r"\b(?:LookPath|Command|which)\(\s*[\"']openshell-sandbox[\"']|"
            r"\bWriteSandboxPolicy\b|\bEvaluateSandbox\b|\bopenclaw_cmd_prefix\b",
        ),
        "the legacy openshell-sandbox (0.0.x) runtime was removed",
    ),
    Rule(
        "legacy-openshell-sandbox-launcher",
        re.compile(r"\bexec\s+openshell-sandbox\b|systemctl\s+(?:start|enable|restart)\s+\S*(?:openshell-sandbox|defenseclaw-sandbox)"),
        "released scripts must not launch or enable the removed openshell-sandbox units",
        suffixes=(".sh",),
    ),
    Rule(
        "v7-redaction-profile",
        re.compile(r"\bProfileLegacyV7\b|\bLegacyV7(?:String|Entity|MessageContent|Reason|Evidence)\b|[\"']legacy-v7[\"']"),
        "the legacy-v7 redaction profile is retired; upgrades emit a v7-compatible "
        "custom profile instead",
        # Two files name the retired profile in order to reject it, which is
        # the opposite of reintroducing it: internal/audit keeps rejecting rows
        # persisted while it existed, and the config compiler keeps a custom
        # profile from claiming the name -- without that, one could be defined
        # and selected, and the audit reader would then drop the projection
        # silently rather than the configuration being refused.
        allowed_prefixes=(
            "internal/audit/event_history_lifecycle_v8.go",
            "internal/config/observability_v8_compile.go",
        ),
        include_tests=False,
    ),
    Rule(
        "v7-ai-discovery-envelope",
        re.compile(
            r"\bAIDiscovery(?:Payload|Component|Model|ModelProvenance|Runtime|Factor|Evidence)\b",
        ),
        "the v7 gateway-event AI discovery payload and its envelope event_type "
        "are retired; emit canonical v8 ai.discovery records instead. "
        "EventAIDiscovery itself survives -- it is the classification key behind "
        "ProducerGatewayEvent/\"ai_discovery\", pinned by "
        "internal/observability/classification_test.go -- and is deliberately "
        "not matched.",
        include_tests=False,
    ),
    Rule(
        "gateway-writer",
        re.compile(
            r"\bgatewaylog\.(?:Writer|Config|New)\b|\b(?:SetEventWriter|EventWriter|withCapturedEvents)\b",
        ),
        "pre-v8 gateway Writer ownership is forbidden",
    ),
    Rule(
        "audit-fanout",
        re.compile(
            r"\b(?:StructuredEmitter|SetStructuredEmitter|SetGatewayLogWriter|"
            r"ForwardGatewayEventToSinks|SetSinks|SwapSinks)\b|internal/audit/(?:sinks|sinkconfig)",
        ),
        "audit fanout/sink bridges are forbidden",
    ),
    Rule(
        "direct-telemetry-provider",
        re.compile(
            r"\*telemetry\.Provider\b|\btelemetry\.(?:NewProvider|SetGlobalProvider|GlobalProvider)\b",
        ),
        "only the unified runtime may own the telemetry provider",
        allowed_prefixes=("internal/observability/", "internal/telemetry/"),
        suffixes=(".go",),
    ),
    Rule(
        "legacy-go-config-use",
        re.compile(r"\.(?:OTel|AuditSinks|EmitOTel)\b|\bDEFENSECLAW_DISABLE_REDACTION\b"),
        "target Go code may not read legacy observability config",
        allowed_prefixes=LEGACY_CONFIG_BOUNDARIES,
        include_tests=False,
        suffixes=(".go",),
    ),
    Rule(
        "legacy-go-config-decoder",
        re.compile(
            r"\bCurrentConfigVersion\b|\bmigrateConfig\(|\bmigrateFlatOTelConfigFromViper\b|"
            r"\bdetectLegacySplunk\b|\bOTelDestinationConfig\b|\bconfig\.AuditSink\b|\bAuditSinkKind\b",
        ),
        "the pre-v8 config decoder is removed; `defenseclaw migrate` converts a released 0.8.x config once "
        "and the Go runtime refuses an older source",
        suffixes=(".go",),
    ),
    Rule(
        "legacy-python-config-use",
        re.compile(
            r"\beffective_audit_sinks\s*\(|\.privacy\.disable_redaction\b|\.emit_otel\b|"
            r"\b(?:app\.)?cfg\.(?:otel|splunk)\b|"
            r"\bgetattr\(\s*(?:(?:app\.)?cfg|config)\s*,\s*[\"'](?:otel|splunk|privacy)[\"']|"
            r"\bDEFENSECLAW_DISABLE_REDACTION\b|[\"']audit_sinks[\"']",
        ),
        "target Python commands and TUI may not read or write v7 observability controls",
        allowed_prefixes=LEGACY_CONFIG_BOUNDARIES,
        include_tests=False,
        suffixes=(".py",),
    ),
    Rule(
        "legacy-config-authoring",
        re.compile(
            r"\b(?:cfg|config)\s*\[\s*[\"'](?:audit_sinks|otel|privacy)[\"']\s*\]\s*=",
        ),
        "released workflow/runtime fixtures must author canonical v8 observability destinations",
        suffixes=(".py", ".sh", ".yml", ".yaml"),
    ),
    Rule(
        "legacy-packaged-config",
        re.compile(
            r"(?m)^\s*(?:config_version:\s*[0-7]\b|audit_db:|judge_bodies_db:|disable_redaction:)"
            r"|--(?:disable-redaction|no-redact)\b|\bDEFENSECLAW_DISABLE_REDACTION\b",
        ),
        "released installers must render strict v8 observability config and profile-based redaction",
        suffixes=(".sh",),
    ),
    Rule(
        "gateway-jsonl-reader",
        re.compile(
            r"\b(?:load_gateway_events|load_gateway_egress|parse_gateway_event|"
            r"parse_gateway_log_row|tail_gateway_jsonl)\b|"
            r"(?:open|read_text|read_bytes)\([^\n]{0,160}gateway\.jsonl",
        ),
        "operator/runtime reads must use canonical v8 event history, not gateway.jsonl",
        allowed_prefixes=("cli/defenseclaw/observability/v8_migration.py",),
        include_tests=False,
        suffixes=(".py",),
    ),
    Rule(
        "ambient-python-otel",
        re.compile(
            r"from\s+opentelemetry\s+import\s+(?:trace|metrics)\b|"
            r"import\s+opentelemetry\.(?:trace|metrics)\b|"
            r"\b(?:get_meter|get_tracer|start_as_current_span)\s*\(",
        ),
        "Python producers must submit source facts to canonical v8 ingress, not own an OTel SDK provider",
        include_tests=False,
        suffixes=(".py",),
    ),
    Rule(
        "direct-alert-severity-mutation",
        re.compile(r"UPDATE\s+audit_events\s+SET\s+severity", re.IGNORECASE),
        "immutable alert severity must not be rewritten; use the protected CAS projection",
        include_tests=False,
    ),
    Rule(
        "direct-store-event-fallback",
        re.compile(r"\b(?:store|s)\.LogEvent\s*\("),
        "target runtime producers must use the canonical logger/runtime, not Store.LogEvent",
        allowed_prefixes=("internal/audit/",),
        include_tests=False,
        suffixes=(".go",),
    ),
    Rule(
        "legacy-span-processor-arm",
        re.compile(r"\bLegacy\s+sdktrace\.SpanProcessor\b|\.Legacy\.(?:OnStart|OnEnd|ForceFlush|Shutdown)\b"),
        "v8 span destinations may consume generated canonical spans only",
        include_tests=False,
        suffixes=(".go",),
    ),
)


def relative(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def source_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for source_root in SOURCE_ROOTS:
        directory = root / source_root
        if not directory.exists():
            continue
        files.extend(
            path
            for path in directory.rglob("*")
            if path.is_file()
            and path.suffix in SOURCE_SUFFIXES
            and "__pycache__" not in path.parts
        )
    for source in ADDITIONAL_RUNTIME_SOURCES:
        path = root / source
        if path.is_file():
            files.append(path)
    return sorted(files)


def allowed(path: str, prefixes: tuple[str, ...]) -> bool:
    return any(path == prefix or path.startswith(prefix) for prefix in prefixes)


def check(root: Path) -> tuple[list[dict[str, object]], int]:
    failures: list[dict[str, object]] = []
    for removed in REMOVED_RUNTIME_PATHS:
        candidate = root / removed
        exists = candidate.is_file() or (candidate.is_dir() and any(candidate.rglob("*")))
        if exists:
            failures.append(
                {"rule": "removed-runtime-path", "path": removed, "line": 1, "text": "still exists"},
            )

    files = source_files(root)
    for path in files:
        rel = relative(path, root)
        text = path.read_text(encoding="utf-8")
        is_test = rel.endswith("_test.go") or "/tests/" in rel or rel.startswith("cli/tests/")
        for rule in RULES:
            if path.suffix not in rule.suffixes:
                continue
            if is_test and not rule.include_tests:
                continue
            if allowed(rel, rule.allowed_prefixes):
                continue
            for match in rule.pattern.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                excerpt = text.splitlines()[line - 1].strip()
                failures.append(
                    {
                        "rule": rule.name,
                        "path": rel,
                        "line": line,
                        "text": excerpt[:240],
                        "explanation": rule.explanation,
                    },
                )
    return failures, len(files)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve()
    failures, scanned = check(root)
    if args.json:
        print(json.dumps({"files_scanned": scanned, "failures": failures}, indent=2, sort_keys=True))
    elif failures:
        for failure in failures:
            print(
                f"{failure['path']}:{failure['line']}: {failure['rule']}: {failure['text']}",
                file=sys.stderr,
            )
        print(f"observability v8 hard cut: {len(failures)} violation(s)", file=sys.stderr)
    else:
        print(f"observability v8 hard cut: PASS ({scanned} source files scanned)")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
