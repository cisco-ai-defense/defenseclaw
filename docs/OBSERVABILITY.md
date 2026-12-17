# Observability implementation

Configuration, setup, routing, redaction, destinations, dashboards, upgrades,
and troubleshooting are documented in the
[published observability guide](https://cisco-ai-defense.github.io/defenseclaw/docs/observability/).
This file only maps the config-v8 implementation and its authoring sources.

## Authoritative sources

| Concern | Source |
| --- | --- |
| Event, span, metric, field, and producer registry | [`schemas/telemetry/v8/registry.yaml`](../schemas/telemetry/v8/registry.yaml), [`genai.yaml`](../schemas/telemetry/v8/genai.yaml), [`security.yaml`](../schemas/telemetry/v8/security.yaml), and [`operations.yaml`](../schemas/telemetry/v8/operations.yaml) |
| Configuration schema | [`schemas/config/v8/defenseclaw-config.schema.json`](../schemas/config/v8/defenseclaw-config.schema.json) |
| Canonical records, builders, imports, projection, and redaction | [`internal/observability/`](../internal/observability/) |
| Runtime collection, local history, health, routing, and delivery | [`internal/observability/runtime/`](../internal/observability/runtime/), [`router/`](../internal/observability/router/), and [`delivery/`](../internal/observability/delivery/) |
| Destination adapters | [`internal/observability/destinations/`](../internal/observability/destinations/) |
| Local Grafana stack and Prometheus rules | [`bundles/local_observability_stack/`](../bundles/local_observability_stack/) |

Files named `internal/observability/zz_generated_telemetry_*.go` and the runtime
assets under `schemas/telemetry/runtime/` are generated outputs. Edit the v8
registry/domain YAML, run `make telemetry-generate`, review the generated diff,
and verify it with `make telemetry-check`. Do not hand-edit those outputs.

Connector hook decisions carry canonical `gen_ai.input.messages` only when
`guardrail.include_hook_event_content` is `true` in `config.yaml` (off by
default; in managed mode the administrator's config sets it), that normalized
content was submitted to the Cisco AI Defense hook lane, and no prompt/tool
companion event represents it. With the key off the content is still inspected
and the verdict is the same; only the telemetry copy is left out. Local rules and the optional judge
do not establish this submission provenance. The generated content helper
bounds the field, and destination projection applies the same request-scoped
managed-enterprise redaction decision as the verdict. When the cloud returns no
redaction directive, embedded bearer credentials are removed from the retained
telemetry copy before persistence; explicit cloud directives remain
authoritative. Unsubmitted lifecycle
payloads and raw connector envelopes are never promoted into this field.

The exhaustive generated configuration-field reference is
[`schemas/config/v8/reference/observability.md`](../schemas/config/v8/reference/observability.md).
It is a schema artifact, not a second operator guide.

## Hook prompt and response correlation

The gateway keeps a bounded set of pending prompts per connector, caller,
session, agent, and execution. A completion uses matching request or reported
turn identity when available. If the events lack a matching identity, a prompt
can be paired only when a single compatible pending input remains. An ambiguous
completion still produces telemetry with input marked `not_reported`. Prompt
matching by order resumes after possible delayed completions have drained.
Prompt events remain independently observable. A Claude Code prompt submission
and its slash-command expansion count as one pending logical input. When the
submission is retained, the expansion's exact delivery identity remains an
alias for that input; an omitted submission never aliases the preceding input.
Independent submissions remain separate even when their text matches. Codex
completion notifications reuse the hook path's caller-scoped connector identity
when they join a cached prompt. The same redaction policy continues to apply to
any matched prompt and response.

## Managed Splunk AO spans

The managed AO exporter changes the `defenseclaw.` prefix on activity and
control telemetry to `agent_control.`. It preserves attribute suffixes, values,
and OTLP types, including resource, scope, event, and link attributes. Activity
spans keep their shared operation and conversation attributes, redacted input
and output, surface ID, and trace relationships. When a renamed attribute shares
a key with a control field, the shared control value takes precedence.

The managed AO exporter uses the shared `agent_control.*` vocabulary on
inspection control spans, with `galileo.span.kind` identifying the control and
`gen_ai.conversation.id` grouping it into its session when available. Enforced
blocks use action `deny` and outcome `BLOCK`. Redaction uses `steer` and `ALLOW`.
Reportable observe decisions use `observe` and `ALLOW`. The inspection target
supplies the check stage, selector path, and operation type. Prompt and
tool-call checks use `pre` and `input`. Completion and tool-response checks use
`post` and `output`. A matched rule or positive finding count sets
`agent_control.matched` independently of enforcement. Latency maps to
`agent_control.execution_duration_ms` when reported.

The raw action, enforcement mode, rule IDs, and reason keep their `guardrail.*`
suffixes in AO. Severity uses `agent_control.security.severity`. Structured
policy profile results require their own source evidence. Local telemetry uses
the original `defenseclaw.*` keys.

The control span shares the protected operation's OTLP `trace_id` and sets
`parent_span_id` to that operation's `span_id`. A blocked tool hook finishes
the exact attempted tool span and emits its control decision even when the
tool never executes. The export uses the activity parent when the proxy has
acknowledged it for the matching project before the control is queued. Pending,
rejected, and unavailable activity parents lead to a minimal parent with
operation metadata only. In that fallback, including after bounded-index
eviction, AO derives the exported `parent_span_id` from the control span ID;
it is not the unavailable original activity parent ID. Retries use the parent
selected before enqueue.

## Bundled integrations

- [Local OpenTelemetry, Prometheus, Loki, Tempo, and Grafana](https://cisco-ai-defense.github.io/defenseclaw/docs/observability/local-observability/)
- [Grafana dashboard catalog](https://cisco-ai-defense.github.io/defenseclaw/docs/observability/grafana-dashboards/)
- [Agent360](https://cisco-ai-defense.github.io/defenseclaw/docs/observability/local-observability/#agent-directory-and-agent360)
- [Splunk](https://cisco-ai-defense.github.io/defenseclaw/docs/observability/splunk/)
- [Galileo](https://cisco-ai-defense.github.io/defenseclaw/docs/observability/galileo/)

## Alert runbooks

The bundled Prometheus annotations target these canonical website sections:

- [Schema violations](https://cisco-ai-defense.github.io/defenseclaw/docs/observability/#runbook-schema-violations)
- [Block SLO](https://cisco-ai-defense.github.io/defenseclaw/docs/observability/#runbook-block-slo)
- [Exporter stalled](https://cisco-ai-defense.github.io/defenseclaw/docs/observability/#runbook-exporter-stalled)
- [Audit sink](https://cisco-ai-defense.github.io/defenseclaw/docs/observability/#runbook-audit-sink)

Keep those published anchors stable when changing alert annotations.
