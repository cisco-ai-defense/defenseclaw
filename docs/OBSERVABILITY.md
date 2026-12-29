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
turn identity when available. If the pending limit omitted an input, the
completion can report `not_reported` even when its request or turn ID matches
a retained prompt. If the events lack a matching identity, a prompt can be
paired only when a single compatible pending input remains. An ambiguous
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

Activity spans keep their shared operation and conversation attributes,
redacted input and output, surface ID, and trace relationships. The managed AO
activity exporter maps the `defenseclaw.` diagnostic prefix to
`agent_control.`.

Inspection control spans use an explicit projection of the AI Detections
schema. `galileo.span.kind` identifies the control, and
`gen_ai.conversation.id` groups it into a session when available. Enforced
blocks have outcome `BLOCK`. Endpoint inspection control spans identify their
source with `agent_control.source.name=endpoint_agent`. Reportable observe and
redaction decisions have outcome `ALLOW`. Prompt and tool-call checks use
stage `pre` and selector `input`. Completion and tool-response checks use
`post` and `output`.
When the hook reports the protected model or tool, the exporter uses its name
as `agent_control.control_name` and in the matching destination field.

Control span diagnostics such as raw action, rule IDs, and reason stay in local
telemetry under their original `defenseclaw.*` keys. When Agent Inspect returns matched SSP profiles, the
control includes them as the `agent_control.profile_results` JSON string.
It carries profile and rule metadata without inspected content. Older
inspection responses and PDP-only denials still produce their usual verdict
without the profile attribute.

For AI Defense 2.0, Agent Inspect tool steps can include an MCP destination
with the server URL and the MCP tool name. Claude Code and Codex hooks resolve
the server from the calling agent's configuration. Codex command-line table
overrides inherit fields from the configuration files when left unspecified.
Cursor uses the URL from its MCP hook event when present. DefenseClaw omits
the destination when the server cannot be resolved within the hook's metadata
lookup deadline, when more than one configured alias matches, or when the
server uses stdio or has a URL with user information, a query, or a fragment.
The inspection request still goes through without destination metadata. The
URL path identifies the configured MCP endpoint. MCP authentication headers
are never included in the destination.

Managed activity delivery requires a JSON reply with one `valid` count equal
to the number of spans sent. An empty success response leaves delivery
unconfirmed. An inspection control span shares the protected operation's trace
and parent when the AO proxy acknowledges the operation and its parent for the
same project before the control is queued. If the acknowledged operation is a
root, both spans are roots on the same trace. A blocked tool hook still finishes the
exact attempted tool span and emits the control decision even when the tool
never executes. When the protected operation or its parent is pending, rejected,
or unavailable, the exporter sends a minimal parent with operation metadata
only. This includes eviction from the bounded acknowledgement index. The
fallback parent ID is derived from the control span ID. Retries use the
topology selected before enqueue.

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
