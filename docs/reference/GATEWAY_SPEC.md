# `internal/gateway` implementation map

`internal/gateway` is the integration package for the long-running Go gateway.
It composes the local API, connector ingress, optional proxy paths, policy and
inspection, audit persistence, and observability. It is not specific to one
connector topology.

The consumer-facing endpoint contract is maintained on the
[published gateway API page](https://cisco-ai-defense.github.io/defenseclaw/docs/reference/gateway-api/).

## Ownership

| Concern | Primary source |
| --- | --- |
| Server construction and lifecycle | `sidecar.go`, `health.go` |
| Local HTTP API and middleware | `api.go`, `api_*.go`, `*_endpoint.go` |
| Provider proxy and adapters | `proxy.go`, `adapter_*.go` |
| Hook ingress and normalization | `agent_hook.go`, `unified_hook_dispatch.go`, `hook_*.go` |
| Connector contracts | `connector/` |
| Inspection and judge lanes | `inspect.go`, `inspector.go`, `llm_judge.go`, focused companion files |
| Application protection | `application_protection.go` |
| WebSocket integration | `client.go`, `router.go`, `router_*.go`, `frames.go`, `rpc.go`, `events.go` |
| Canonical telemetry production | `*_observability_v8.go` and generated builders in `internal/observability/` |

Route registration in `api.go`, configuration in `internal/config`, and the
adjacent tests are authoritative. Filenames in this table are navigation aids,
not a claim that all behavior is contained in one file.

## Change requirements

- Add or update focused tests for every route, middleware, connector, proxy, or
  enforcement change.
- Preserve correlation, redaction, audit, and generated-telemetry contracts;
  do not create an endpoint-local parallel schema.
- When a hook inspects connector event content that has no canonical
  prompt/tool companion event, project the normalized telemetry copy onto the
  canonical hook decision only when `guardrail.include_hook_event_content` is
  on (off by default) and the Cisco AI Defense hook lane submitted it. The key
  never changes what is inspected or the verdict. For Claude Code `StopFailure`, normalize echoed block messages before
  both submission and projection, and retain that evidence on the hook decision
  even when an equal model-response companion exists because destinations may
  collect either bucket independently. When the cloud returns no redaction
  directive, remove embedded bearer credentials (including JSON-escaped
  whitespace forms), explicit Basic authorization values, valid bare Basic
  credentials, and credentials in the canonical signed-URL query-key set while
  preserving ordinary text that begins with `Basic`. Preserve an explicit
  absence when the event was handled only by local rules, the optional judge,
  or local file/component scanning.
- Scope each cloud redaction directive to the content inspected by that call.
  If merged inspections choose a reason from a companion, project that reason
  under the companion's directive. A combined prompt/response chat span must
  use the stricter of the two directives so neither field inherits the other's
  less protective decision. A response-only span and the standalone response
  event keep the completion directive; the combined directive is scoped to a
  chat span that actually contains a cached prompt.
- Update the published API or connector page when externally observable
  behavior changes.
- Run the relevant Go package tests plus the schema/telemetry parity gates
  described in [`../TESTING.md`](../TESTING.md).

## Secure Client endpoint configuration reloads

The config request is `GET /api/v2/defenseclaw/config` on the inspection
origin, authenticated with the CMID bearer credential. The response contains
`tenant_type` (`AID_1_0` or `AID_2_0`) and an optional `otlp_endpoint` origin.
The gateway applies the two fields independently. A missing or unrecognized
tenant type retains the previous generation. An omitted proxy retains the
previously accepted API proxy for the same origin. An invalid proxy clears
the API proxy and leaves the generation independently eligible. Explicit AVC
values take precedence.

The gateway saves the accepted generation for the current origin to private
state under the data directory. Only a changed generation or origin requires
a write. Startup reconciliation can restore it before the first poll. The
API proxy is kept in memory. A legacy `/api/v1` suffix in the Secure Client
endpoint is stripped for outbound routing and retained in the cache identity.
Secure Client polls every five seconds by default. Failed polls retry after a
short exponential backoff capped at the configured interval. Polling has startup and interval jitter, and a recovered AVC file
wakes the poller. If a previously accepted AVC file disappears or becomes unreadable, the
gateway retains its active settings until the file is valid again.

Endpoint configuration is fetched outside the configuration reload lock.
Publishing the bootstrap snapshot, checking the current origin and polling
switch, applying the reload, and restoring the previous snapshot on failure share one reload
transaction. A watcher cannot commit the response between publication and a
failed poll reload's rollback. Responses from requests that crossed an origin
or polling-interval change are discarded, including a disable/re-enable cycle.

Disabling polling removes the API-derived generation and AO proxy from the
runtime and clears the cached response and saved generation, even when AVC's file is missing or rejected.
The last accepted explicit AVC values and endpoint remain in effect.
Re-enabling polling requires a fresh response before API-derived values apply.

The polling interval key first ships in 1.0.14. Downgrades to an older
supported release set that key aside through the shared downgrade registry,
so the older closed schema can load the remaining configuration. During
set-aside and restoration, the config writer checks the snapshot under its lock
and preserves a concurrent edit. A shared `config-set-aside.json.lock` covers
the recovery-record read, write, config update, and rollback or cleanup in both
downgrade and restoration. The record lock is acquired before the config writer
lock, so one failed command cannot remove another command's recovery record. Managed
package downgrades instead refuse a configuration that sets the key before
replacing files, using the mirrored managed version-floor registry.
