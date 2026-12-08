# Configuration files

The canonical operator reference is the
[published configuration page](https://cisco-ai-defense.github.io/defenseclaw/docs/reference/configuration/).
The complete environment-variable catalog is maintained separately on the
[published environment-variable page](https://cisco-ai-defense.github.io/defenseclaw/docs/reference/env-vars/).

Repository implementation authorities are:

- [`../schemas/config/v8/defenseclaw-config.schema.json`](../schemas/config/v8/defenseclaw-config.schema.json)
  for the v8 source shape;
- [`../internal/config/config.go`](../internal/config/config.go) for Go loading,
  defaults, validation, and effective configuration;
- [`../cli/defenseclaw/config.py`](../cli/defenseclaw/config.py) for Python
  configuration mutation and migration;
- [`../internal/envvars/registry.json`](../internal/envvars/registry.json) for
  every supported `DEFENSECLAW_*` environment variable.
- [`../internal/config/guardrail_profile_priority.go`](../internal/config/guardrail_profile_priority.go)
  for `guardrail.profile_selection`, `guardrail.profiles.<p>.priority` and
  `machine_overlay`, and `enterprise.owner_selection`; the bundle
  overlay files (`policies/machine/<key>.yaml`) and `owner-state.json` are in
  [`../internal/enterprisebundle/owner_overlay.go`](../internal/enterprisebundle/owner_overlay.go)
  and [`../internal/enterprisebundle/owner_state.go`](../internal/enterprisebundle/owner_state.go).

The generated settings and rules catalogs a management console ingests per
release live in [`../schemas/config/catalog/`](../schemas/config/catalog/); see
[`../schemas/README.md`](../schemas/README.md#console-catalogs).

This file is a stable repository pointer, not a second operator configuration
guide.
