# Schema ownership and enforcement

DefenseClaw v8 has two schema authorities, one for configuration and one for
canonical telemetry:

- `config/v8/defenseclaw-config.schema.json` is the source-configuration
  authority. The YAML example and Markdown catalog in `config/v8/reference/`
  are generated views; do not edit them directly.
- `telemetry/v8/registry.yaml`, `genai.yaml`, `security.yaml`, and
  `operations.yaml` are the canonical telemetry authoring set. The semantic
  convention lock, curated examples, redaction detector catalog, and its schema
  are reviewed inputs to the same compiler.

Operators do not select a schema during setup. The v8 compiler resolves the
configured buckets, routes, redaction profiles, signals, and destination
capabilities; producers build canonical records through generated typed APIs;
destinations then render generated compatibility projections.

```mermaid
flowchart LR
    A["v8 registry sources"] --> B["generated canonical bundle and catalog"]
    B --> C["generated Go typed builders"]
    C --> D["canonical records"]
    D --> E["route and redaction policy"]
    E --> F["generated destination compatibility view"]
```

## Ownership map

| Path | Ownership | Enforcement / use |
|---|---|---|
| `config/v8/defenseclaw-config.schema.json` | Hand-authored canonical v8 configuration schema | Go/Python validation and observability graph compilation |
| `config/v8/reference/` | Generated configuration reference | Drift-checked presentation of the configuration schema |
| `telemetry/v8/registry.yaml`, `genai.yaml`, `security.yaml`, `operations.yaml` | Hand-authored canonical v8 telemetry registry | Compiled as one closed candidate; field ownership, buckets, privacy classes, mandatory fields, and family identities are validated together |
| `telemetry/v8/semconv.lock.yaml`, `examples.yaml`, `upstream/`, `redaction/` | Reviewed registry inputs | Pinned dependency provenance, conformance examples, and redaction detector contracts |
| `telemetry/runtime/telemetry.schema.json.gz`, `catalog.json.gz` | Generated canonical runtime views | Deterministic gzip assets embedded by Go and expanded to raw JSON for the Python wheel |
| `telemetry/runtime/compatibility/*.json.gz` | Generated destination/consumer views | Galileo, OpenInference, local-observability, and v7 migration projections; these do not become canonical producer schemas |
| `internal/observability/zz_generated_telemetry_*.go` (repo-root path, outside `schemas/`) | Generated runtime API and metadata | Typed family builders, IDs, catalog data, producer mappings, and builder fixtures |
| Top-level `*.json` and `otel/*.schema.json` | Retained public v7 compatibility/reference contracts | Fixed-path, Draft 2020-12, producer-parity, fixture, and mirror checks where applicable; not v8 telemetry authoring sources |
| `per-user-commands.json` | Hand-authored list of the per-user CLI top-level commands; `internal/cli/embed/per-user-commands.json` is its byte-for-byte copy | Managed Windows binary answers each listed command it does not serve; `cli/tests/test_managed_per_user_commands.py` pins it to the Python CLI command table; `scripts/check_schemas.py` checks the mirror |
| `config/catalog/settings-catalog.json`, `rules-catalog.json` | Generated console catalogs (`make catalogs`) | Drift-checked by `make check-catalogs` inside `make check`; data documents, not JSON Schemas |
| `config/catalog/settings-history.json` | Generated per release (`--record-release`) | First release whose schema has each key; the settings catalog reads it for `min_product_version` |
| `registry-manifest.schema.json` | Registry manifest contract outside the v8 telemetry family registry | Runtime validation by the manifest loader |

The compiler's logical artifact names use
`schemas/telemetry/generated/*.json`. Those raw JSON paths are not checked in.
Git stores their byte-equivalent deterministic gzip members under
`schemas/telemetry/runtime/`; package staging expands them back to stable raw
JSON resource names. Do not create a hand-maintained `telemetry/generated/`
tree.

## Compatibility and legacy public paths

The existing top-level event schemas and `schemas/otel/` family schemas remain
published because v7 consumers, embedded CLI surfaces, migration inventories,
and downstream integrations may depend on their paths. They are compatibility
and reference obligations, not a second source of canonical v8 semantics.

Some are still exercised by strict legacy runtime or CI gates. That enforcement
does not transfer v8 ownership back to them. A v8 family change begins in the
telemetry registry; compatibility impact on every retained public path is then
reviewed and checked explicitly. New v8 standalone schemas, when a consumer
requires one, must be generated views of the canonical bundle rather than a
separately authored contract.

## Generated v8 configuration reference

The exhaustive YAML and Markdown views under `config/v8/reference/` are
generated from the configuration schema. The generator validates the YAML
against the schema, requires coverage of observability source fields and
destination kinds, and renders the field catalog from the schema itself.

```sh
python scripts/generate_observability_v8_reference.py --write
make check-schemas
```

`make _bundle-data` stages byte-identical install-time copies under
`cli/defenseclaw/_data/config/v8/`. That tree is disposable package staging;
the checked-in configuration authority remains under `schemas/config/v8/`.

## Console catalogs

A management console (such as the AI Defense control plane) ingests two catalogs per DefenseClaw
release. Both are generated, sorted and deterministic; never edit them by hand.

```sh
make catalogs          # regenerate both
make check-catalogs    # fail on drift (part of make check)
```

`config/catalog/settings-catalog.json` has one entry per config.yaml key of
`config/v8/defenseclaw-config.schema.json`, flattened the way an editor needs
it: a map is `<key>`, a list of objects is a key of kind `object_list` and its
item fields are `[]`, and a discriminated list is `[kind=X]`. Each entry has:

| Field | Meaning |
|---|---|
| `path`, `kind`, `type` | The key, its editor shape and its JSON Schema type |
| `value_schema` | The subschema at the key, `$ref`s as written; resolve them against the catalog's top-level `$defs` (the schema's own) |
| `default`, `enum`, `constraints`, `description` | From the schema |
| `scope` | `machine`, `profile` (under `guardrail.profiles.<key>`) or `both` (a machine key with a profile form, named in `profile_path`) |
| `profile_override` | `replace`, or `tighten_only` for profile routing and sandbox constraints; `sandbox.request_access` uses `replace` |
| `config_versions` | Configuration versions in which the schema accepts the key. Catalog metadata distinguishes the latest schema version from the version managed bundles write. |
| `locked_reason`, `locked_source` | Why a managed bundle cannot set the key (`inline_secret`, `env_secret`, `pinned`, `device_identity`, `removed_in_version`, `unsupported_config_version`) and a plain-language reason; null when a bundle may set it |
| `owner_overlay_allowed` | Whether a machine-owner overlay may set the key. The signer still validates its value and the resulting configuration. |
| `bundle_disallowed_value_forms` | Managed bundle restrictions inside an otherwise editable value. `header_env_reference` forbids a header value shaped `{env: NAME}` while `{credential: NAME}` remains available. |
| `min_product_version` | The first release whose schema has the currently available key, from `settings-history.json`; null for a key no release has yet. A key removed and later reintroduced is dated to its return, so this field does not describe its earlier availability. |
| `enum_min_product_version` | For an enum value added after its key, the first release whose policy signer accepts that value; omit newer values for older target devices. |
| `removed_in`, `deprecated`, `secret_reference` | Schema removal, deprecation, and whether the key names a credential |

`config/catalog/rules-catalog.json` lists every rule of the built-in packs
(`policies/guardrail/{default,strict,permissive}`) and the protections
(`policies/guardrail-use-cases`): title, category, group
(`policies/guardrail/rule-groups.yaml`), tags, surfaces, engine, platforms, the
state in each preset, the protections that ship it, and a can-block class
overall and per preset. The class comes from the rule definition and the
gateway's rule behavior, so it changes with the code. `surfaces_by_preset`
reports where each selected preset scans the rule; a protection's
`replaces_in_presets` names the presets it overrides (`replaces_base` means
that it overrides at least one). It also lists the packs, protections, groups and the
read-only judge findings. A judge finding has default severity and
`severity_by_direction` for prompt and completion. The catalog carries no
pattern or expression.

Consumers key their own overlay (labels, sections, tiers) by `path` or `id`
and keep one catalog per release. `_meta` names the schema digest, the
generator version and, in a release build, the product version. A release
build stamps the version and gives it to every key no recorded release has:

```sh
go run ./cmd/generate-config-catalogs --product-version X.Y.Z --out DIR
```

The version must be newer than the last release in `settings-history.json`.
Generate from the schema and rule packs shipped in that version.
Keep the tracked history file with the generator; generation stops if it is missing.
The release workflow publishes the stamped `settings-catalog.json` and
`rules-catalog.json` beside the other release assets and includes them in
`checksums.txt`. The tracked catalogs are unstamped source snapshots for drift
checks. A published release also requires the history to end at the previous
published version; otherwise generation stops before publishing either catalog.

After a release, record its keys so later catalogs date them. The `--schema` file must be copied from the named release artifact or tag, not from a later checkout:

```sh
go run ./cmd/generate-config-catalogs --record-release X.Y.Z --schema /path/to/X.Y.Z/defenseclaw-config.schema.json
```

## Generated v8 telemetry workflow

For a telemetry family, attribute, bucket, privacy classification, or projection
change:

1. Edit the appropriate source under `telemetry/v8/`. Do not edit the runtime
   gzip members or generated Go files.
2. Regenerate the complete owned output set with `make telemetry-generate`.
3. Update producers through the generated typed builder API and update the
   destination/consumer fixtures affected by the semantic change.
4. Run `make telemetry-check`, `make check-schemas`, and the owning Go/Python
   tests.
5. Review the generated semantic diff and document any operator-visible field,
   default, privacy, routing, or compatibility change.

The generator publishes the runtime gzip assets and
`internal/observability/zz_generated_telemetry_*.go` as one deterministic
candidate set. CI rejects missing, stale, extra, or manually edited outputs.

### Bucket catalog changes

An operator never adds a bucket here; config may only reference catalog-v1 names.
A developer bucket change is a versioned contract change across both authorities:

1. Update the envelope bucket enum and affected family assignments in the
   telemetry v8 authoring set.
2. Update the config-v8 schema's closed `bucketName`/list bounds and regenerate
   `config/v8/reference/`.
3. Update the current closed runtime/compiler bindings in
   `internal/observability/taxonomy.go` and
   `scripts/telemetry_go_api_plan.py`; bump catalog/version contracts when the
   compatibility policy requires it.
4. Regenerate and review every runtime catalog, compatibility projection,
   producer fixture, route default, example, and dashboard query.
5. Run `make telemetry-check`, `make check-schemas`,
   `make check-observability-v8-hard-cut`, `make check-grafana-dashboards`, and
   the affected Go/Python tests.

Do not add a bucket by editing a generated catalog or destination profile. A
destination selects canonical families; it does not own their classification.

### Enum value changes

A new value in the closed enum of a stable attribute is additive, but a
consumer that switches on the enum sees a value it has not seen before. Bump
`registry_version` in `telemetry/v8/registry.yaml` in the same change and
regenerate. Removing or renaming a value is a breaking change.

### Redaction contract changes

Field class and sensitivity are authored with each canonical registry field.
Detector definitions and their closed version live in
`telemetry/v8/redaction/detector-catalog-v1.yaml`, validated by the adjacent
schema; Unicode normalization input is the pinned
`unicode-age-13.0.json`. Built-in profile composition and projection behavior are
implemented under `internal/observability/redaction/`, while operator custom
profile shape is owned by the config-v8 schema.

A detector, field-class, built-in mode, marker, key-domain, or failure-semantics
change must update cross-language golden/conformance fixtures and compatibility
projections in the same change. Run the telemetry/schema gates plus the complete
redaction package tests. Never weaken failure behavior to raw fallback: field
processing failures produce safe whole-field results, while record-level
classification/serialization failures make that destination projection
ineligible and leave independently successful destinations unchanged.

## Why some byte copies still exist

Go's `go:embed` requires files to live below the package being compiled, and an
installed CLI must be able to return certain compatibility schemas without a
repository checkout. The gateway and CLI therefore retain a small set of
byte-identical legacy schema mirrors. `make check-schemas` derives and verifies
the allowed mirrors, rejects unreferenced copies, validates the retained public
inventory, and also invokes the v8 telemetry compiler in check mode.

For runtime v8 access, `schemas/embed.go` exposes copy-safe configuration,
registry, lock, bundle, catalog, and compatibility-profile bytes. Callers must
not parse the authoring YAML to make routing or schema decisions at runtime.

## Transport projections do not change ownership

The same domain concept may have a retained v7 gateway/CLI schema, a canonical
v8 family, and one or more generated destination views. These are not
interchangeable sources:

| Domain concept | Retained compatibility/reference path | Canonical v8 / generated view |
|---|---|---|
| Scan result | `scan-result.json`, `scan-event.json`, `otel/scan-result-event.schema.json` | Registry scan family and generated bundle/catalog |
| Scan finding | `scan-finding-event.json`, `otel/scan-finding-event.schema.json` | Registry finding family and destination projection |
| Asset activity | `activity-event.json`, `otel/asset-lifecycle-event.schema.json` | Registry activity family and local-observability projection |
| LLM execution | `otel/runtime-llm-span.schema.json` | Canonical model-call span and Galileo/OpenInference projections |

OTel/GenAI attributes are the portable semantic layer;
`defenseclaw.*` adds security, policy, lifecycle, provenance, and privacy
context. A Galileo, OpenInference, or local-observability compatibility profile
selects or derives a closed view of an already-redacted canonical record. It
does not redefine the source family, change bucket ownership, or route telemetry
by itself.
