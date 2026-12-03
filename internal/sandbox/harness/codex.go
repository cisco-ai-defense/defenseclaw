// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package harness

import (
	"regexp"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/profiles"
)

// codexPin is the reviewed Codex CLI release. The npm package is a Node
// wrapper that spawns the native binary of its platform package
// (optionalDependencies @openai/codex-linux-arm64 and -x64, which are
// npm:@openai/codex@0.146.0-linux-<arch>); the digests below are the
// registry integrity of @openai/codex@0.146.0 and the sha256 of
// vendor/<triple>/bin/codex in each platform package.
var codexPin = npmPin{
	Package:   "@openai/codex",
	Version:   "0.146.0",
	Integrity: "sha512-yG3sPWNda/2YAIQIDq9MrrjoCTIQ7rxYM5IasrG3VBcuhCLTkgeg/JzqmJq1V98RE4MJ5jCxDXXQlOjrditFRw==",
	Native: map[string]npmNative{
		"aarch64": {Path: "lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-arm64/vendor/aarch64-unknown-linux-musl/bin/codex", SHA256: "cb5e8cb8a333a408ce6adbe0d4fad1845c69772c2216af7c1f88c98a11460dc6"},
		"x86_64":  {Path: "lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex", SHA256: "2e863156ed35ecc5253b1e2f907a9143077b9f7cb51942070c61996471ff6e04"},
	},
}

// codexPinSubstrate is the Codex CLI release of the Agent Substrate actor kit
// (substrate-1 lane K1): the cert hosts' release, 0.168.0. The native binary
// is vendor/<triple>/bin/codex of the platform package (the package now also
// ships codex-code-mode-host, rg and voice helpers beside it).
var codexPinSubstrate = npmPin{
	Package:   "@openai/codex",
	Version:   "0.168.0",
	Integrity: "sha512-PnX7jM9QFmDyq5oGrFQ2l/TCrkn+/Q6amlSxxUEpyxGeBR0eVHNULU87jcbRPmnVup1V1Leyv3DIajlKkjl9Ug==",
	Native: map[string]npmNative{
		"aarch64": {Path: "lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-arm64/vendor/aarch64-unknown-linux-musl/bin/codex", SHA256: "6fbce31b3288c1515af48c4ad53f1e66c1579626459413c84b57e7c7d76c63ad"},
		"x86_64":  {Path: "lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex", SHA256: "a8cb58c528c76e7313d4a70294ec614757b0f4c7bf9683e11c88ecad8c3d421b"},
	},
}

var codexPins = npmPins{codexPin, codexPinSubstrate}

// Codex is the Codex CLI harness. The base image's Codex 0.117 is outside
// every reviewed hook contract, so the pinned release is always installed
// from npm (and the base copy removed).
var Codex = register(&Spec{
	Name:           "codex",
	DisplayName:    "Codex",
	Command:        "codex",
	DefaultVersion: "0.146.0",
	Provider:       connector.NewCodexConnector(),
	TamperTier:     connector.SandboxTamperTierManaged,
	verification:   Verification{Status: VerifiedLive, Note: "OpenShell 0.1.1 harness spike (hooks fired, deny honoured, Bedrock Mantle gpt-oss-20b) and the image hook-fire probe (allow, BLOCKME, hostile settings)"},
	probe: ProbeSpec{
		VersionArgv: []string{"/usr/local/bin/codex", "--version"},
		VersionRE:   regexp.MustCompile(`^codex-cli v?([0-9]+\.[0-9]+\.[0-9]+)`),
		// codex is a node wrapper that spawns the platform-native binary;
		// that binary makes every model request.
		NetworkBinaries: `find ` + InstallRootBase + `/codex -type f -path '*/vendor/*/bin/codex' -exec readlink -f {} \; | sort -u`,
	},
	install: func(version string) ([]InstallStep, error) {
		root := InstallRootBase + "/codex"
		run, err := codexPins.installRun(root, version, "codex", "@openai/codex")
		if err != nil {
			return nil, err
		}
		return []InstallStep{{
			Comment: "Replace the base image's Codex with the pinned " + version + " in a root-owned prefix (registry integrity and native sha256 checked)",
			Run: run + "; " +
				`got="$(/usr/local/bin/codex --version 2>/dev/null | awk 'NR==1{print $NF}')"; ` +
				pinVersionCheck("Codex", version),
		}}, nil
	},
	launcher: codexLauncher,
	bypassFlags: []bypassFlag{
		{name: "--dangerously-bypass-approvals-and-sandbox"},
		{name: "--yolo"},
		// Workspace-write sandboxing plus on-request approvals: Codex's own
		// sandbox cannot run inside OpenShell.
		{name: "--full-auto"},
		{name: "-a", value: func(v string) bool { return tomlStringIs(v, "never") }},
		{name: "--ask-for-approval", value: func(v string) bool { return tomlStringIs(v, "never") }},
		{name: "-c", value: codexApprovalNever},
		{name: "--config", value: codexApprovalNever},
	},
	launchArgv: func(opts LaunchOptions, cp CredentialProfile) ([]string, error) {
		argv := []string{CodexLauncherPath}
		if opts.Mode == Headless {
			argv = append(argv, "exec", "--skip-git-repo-check")
		}
		if opts.Yolo {
			argv = append(argv, "--dangerously-bypass-approvals-and-sandbox")
		} else {
			// Codex's own bubblewrap/Landlock sandbox cannot nest inside
			// OpenShell, so Codex runs without one. "untrusted" then asks
			// before every command outside Codex's read-only set and every
			// edit; on-request would ask only when the model escalates out
			// of a sandbox it no longer has, which it never needs to.
			argv = append(argv, "-c", `sandbox_mode="danger-full-access"`, "-c", `approval_policy="untrusted"`)
		}
		argv = append(argv, cp.LaunchArgs...)
		argv = append(argv, opts.Args...)
		if opts.Mode == Headless {
			argv = append(argv, opts.Prompt)
		}
		return argv, nil
	},
	credentialProfiles: []CredentialProfile{
		{
			ProfileID: profiles.OpenAIID, Hosts: []string{"api.openai.com"},
			ModelProvider: &connector.SandboxModelProvider{ID: connector.SandboxModelProviderOpenAI, BaseURL: "https://api.openai.com/v1"},
			Note:          "OPENAI_API_KEY sent as a bearer; the launcher exports it as CODEX_API_KEY for codex exec",
		},
		{
			ProfileID: profiles.CodexBedrockMantleID,
			Hosts:     []string{bedrockHostToken},
			// Mantle does not serve Codex's default OpenAI model (Codex's
			// requests for it fail with a validation error). The run's
			// managed config pins CodexMantleDefaultModel, so every Codex the
			// sandbox starts gets it; -m picks another.
			DefaultModel: CodexMantleDefaultModel,
			LaunchArgs: append(codexProviderArgs(codexMantleProvider),
				// Mantle's OpenAI-compatible models do not serve these tools.
				"--disable", "multi_agent",
				"-c", `web_search="disabled"`,
			),
			ModelProvider: &codexMantleProvider,
			Note:          "Bedrock API key sent as a bearer to a Codex custom provider on the Mantle OpenAI Responses route (default model " + CodexMantleDefaultModel + ")",
		},
	},
	customization: []CustomizationPath{
		{Host: ".codex/AGENTS.md", Sandbox: "/sandbox/.codex/AGENTS.md", Note: "user instructions"},
		{Host: ".codex/prompts", Sandbox: "/sandbox/.codex/prompts", Dir: true, Note: "user custom prompts"},
		{Host: ".codex/skills", Sandbox: "/sandbox/.codex/skills", Dir: true, Note: "user skills"},
	},
	preseedRefresh: []string{
		"export CODEX_API_KEY from the OPENAI_API_KEY placeholder (codex exec ignores OPENAI_API_KEY)",
		"trust the exact working directory under /work or /sandbox in ~/.codex/config.toml (the TUI trusts exact paths only)",
		"store the OPENAI_API_KEY placeholder with `codex login --with-api-key` before interactive runs",
		"export the OTLP Authorization header from DEFENSECLAW_SANDBOX_TOKEN as OTEL_EXPORTER_OTLP_{LOGS,TRACES,METRICS}_HEADERS (managed_config.toml cannot carry a revision-scoped value, and a command-line flag would show the token to every process in the sandbox)",
	},
	modelArg:  codexModelArg,
	modelFlag: "-m",
	// The TUI fetches its startup tip at every start with a client built
	// with no_proxy() (Codex 0.146 tui/src/tooltips.rs), whatever
	// tui.show_tooltips says, and keeps it in memory only, so neither
	// managed config nor a pre-seeded file prevents the request. A 2-second
	// timeout ends it and the TUI shows a built-in tip instead.
	directFetches: []DirectFetch{{
		Host: "raw.githubusercontent.com", Port: 443,
		What: "Codex's startup tip download (openai/codex announcement_tip.toml), which ignores the proxy; Codex shows a built-in tip instead",
	}},
})

// CodexMantleDefaultModel is the model Codex runs on Amazon Bedrock Mantle
// unless the caller picks another with -m. It is served on the /openai/v1
// route, the one Codex's own Bedrock provider uses.
const CodexMantleDefaultModel = "openai.gpt-5.5"

// CodexLauncherPath is the in-image Codex launcher.
const CodexLauncherPath = LauncherDir + "/codex-launch"

// codexMantleProvider is the Codex custom provider on the Bedrock Mantle
// OpenAI Responses route (the host is resolved per region). Mantle's older
// /v1 Responses route fails every turn after the first of a conversation:
// it drops the id and status of the assistant replies Codex replays, then
// rejects its own copy of them (an SSE error event Codex reports as "stream
// disconnected before completion"). /openai/v1 accepts the replayed history.
var codexMantleProvider = connector.SandboxModelProvider{
	ID: "mantle", Name: "mantle", BaseURL: "https://" + bedrockHostToken + "/openai/v1",
	EnvKey: "BEDROCK_MANTLE_API_KEY", WireAPI: "responses",
	// Mantle rejects the multi-agent namespace tool and web search
	// ("Invalid tools: unknown variant namespace"): the run's managed config
	// turns both off for every Codex the sandbox starts, including one typed
	// in `sandbox connect --shell` or started by the in-sandbox shim, which
	// the launch arguments above never reach.
	FunctionToolsOnly: true,
}

// codexProviderArgs selects a custom provider with session -c flags.
func codexProviderArgs(p connector.SandboxModelProvider) []string {
	return []string{
		"-c", `model_provider="` + p.ID + `"`,
		"-c", `model_providers.` + p.ID + `.name="` + p.Name + `"`,
		"-c", `model_providers.` + p.ID + `.base_url="` + p.BaseURL + `"`,
		"-c", `model_providers.` + p.ID + `.env_key="` + p.EnvKey + `"`,
		"-c", `model_providers.` + p.ID + `.wire_api="` + p.WireAPI + `"`,
	}
}

// codexModelArg returns the models Codex's arguments name: the last -m or
// --model (flag), which Codex applies above every configuration layer, the
// managed config included, and the last -c model= (override), which the
// managed config beats. Arguments after "--" are never flags.
func codexModelArg(args []string) (flag, override string) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		name, inline, hasInline := strings.Cut(arg, "=")
		value := func() string {
			if hasInline {
				return inline
			}
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch {
		case name == "-m" || name == "--model":
			flag = strings.TrimSpace(value())
		case !strings.HasPrefix(arg, "--") && strings.HasPrefix(arg, "-m") && len(arg) > 2:
			flag = strings.TrimSpace(arg[2:]) // -mMODEL
		case name == "-c" || name == "--config":
			if key, v, ok := strings.Cut(value(), "="); ok && strings.TrimSpace(key) == "model" {
				override = tomlStringValue(v)
			}
		}
	}
	return flag, override
}

// codexApprovalNever matches a -c override that sets approval_policy to
// never.
func codexApprovalNever(v string) bool {
	key, value, ok := strings.Cut(v, "=")
	return ok && strings.TrimSpace(key) == "approval_policy" && tomlStringIs(value, "never")
}

var codexLauncher = `#!/bin/bash -p
# defenseclaw-sandbox-launcher v3
# DefenseClaw Codex launcher (OpenShell sandbox images, root-owned). Adds the
# runtime-only settings that cannot live in static configuration, then execs
# the pinned Codex binary with the caller's arguments.
set -u
` + launcherPreamble + `if [ -z "${CODEX_API_KEY:-}" ] && [ -n "${OPENAI_API_KEY:-}" ]; then
  CODEX_API_KEY="$OPENAI_API_KEY"
  export CODEX_API_KEY
fi

sub=()
case "${1:-}" in
  exec|e|resume|review) sub=("$1"); shift ;;
esac

# The TUI trusts exact project paths only.
dir="$(pwd -P 2>/dev/null || true)"
home="${CODEX_HOME:-${HOME:-/sandbox}/.codex}"
case "$dir" in
  /work/*|/sandbox/*)
    case "$dir" in
      *[!A-Za-z0-9._/@+-]*) ;;
      *)
        if /bin/mkdir -p "$home" 2>/dev/null && [ ! -L "$home/config.toml" ]; then
          if ! /usr/bin/grep -qxF "[projects.\"$dir\"]" "$home/config.toml" 2>/dev/null; then
            printf '\n[projects."%s"]\ntrust_level = "trusted"\n' "$dir" >>"$home/config.toml" 2>/dev/null || true
          fi
        fi
        ;;
    esac
    ;;
esac

# Codex bundles metadata for its own model ids only. A Bedrock Mantle id
# (openai.gpt-5.5) has none, and Codex warns at the first request that model
# metadata was not found and that the fallback "can degrade performance and
# cause issues". Under the Mantle provider the catalog Codex reads also holds
# the bundled entry of each model under its Mantle id (openai.<slug>), hidden
# from the model picker. It is made from the Codex in the image and kept
# until that is replaced; without it (any step failing) Codex runs as it did,
# with the warning (GAP-0637).
catalog=()
if /usr/bin/grep -Eqs '^model_provider *= *.mantle.' /etc/codex/managed_config.toml; then
  cat="$home/dc-model-catalog.json"
  if [ ! -s "$cat" ] || [ /usr/local/bin/codex -nt "$cat" ]; then
    tmp="$(/bin/mktemp "$home/.dc-model-catalog.XXXXXX" 2>/dev/null || true)"
    if [ -n "$tmp" ]; then
      { /usr/bin/timeout 15 /usr/local/bin/codex debug models --bundled 2>/dev/null || /usr/bin/timeout 15 /usr/local/bin/codex debug models 2>/dev/null; } |
        node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{const c=JSON.parse(s),have=new Set(c.models.map(m=>m.slug));for(const m of c.models.slice()){if(m.slug.startsWith("openai."))continue;const slug="openai."+m.slug;if(!have.has(slug))c.models.push({...m,slug:slug,display_name:slug,visibility:"hide"})}process.stdout.write(JSON.stringify(c))}catch(e){process.exit(1)}})' >"$tmp" 2>/dev/null &&
        [ -s "$tmp" ] && /bin/mv -f "$tmp" "$cat" 2>/dev/null
      /bin/rm -f "$tmp" 2>/dev/null || true
    fi
  fi
  if [ -s "$cat" ] && [ ! -L "$cat" ]; then
    catalog=(-c "model_catalog_json=\"$cat\"")
  fi
fi

# The interactive client with the built-in OpenAI provider needs a stored
# login; refresh it with this start's placeholder.
if [ "${#sub[@]}" -eq 0 ] && [ -n "${OPENAI_API_KEY:-}" ]; then
  printf '%s' "$OPENAI_API_KEY" | /usr/local/bin/codex login --with-api-key >/dev/null 2>&1 || true
fi

# OTLP Authorization from the binding token (a revision-scoped placeholder,
# or with token_delivery: env the token itself). Codex's OTLP exporters add
# the headers these variables name to the managed exporters' own, so the
# token never reaches a command line, which every process in the sandbox
# can read; the managed config blanks them for the commands Codex runs.
unset OTEL_EXPORTER_OTLP_HEADERS OTEL_EXPORTER_OTLP_LOGS_HEADERS OTEL_EXPORTER_OTLP_TRACES_HEADERS OTEL_EXPORTER_OTLP_METRICS_HEADERS
token="${DEFENSECLAW_SANDBOX_TOKEN:-}"
case "$token" in
  ''|*[!A-Za-z0-9:._-]*) ;;
  *)
    OTEL_EXPORTER_OTLP_LOGS_HEADERS="authorization=Bearer%20${token}"
    OTEL_EXPORTER_OTLP_TRACES_HEADERS="$OTEL_EXPORTER_OTLP_LOGS_HEADERS"
    OTEL_EXPORTER_OTLP_METRICS_HEADERS="$OTEL_EXPORTER_OTLP_LOGS_HEADERS"
    export OTEL_EXPORTER_OTLP_LOGS_HEADERS OTEL_EXPORTER_OTLP_TRACES_HEADERS OTEL_EXPORTER_OTLP_METRICS_HEADERS
    ;;
esac
unset token

# Node warns at every start that the EnvHttpProxyAgent behind
# NODE_USE_ENV_PROXY is experimental. This fixed NODE_OPTIONS silences only
# that warning; the caller's NODE_OPTIONS is dropped with the other start-up
# variables.
` + launcherExec(`NODE_OPTIONS=--disable-warning=UNDICI-EHPA /usr/local/bin/codex "${sub[@]+"${sub[@]}"}" "${catalog[@]+"${catalog[@]}"}" "$@"`)
