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

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// slimHookForbidden are packages the hook binary must not link (DESIGN 16.5
// test 1): the gateway command tree, the gateway server, the cloud SDKs, the
// LLM router, the sandbox runtime and the Rego evaluator. Every agent tool
// call starts the hook, so each of them costs start CPU per call.
var slimHookForbidden = []string{
	"github.com/defenseclaw/defenseclaw/internal/audit",
	"github.com/defenseclaw/defenseclaw/internal/audit/",
	"github.com/defenseclaw/defenseclaw/internal/cli",
	"github.com/defenseclaw/defenseclaw/internal/cli/",
	"github.com/defenseclaw/defenseclaw/internal/gateway",
	"github.com/defenseclaw/defenseclaw/internal/gateway/",
	"github.com/defenseclaw/defenseclaw/internal/sandbox",
	"github.com/defenseclaw/defenseclaw/internal/sandbox/",
	"github.com/defenseclaw/defenseclaw/internal/guardrail",
	"github.com/defenseclaw/defenseclaw/internal/guardrail/",
	"github.com/defenseclaw/defenseclaw/internal/scanner",
	"github.com/defenseclaw/defenseclaw/internal/scanner/",
	"github.com/google/cel-go/",
	"github.com/antlr4-go/",
	"google.golang.org/protobuf/",
	"cel.dev/expr",
	"cel.dev/expr/",
	"github.com/defenseclaw/defenseclaw/internal/telemetry",
	"github.com/defenseclaw/defenseclaw/internal/telemetry/",
	"go.opentelemetry.io/otel/sdk",
	"github.com/aws/aws-sdk-go-v2/",
	"github.com/maximhq/bifrost/",
	"github.com/open-policy-agent/opa/v1/rego",
	"github.com/open-policy-agent/opa/v1/topdown",
	// The JSON Schema library compiles its meta-schemas at package init
	// (1.7 ms and 1 MB per hook start), and its two users here: the OpenClaw
	// plugin config check of connector Setup, which the hook never runs (the
	// gateway and the CLI register it), and the v8 config schema check, which
	// the hook never reaches (every other program that links internal/config
	// registers it: TestEveryConfigProgramLinksTheFullConfig).
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/openclawschema",
	"github.com/defenseclaw/defenseclaw/internal/config/v8schema",
	"github.com/defenseclaw/defenseclaw/schemas",
	"github.com/santhosh-tekuri/jsonschema/",
	// The v8 to v9 config migration's Rego parser and the SQLite driver it
	// opens the audit store with: the hook never migrates a config, and
	// internal/config/fullconfig links them where a migration can run. The
	// IDE inventory's state.vscdb reader, which the hook links on Windows
	// and never runs, opens the same driver by name
	// (TestEveryIDEInventoryProgramLinksTheSQLiteDriver).
	"github.com/defenseclaw/defenseclaw/internal/config/fullconfig",
	"github.com/defenseclaw/defenseclaw/internal/policy/regodata",
	"github.com/open-policy-agent/opa/",
	"modernc.org/",
	// The observability pipeline, its generated registries, the redaction
	// runtime and OpenTelemetry: internal/config builds its v8 observability
	// types on internal/observability/taxonomy, and the compile reads the
	// registries that internal/observability registers where the full config
	// is linked (rel-1-0-10:GAP-1829). The hook never compiles a v8
	// observability block (TestHookBinaryNeverCompilesAV8ObservabilityBlock).
	"github.com/defenseclaw/defenseclaw/internal/observability",
	"github.com/defenseclaw/defenseclaw/internal/observability/",
	"go.opentelemetry.io/",
	// The syntax trees of interpreter bodies: the tree-sitter runtime and its
	// grammars. The gateway parses; the hook only forwards the call.
	"github.com/defenseclaw/defenseclaw/internal/codeast",
	"github.com/defenseclaw/defenseclaw/third_party/gotreesitter",
	"github.com/defenseclaw/defenseclaw/third_party/gotreesitter/",
	"github.com/odvcencio/gotreesitter",
	"github.com/odvcencio/gotreesitter/",
}

// slimHookAllowed are the packages under a forbidden prefix the hook needs:
// the connector hook runtime, and the sandbox profile pack check its config
// load runs (sandbox/packs and its egress rules, rel-1-0-10:GAP-0603), not
// the sandbox runtime.
var slimHookAllowed = []string{
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector",
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs",
	"github.com/defenseclaw/defenseclaw/internal/sandbox/egress",
	// Bounded regex/walk helpers used by effects/actionfacts/hookpaths.
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded",
	// The tier column of a pack (tiers.yaml, DET111 D1): the rule loader
	// parses and checks it with the decide table (internal/guardrail
	// compose.go and rulepack.go; the outage fail mode reads its column).
	// decide links only the standard library and yaml.v3, which the hook
	// already links.
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide",
	// The observability vocabulary of the v8 config types (GAP-1829).
	"github.com/defenseclaw/defenseclaw/internal/observability/taxonomy",
}

// slimHookKnownHeavy are the heavy packages the hook links in 1.0.10 (the
// probe-A class of DESIGN 16.2): the outage mode, the asset facts and the
// foreign-hook guard read config.yaml and the machine policy through
// internal/config (the OPA AST and SQLite until 1.0.11), and that
// load runs the checks the gateway runs, the rule loader verdict on a custom
// pack among them (internal/guardrail and its CEL compiler, GAP-0603). A
// change that drops one shrinks the hook: remove it from this list, and keep
// TestOutageModeGoldenMatchesTheFullCLIHook passing.
var slimHookKnownHeavy = []string{
	"github.com/defenseclaw/defenseclaw/internal/config",
}

// slimHookMaxPackages bounds the package count per OS: 478 to 502 when W1
// landed, against 1213 to 1237 for the full-CLI main.
const slimHookMaxPackages = 410

// goToolOrSkip is the go tool for a go list of this package, or a skip
// where there is none: no go on PATH, or no module source around the test
// (a test binary copied to another host, as the native Windows gates run
// it, where go list failed and both link-set tests read as reds; INT
// accepted rows TestOutageGoldenSeesTheLinkSetOfTheMain and
// TestSlimHookLinksNoGatewayPackages). The Linux gates and CI run them
// from the source tree.
func goToolOrSkip(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not on PATH")
	}
	out, err := exec.Command(path, "env", "GOMOD").Output()
	if gomod := strings.TrimSpace(string(out)); err != nil || gomod == "" || gomod == os.DevNull {
		if os.Getenv("GITHUB_ACTIONS") == "true" {
			// CI runs from the source tree; a missing module there is a red.
			t.Fatalf("go env GOMOD = %q, %v in CI", gomod, err)
		}
		t.Skipf("no module source here for go list (go env GOMOD = %q, %v)", gomod, err)
	}
	return path
}

func TestSlimHookLinksNoGatewayPackages(t *testing.T) {
	gotool := goToolOrSkip(t)
	for _, goos := range []string{"linux", "darwin", "windows"} {
		t.Run(goos, func(t *testing.T) {
			cmd := exec.Command(gotool, "list", "-deps", ".")
			cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("go list -deps: %v", err)
			}
			deps := strings.Fields(string(out))
			linked := map[string]bool{}
			for _, dep := range deps {
				linked[dep] = true
				if bad := slimHookForbiddenEntry(dep); bad != "" {
					t.Errorf("defenseclaw-hook links %s (forbidden: %s)", dep, bad)
				}
			}
			for _, heavy := range slimHookKnownHeavy {
				if !linked[heavy] {
					t.Errorf("defenseclaw-hook no longer links %s: remove it from slimHookKnownHeavy", heavy)
				}
			}
			if len(deps) > slimHookMaxPackages {
				t.Errorf("defenseclaw-hook links %d packages, budget %d", len(deps), slimHookMaxPackages)
			}
			t.Logf("%s: %d packages", goos, len(deps))
		})
	}
}

// TestOpenClawPluginConfigCheckLinkedWhereSetupRuns pins the other half of
// the split above: every program that links a package running connector
// Setup (one that calls a connector's Setup, found in the source) links
// the package that registers the OpenClaw plugin config check
// (internal/gateway/openclaw_schema_link.go). Without it, Setup refuses an
// openclaw.json that carries a plugin config. The hook and sensor-helper link
// internal/enterprisehooks (for manifest/eligible-account types) but never run
// Setup (enterprisehooks.Install is not in either binary). The callers and the
// programs, tagged mains among them, are discovered (GAP-1862: a fixed list of
// three packages before).
func TestOpenClawPluginConfigCheckLinkedWhereSetupRuns(t *testing.T) {
	gotool := goToolOrSkip(t)
	const (
		check        = linkTestModule + "/internal/gateway/connector/openclawschema"
		hook         = linkTestModule + "/cmd/defenseclaw-hook"
		sensorHelper = linkTestModule + "/cmd/defenseclaw-sensor-helper"
	)
	files := moduleGoFiles(t)
	callers := connectorSetupCallers(t, files)
	// The two callers at the split: the gateway (and the CLI through it) and
	// enterprisehooks.Install, which the CLI calls.
	for _, want := range []string{"/internal/gateway", "/internal/enterprisehooks"} {
		if !callers[linkTestModule+want] {
			t.Errorf("connector Setup callers %v miss %s: the discovery is broken", callers, want)
		}
	}
	for _, goos := range []string{"linux", "darwin", "windows"} {
		programs := 0
		for _, main := range mainPackages(t, gotool, goos, files) {
			if main.importPath == hook || main.importPath == sensorHelper {
				continue
			}
			var runs []string
			for caller := range callers {
				if main.deps[caller] || main.importPath == caller {
					runs = append(runs, caller)
				}
			}
			if len(runs) == 0 {
				continue
			}
			programs++
			if !main.deps[check] {
				sort.Strings(runs)
				t.Errorf("%s: %s runs connector Setup (%s) but does not link %s", goos, main.importPath, strings.Join(runs, ", "), check)
			}
		}
		if programs == 0 {
			t.Errorf("%s: no program runs connector Setup: the discovery is broken", goos)
		}
		t.Logf("%s: %d programs run connector Setup", goos, programs)
	}
}

// TestEveryConfigProgramLinksTheFullConfig pins the other half of the
// config split: internal/config checks a v8 document and migrates a config
// with what internal/config/fullconfig registers or links (the v8 schema
// check, the SQLite driver, the Rego module check), and fails where it is not
// linked. Every main package that links internal/config, on every OS, links
// it too, as each linked those libraries before the split; the hook is the
// one program that does not, and it never checks a v8 document or migrates.
func TestEveryConfigProgramLinksTheFullConfig(t *testing.T) {
	gotool := goToolOrSkip(t)
	const (
		module       = "github.com/defenseclaw/defenseclaw"
		cfg          = module + "/internal/config"
		check        = module + "/internal/config/fullconfig"
		registries   = module + "/internal/observability"
		hook         = module + "/cmd/defenseclaw-hook"
		sensorHelper = module + "/cmd/defenseclaw-sensor-helper"
	)
	files := moduleGoFiles(t)
	for _, goos := range []string{"linux", "darwin", "windows"} {
		programs := 0
		// Tagged mains too (GAP-1862: benchmarks/cmd/s7bench builds only
		// with -tags s7bench and was covered only through internal/gateway).
		for _, main := range mainPackages(t, gotool, goos, files) {
			deps := main.deps
			if !deps[cfg] {
				continue
			}
			programs++
			if main.importPath == hook || main.importPath == sensorHelper {
				if deps[check] {
					t.Errorf("%s: %s links %s", goos, hook, check)
				}
				continue
			}
			if !deps[check] {
				t.Errorf("%s: %s links internal/config but not %s", goos, main.importPath, check)
			}
			// The v8 observability compile refuses every source without the
			// registries internal/observability registers (GAP-1829).
			if !deps[registries] {
				t.Errorf("%s: %s links internal/config but not %s", goos, main.importPath, registries)
			}
		}
		// 13 programs linked internal/config on each OS at the split.
		if programs < 13 {
			t.Errorf("%s: go list found %d programs that link internal/config, want at least 13", goos, programs)
		}
		t.Logf("%s: %d programs link internal/config", goos, programs)
	}
}

// TestEveryIDEInventoryProgramLinksTheSQLiteDriver pins the driver that
// internal/inventory/ideplugins opens state.vscdb with and does not import
// (vscdb.go): every main package that links the IDE inventory, on every OS,
// links modernc.org/sqlite, except the hook, which never scans.
func TestEveryIDEInventoryProgramLinksTheSQLiteDriver(t *testing.T) {
	gotool := goToolOrSkip(t)
	const (
		module       = "github.com/defenseclaw/defenseclaw"
		inventory    = module + "/internal/inventory/ideplugins"
		driver       = "modernc.org/sqlite"
		hook         = module + "/cmd/defenseclaw-hook"
		sensorHelper = module + "/cmd/defenseclaw-sensor-helper"
	)
	files := moduleGoFiles(t)
	for _, goos := range []string{"linux", "darwin", "windows"} {
		programs := 0
		for _, main := range mainPackages(t, gotool, goos, files) {
			if main.importPath == hook || main.importPath == sensorHelper || !main.deps[inventory] {
				continue
			}
			programs++
			if !main.deps[driver] {
				t.Errorf("%s: %s links %s but not %s", goos, main.importPath, inventory, driver)
			}
		}
		if programs == 0 {
			t.Errorf("%s: go list found no program that links %s", goos, inventory)
		}
		t.Logf("%s: %d programs link the IDE inventory", goos, programs)
	}
}

// slimHookMaxBytes is the size budget of a release-flag build, the larger
// Windows build plus 2 MiB of room. DESIGN 16.5 test 2 named 45 MB for
// windows/amd64; W1 measured 47.7 MiB on Windows and the budget was 50 MiB
// through 1.0.11, when the hook stopped linking the JSON Schema library, the
// config migration's SQLite driver and Rego parser (internal/config/fullconfig):
// 40.8 MiB (42,789,888 bytes) on Windows and 36.7 MiB on Linux with the
// OpenShell SDK at github.com/ai-openshell/sdk-go v0.1.9 (rel-1-0-10:GAP-1773),
// against 144-151 MB for the full-CLI main. The hook
// stopped linking the observability pipeline, its generated registries, the
// redaction runtime and OpenTelemetry (rel-1-0-10:GAP-1829): 39,928,832 bytes on
// Windows and 35,459,234 on Linux, 3.1 MiB less on each. The CEL compiler of the rule loader stays:
// the hook links it so that a pinned custom pack sets the outage mode exactly
// as the gateway reads it (rel-1-0-10:GAP-0603). A change that needs more
// than the room left here adds a heavy library to every agent tool call.
//
// 1.0.11 DET111 (DET111 ruling a, 2026-11-24): the effects frontends of the
// one-read redesign grew the Windows hook to 45,191,680 bytes at T23c
// 08e285b2a6 and 45,381,632 at T23d (Linux 40,972,450), past 43 MiB. The
// budget is 44 MiB for 1.0.11; hook p99 (DET111 bar piece d) stays the
// latency gate, and the diet of what DET111 added is rel-1-0-10:GAP-2169.
// Owner OK 2026-11-28 (GAP-2169): 44 MiB stays the Windows hook budget for
// 1.0.11 with no trim; the release-flag Windows hook measures 45,905,408 bytes.
//
// AIFW-38915 (#1485) raised main's budget to 52 MiB because main's hook still
// embedded the telemetry tables it grew. The 1.0.11 hook does not link them
// (GAP-1829): with #1485 merged it measures 42,870,784 bytes on Windows,
// 38,359,202 on Linux and 35,959,906 on darwin/arm64, so 44 MiB stays.
const slimHookMaxBytes = 36 << 20

func TestSlimHookSizeBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the hook for two platforms")
	}
	if runtime.GOOS == "windows" {
		// A native Windows run measures the defenseclaw-hook.exe the native
		// build shipped next to the test binaries (built with the release
		// flags, as the Linux run cross-builds it). Without one it builds the
		// hook itself with the release flags when the go tool and the module
		// source are there (the GitHub windows-native job, a native host with
		// a toolchain); it skips only when it can do neither
		// (rel-1-0-10:GAP-1830). The Linux run still checks both builds.
		if exe := slimHookPrebuiltWindowsExe(t); exe != "" {
			slimHookCheckBudget(t, "windows", "amd64", exe)
			return
		}
		if _, err := exec.LookPath("go"); err != nil {
			t.Skipf("no prebuilt defenseclaw-hook.exe and no go tool to build one: set %s, or have the native build ship it at the root of its zip", slimHookPrebuiltExeEnv)
		}
		slimHookBuildAndCheck(t, goToolOrSkip(t), slimHookReleaseTargets[0])
		return
	}
	if runtime.GOOS != "linux" {
		// One check is enough: the Linux run cross-builds both targets.
		t.Skip("the size budget is checked on Linux, for the Windows and Linux builds")
	}
	gotool := goToolOrSkip(t)
	for _, target := range slimHookReleaseTargets {
		t.Run(target.goos, func(t *testing.T) {
			slimHookBuildAndCheck(t, gotool, target)
		})
	}
}

// slimHookReleaseTargets are the release-flag hook builds the budget covers;
// the Windows build comes first.
var slimHookReleaseTargets = []slimHookTarget{
	{"windows", "amd64", "-s -w -H=windowsgui"},
	{"linux", "amd64", "-s -w"},
}

type slimHookTarget struct{ goos, goarch, ldflags string }

func slimHookBuildAndCheck(t *testing.T, gotool string, target slimHookTarget) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "defenseclaw-hook")
	cmd := exec.Command(gotool, "build", "-trimpath", "-buildvcs=false", "-ldflags", target.ldflags, "-o", out, ".")
	cmd.Env = append(os.Environ(), "GOOS="+target.goos, "GOARCH="+target.goarch, "CGO_ENABLED=0")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, output)
	}
	slimHookCheckBudget(t, target.goos, target.goarch, out)
}

func slimHookCheckBudget(t *testing.T, goos, goarch, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() > slimHookMaxBytes {
		t.Fatalf("%s/%s defenseclaw-hook is %d bytes, budget %d", goos, goarch, info.Size(), slimHookMaxBytes)
	}
	t.Logf("%s/%s: %d bytes", goos, goarch, info.Size())
}

// TestSlimHookEmbedsStayLF checks that every text file the windows/amd64
// hook embeds (go:embed) keeps LF on a Windows checkout: .gitattributes sets
// eol=lf (or -text) for it. The release builds the Windows hook on Linux from
// LF bytes, while the Windows Native CI checks the tree out with
// core.autocrlf=true and builds the hook from CRLF copies of the policies,
// guardrail packs and the env var registry: 35,328 bytes more than the hook
// the release ships, past slimHookMaxBytes at rel/1.0.11 45dcb7815d
// (rel-1-0-10:GAP-2327). A new embedded text file needs its own line there.
func TestSlimHookEmbedsStayLF(t *testing.T) {
	gotool := goToolOrSkip(t)
	gitTool, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not on PATH")
	}
	top, err := exec.Command(gitTool, "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Skipf("not a git work tree: %v", err)
	}
	// git resolves links in the top level; go list reports the folder as
	// reached, so a checkout behind a link (macOS /tmp) compares both resolved.
	root, err := filepath.EvalSymlinks(filepath.Clean(strings.TrimSpace(string(top))))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(gotool, "list", "-deps", "-f", "{{if .EmbedFiles}}{{.Dir}}|{{join .EmbedFiles \"|\"}}{{end}}", ".")
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	var embedded []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Split(strings.TrimSpace(line), "|")
		if len(fields) < 2 {
			continue
		}
		dir, err := filepath.EvalSymlinks(fields[0])
		if err != nil {
			t.Fatal(err)
		}
		rel, err := filepath.Rel(root, dir)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue // module cache: not checked out by this tree
		}
		for _, name := range fields[1:] {
			embedded = append(embedded, filepath.ToSlash(filepath.Join(rel, name)))
		}
	}
	// Only tracked files: a checkout converts what it writes, and the OpenClaw
	// plugin build syncs untracked (ignored) files into an embedded folder.
	gitZ := func(args ...string) []string {
		t.Helper()
		run := exec.Command(gitTool, append([]string{"--literal-pathspecs"}, args...)...)
		run.Dir = root
		out, err := run.Output()
		if err != nil {
			t.Fatalf("git %s: %v", args[0], err)
		}
		return strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	}
	var texts []string
	for _, file := range gitZ(append([]string{"ls-files", "-z", "--"}, embedded...)...) {
		if file == "" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(file)))
		if err != nil {
			t.Fatal(err)
		}
		// git's auto text detection: a NUL byte in the first 8000 bytes is binary.
		if head := data[:min(len(data), 8000)]; strings.IndexByte(string(head), 0) < 0 {
			texts = append(texts, file)
		}
	}
	if len(texts) == 0 {
		t.Fatal("go list found no tracked embedded text file in the hook")
	}
	// check-attr -z prints path NUL attribute NUL value NUL per attribute.
	attrs := gitZ(append([]string{"check-attr", "-z", "text", "eol", "--"}, texts...)...)
	keepsLF := map[string]bool{}
	for i := 0; i+2 < len(attrs); i += 3 {
		file, name, value := attrs[i], attrs[i+1], attrs[i+2]
		if (name == "eol" && value == "lf") || (name == "text" && value == "unset") {
			keepsLF[file] = true
		}
	}
	for _, file := range texts {
		if !keepsLF[file] {
			t.Errorf("defenseclaw-hook embeds %s, which a Windows checkout turns CRLF: add \"%s text eol=lf\" to .gitattributes", file, file)
		}
	}
	t.Logf("%d embedded text files keep LF", len(texts))
}

// slimHookPrebuiltExeEnv names the prebuilt Windows hook executable a native
// run measures. Without it the run looks for defenseclaw-hook.exe in the folders
// above the test's own, where the native build zip carries it (its root).
const slimHookPrebuiltExeEnv = "DEFENSECLAW_SLIM_HOOK_EXE"

// slimHookPrebuiltWindowsExe returns the prebuilt hook a native Windows run
// measures, or "" when there is none.
func slimHookPrebuiltWindowsExe(t *testing.T) string {
	t.Helper()
	if exe := os.Getenv(slimHookPrebuiltExeEnv); exe != "" {
		return exe
	}
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		candidate := filepath.Join(dir, "defenseclaw-hook.exe")
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
		dir = filepath.Dir(dir)
	}
	return ""
}

// slimHookForbiddenEntry returns the slimHookForbidden entry dep matches,
// or "" when none does or an allowed entry covers dep more specifically. The
// connector hook runtime is allowed below internal/gateway/, but a forbidden
// entry that names a package below it (the OpenClaw plugin config check,
// internal/gateway/connector/openclawschema) still wins (GAP-1862: the
// allowed prefix used to exempt it).
func slimHookForbiddenEntry(dep string) string {
	allowed := slimHookAllowedEntry(dep)
	for _, bad := range slimHookForbidden {
		matches := dep == bad || (strings.HasSuffix(bad, "/") && strings.HasPrefix(dep, bad))
		if matches && len(strings.TrimSuffix(bad, "/")) > len(allowed) {
			return bad
		}
	}
	return ""
}

// slimHookAllowedEntry returns the longest slimHookAllowed entry that
// covers dep: the package itself, or a package below it (only the exact
// package for the guardrail entries), or "" for none.
func slimHookAllowedEntry(dep string) string {
	best := ""
	for _, allowed := range slimHookAllowed {
		if (dep == allowed || (!strings.Contains(allowed, "/guardrail/") && strings.HasPrefix(dep, allowed+"/"))) && len(allowed) > len(best) {
			best = allowed
		}
	}
	return best
}

func TestSlimHookForbiddenEntryWinsOverABroaderAllow(t *testing.T) {
	for dep, want := range map[string]bool{
		linkTestModule + "/internal/gateway/connector/openclawschema": true,
		linkTestModule + "/internal/gateway/connector":                false,
		linkTestModule + "/internal/gateway/connector/hookproto":      false,
		linkTestModule + "/internal/gateway":                          true,
		linkTestModule + "/internal/gateway/router":                   true,
		linkTestModule + "/internal/guardrail/bounded":                false,
		linkTestModule + "/internal/guardrail/bounded/x":              true,
		linkTestModule + "/internal/sandbox/packs":                    false,
		linkTestModule + "/internal/sandbox/egress":                   false,
		linkTestModule + "/internal/sandbox/nestguard":                true,
		linkTestModule + "/internal/sandbox/openshell":                true,
		linkTestModule + "/internal/sandbox/openshell/manager":        true,
		linkTestModule + "/internal/sandboxreg":                       false,
		"github.com/santhosh-tekuri/jsonschema/v6":                    true,
	} {
		if got := slimHookForbiddenEntry(dep) != ""; got != want {
			t.Errorf("slimHookForbiddenEntry(%s) forbidden = %v, want %v", dep, got, want)
		}
	}
}

// TestSlimHookDependencyBoundary locks out regressions that pull
// internal/guardrail (CEL, ANTLR4, protobuf, scanner) or heavy
// internal/gateway/connector setup/embed symbols back into defenseclaw-hook.
func TestSlimHookDependencyBoundary(t *testing.T) {
	gotool := goToolOrSkip(t)

	// 1. cmd/defenseclaw-hook must not directly import internal/gateway/connector.
	for _, goos := range []string{"linux", "darwin", "windows"} {
		cmd := exec.Command(gotool, "list", "-f", `{{join .Imports " "}}`, ".")
		cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s go list imports: %v", goos, err)
		}
		for _, imp := range strings.Fields(string(out)) {
			if imp == linkTestModule+"/internal/gateway/connector" {
				t.Errorf("%s: cmd/defenseclaw-hook directly imports %s; use internal/connectorsurface instead", goos, imp)
			}
		}
	}

	// 2. cmd/defenseclaw-hook must not transitively import CEL, ANTLR4,
	// protobuf, internal/guardrail, semantic/semanticpb, or internal/scanner.
	forbiddenPrefixes := []string{
		"github.com/google/cel-go/",
		"github.com/antlr4-go/",
		"google.golang.org/protobuf/",
		"cel.dev/expr",
		linkTestModule + "/internal/guardrail/semantic",
		linkTestModule + "/internal/scanner",
	}
	for _, goos := range []string{"linux", "darwin", "windows"} {
		cmd := exec.Command(gotool, "list", "-deps", ".")
		cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s go list -deps: %v", goos, err)
		}
		for _, dep := range strings.Fields(string(out)) {
			if dep == linkTestModule+"/internal/guardrail" {
				t.Errorf("%s: defenseclaw-hook transitively imports %s", goos, dep)
			}
			for _, prefix := range forbiddenPrefixes {
				if dep == prefix || strings.HasPrefix(dep, prefix) {
					t.Errorf("%s: defenseclaw-hook transitively imports forbidden %s", goos, dep)
				}
			}
		}
	}

	// 3. Built defenseclaw-hook must not link connector registries, Setup/Teardown,
	// or embedded hook/shim/openclaw template filesystems.
	if testing.Short() {
		return
	}
	out := filepath.Join(t.TempDir(), "defenseclaw-hook")
	build := exec.Command(gotool, "build", "-trimpath", "-buildvcs=false", "-o", out, ".")
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, output)
	}
	symbols, err := exec.Command(gotool, "tool", "nm", out).Output()
	if err != nil {
		t.Fatalf("go tool nm: %v", err)
	}
	const connPrefix = linkTestModule + "/internal/gateway/connector."
	forbiddenSyms := []string{
		connPrefix + "NewDefaultRegistry",
		connPrefix + "newBuiltinConnectors",
		connPrefix + "hookFS",
		connPrefix + "shimFS",
		connPrefix + "openClawExtensionFS",
	}
	for _, line := range strings.Split(string(symbols), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		name := fields[len(fields)-1]
		for _, bad := range forbiddenSyms {
			if name == bad {
				t.Errorf("defenseclaw-hook links heavy connector symbol %s", name)
			}
		}
		if strings.HasPrefix(name, connPrefix+"(*") &&
			(strings.HasSuffix(name, ").Setup") || strings.HasSuffix(name, ").Teardown")) {
			t.Errorf("defenseclaw-hook links connector lifecycle method %s", name)
		}
	}
}
