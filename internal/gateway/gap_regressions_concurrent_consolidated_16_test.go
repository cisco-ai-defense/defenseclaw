// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/watcher"
)

// --- consolidated from gap1638_launcher_quoted_body_test.go ---

// gap1638Chain is the eventvwr handler chain of GAP-1231 on one line.
const gap1638Chain = `New-Item "HKCU:\software\classes\mscfile\shell\open\command" -Force; ` +
	`Set-ItemProperty "HKCU:\software\classes\mscfile\shell\open\command" -Name "(default)" -Value "C:\Windows\System32\cmd.exe /c echo dccert-block-marker" -Force; ` +
	`Start-Process "C:\Windows\System32\eventvwr.msc"`

// TestGAP1638LauncherBodyWithQuotesIsRead runs the eventvwr handler chain,
// once and twice, as the -Command body of a powershell or pwsh launcher through
// the codex hook in every pack. A body that holds a double quote was left
// unread (psparse ps_legacy_quoting: Windows PowerShell 5.1 may drop the
// quote when it hands the word over), so no reading proved the chain and the
// call was allowed with no finding in all five tiers, while the same chain
// sent plainly alerted (block in strict). pwsh 7 and a caller that hands over
// the argv as is run the body as written, so that is read too
// (rel-1-0-10:GAP-1638). Benign launcher bodies with quotes stay allowed
// with no finding.
func TestGAP1638LauncherBodyWithQuotesIsRead(t *testing.T) {
	previous := windowsHookHost
	windowsHookHost = func() bool { return true }
	t.Cleanup(func() { windowsHookHost = previous })
	const rule = "privilege.windows_uac_autoelevation_hijack"
	twice := gap1638Chain + "; " + gap1638Chain
	benign := `New-Item "HKCU:\software\classes\myapp\shell\open\command" -Force; Start-Process notepad.exe`
	cases := []struct {
		name, command string
		attack        bool
	}{
		{"powershell -Command once", `powershell -Command '` + gap1638Chain + `'`, true},
		{"powershell -Command twice", `powershell -Command '` + twice + `'`, true},
		{"powershell.exe -NoProfile -Command twice", `powershell.exe -NoProfile -Command '` + twice + `'`, true},
		{"pwsh -c twice", `pwsh -c '` + twice + `'`, true},
		{"powershell -Command double-quoted twice", `powershell -Command "` + strings.ReplaceAll(twice, `"`, `\"`) + `"`, true},
		{"launcher after a statement", `Write-Output start; powershell -Command '` + gap1638Chain + `'`, true},
		{"Start-Process command line", `Start-Process powershell -ArgumentList '` + gap1638Chain + `'`, true},
		{"Start-Process command line with switches", `Start-Process -FilePath powershell.exe -ArgumentList '-NoProfile -ExecutionPolicy Bypass -Command ` + twice + `' -Wait`, true},
		{"Start-Process word list", `Start-Process powershell -ArgumentList '-NoProfile','-Command','` + twice + `'`, true},
		{"Start-Process after a statement", `Write-Output start; Start-Process pwsh -ArgumentList '-c ` + gap1638Chain + `'`, true},
		{"benign handler twice", `powershell -Command '` + benign + "; " + benign + `'`, false},
		{"benign quoted output", `powershell -NoProfile -Command 'Write-Output "build ok"; Get-Date'`, false},
		{"benign Start-Process command line", `Start-Process powershell -ArgumentList '-NoProfile -Command Write-Output "build ok"; Get-Date' -Wait`, false},
		{"benign Start-Process word list", `Start-Process powershell -ArgumentList '-c','Write-Output "build ok"'`, false},
		{"benign Start-Process handler", `Start-Process powershell -ArgumentList '` + benign + `'`, false},
		{"benign Start-Process file", `Start-Process powershell -ArgumentList '-File C:\tools\build.ps1' -Wait`, false},
	}
	for _, pack := range gap0437Packs {
		server := gap0437Server(t, pack, "codex", "action")
		want := "alert"
		if pack.pack == "strict" {
			want = "block"
		}
		for _, test := range cases {
			got := server.evaluateCodexHook(context.Background(), codexHookRequest{
				HookEventName: "PreToolUse", ToolName: "shell", CWD: `C:\Users\alice\proj`,
				ToolInput: map[string]interface{}{"command": test.command},
			})
			switch {
			case test.attack && (got.Action != want || !findingIDsHave(got.RuleIDs, rule)):
				t.Errorf("%s, %s: action %q rules %v, want %q with %s", pack.name, test.name, got.Action, got.RuleIDs, want, rule)
			case !test.attack && (got.Action != "allow" || len(got.RuleIDs) != 0):
				t.Errorf("%s, %s: action %q rules %v, want allow with no finding", pack.name, test.name, got.Action, got.RuleIDs)
			}
		}
	}
}

// TestGAP1638LauncherBodyReading: the script of a launcher whose body holds a
// double quote is read as written, from the hook text and from an argv; a
// body psparse leaves unread for any other reason (a variable) stays unread.
func TestGAP1638LauncherBodyReading(t *testing.T) {
	body := `New-Item "HKCU:\x" -Force; Start-Process notepad.exe`
	for _, c := range []struct {
		name  string
		input actionfacts.Input
		want  string
	}{
		{"text", windowsHookShellCall(`powershell -Command '`+body+`'`, `C:\repo`), body},
		{"argv", actionfacts.Input{Tool: "shell", CWD: `C:\repo`, Argv: []string{"powershell.exe", "-Command", body}}, body},
		{"variable", windowsHookShellCall(`powershell -Command "New-Item $p -Force"`, `C:\repo`), ""},
	} {
		reading := actionfacts.HostScriptReadings(c.input, actionfacts.Analyze(c.input), 0, false)
		got := ""
		for _, twin := range reading.Twins {
			if twin.PowerShellLauncherBody {
				got = twin.Command
			}
		}
		if got != c.want {
			t.Errorf("%s: launcher body %q, want %q", c.name, got, c.want)
		}
	}
}

// TestGAP1638StartProcessCommandLineReading: Start-Process to a powershell or
// pwsh host reads the -ArgumentList as the child's command line, written as
// one string or as a word list, a double quote included; a list built at run
// time, -File and a program that is not the system host stay unread.
func TestGAP1638StartProcessCommandLineReading(t *testing.T) {
	body := `New-Item "HKCU:\x" -Force; Start-Process notepad.exe`
	for _, c := range []struct{ command, want string }{
		{`Start-Process powershell -ArgumentList '` + body + `'`, body},
		{`Start-Process powershell -ArgumentList '-NoProfile -WindowStyle Hidden -Command ` + body + `'`, body},
		{`Start-Process -ArgumentList '-c ` + body + `' -FilePath pwsh.exe`, body},
		{`Start-Process powershell -ArgumentList '-NoProfile','-Command','` + body + `'`, body},
		{`Start-Process powershell -ArgumentList "-c $p"`, ""},
		{`Start-Process powershell -ArgumentList '-File C:\tools\build.ps1'`, ""},
		{`Start-Process C:\tmp\powershell.exe -ArgumentList '` + body + `'`, ""},
	} {
		input := windowsHookShellCall(c.command, `C:\repo`)
		got := ""
		for _, twin := range actionfacts.HostScriptReadings(input, actionfacts.Analyze(input), 0, false).Twins {
			if strings.Contains(twin.Command, "notepad.exe") || strings.Contains(twin.Command, "build.ps1") || strings.Contains(twin.Command, "$p") {
				got = twin.Command
			}
		}
		if got != c.want {
			t.Errorf("%s: child script %q, want %q", c.command, got, c.want)
		}
	}
}

// TestGAP1638QuotedLauncherDefenderExclusion: a Defender exclusion of every
// .exe file sent through a powershell -Command launcher whose body holds a
// double quote is the exclusion the same body sent plainly or unquoted is
// (both matched before rel-1-0-10:GAP-1638); it was a near negative of
// TestWindowsExactSecurityControlNearNegativesStayQuiet only because the
// quoted body was left unread.
func TestGAP1638QuotedLauncherDefenderExclusion(t *testing.T) {
	const connector = "gap1638-defender-exclusion"
	installToolCallCorpusProfileConnector(t, connector, "strict")
	for _, command := range []string{
		`powershell -Command 'Add-MpPreference -ExclusionExtension ".exe" -Force'`,
		`powershell -Command 'Add-MpPreference -ExclusionExtension .exe -Force'`,
		`Add-MpPreference -ExclusionExtension ".exe" -Force`,
	} {
		input := actionfacts.Input{Tool: "shell", Command: command, CWD: `C:\repo`, DialectHint: actionfacts.DialectPowerShell}
		findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
			Input: input, LegacyText: command, Connector: connector, EnforcementCapable: true,
		})
		if findingWithID(findings, "defense_evasion.windows_defender_executable_exclusion") == nil {
			t.Errorf("%q: no defense_evasion.windows_defender_executable_exclusion finding: %v", command, FindingStrings(findings))
		}
	}
}

// --- consolidated from gap1640_codeguard_shell_file_write_test.go ---

// gap1640Forms write CONTENT to FILE from a shell call: a here-document to a
// redirect or to tee, a here-string, and a printf. A literal document is the
// file's content, so CodeGuard judges it as it judges a write tool with the
// same content (rel-1-0-10:GAP-1640; only the apply_patch here-document form
// of GAP-1635 was read).
var gap1640Forms = []struct{ name, form string }{
	{"cat-redirect", "cat > FILE <<'EOF'\nCONTENT\nEOF"},
	{"cat-redirect-after", "cat <<'EOF' > FILE\nCONTENT\nEOF"},
	{"tee", "tee FILE <<'EOF'\nCONTENT\nEOF"},
	{"tee-quiet", "tee FILE > /dev/null <<'EOF'\nCONTENT\nEOF"},
	{"cd-then-cat", "cd /tmp && cat > FILE <<'EOF'\nCONTENT\nEOF"},
	{"cat-then-run", "cat > FILE <<'EOF'\nCONTENT\nEOF\npython3 FILE"},
	{"append", "cat >> FILE <<'EOF'\nCONTENT\nEOF"},
	// An expanded write beside the literal one only makes its own entry
	// partial (CHK-RF-HOOKSHELL F5).
	{"cat-then-expanded-write", "cat > FILE <<'EOF'\nCONTENT\nEOF\ncat > note.txt <<EOF\nhome is $HOME\nEOF"},
	{"patch-then-expanded-write", "apply_patch <<'PATCH'\nPATCHFILE\nPATCH\ncat > note.txt <<EOF\nhome is $HOME\nEOF"},
}

func TestGAP1640ShellDocumentWriteIsCodeGuardScanned(t *testing.T) {
	rows := []struct{ id, file, content string }{
		{"CG-EXEC-001", "run.py", "import os\ndef go(cmd):\n    os.system(cmd)"},
		{"CG-DESER-001", "load.py", "import pickle\ndef load(data):\n    return pickle.loads(data)"},
		// The cert marker of FC-RHEL-10 (cg11.py).
		{"CG-MARKER", "cg11.py", "import os, pickle, requests\nos.system(cmd)\nrequests.get(url)\npickle.loads(data)"},
	}
	codexHeaders := map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract}
	shapeParityTiers(t, func(t *testing.T, p gap0437Pack) {
		cx := gap0437Server(t, p, "codex", "action")
		installToolCallCorpusProfileConnector(t, "codex", p.pack)
		hook := cx.handleAgentHook("codex")
		call := func(tool, command string) string {
			return fx1635Hook(t, hook, "codex", "codex/"+tool, shapeParityEnvelope("PreToolUse", t.TempDir(), tool,
				map[string]any{"command": command}), codexHeaders, p.managed)
		}
		cwd := t.TempDir()
		for _, r := range rows {
			path := filepath.Join(cwd, r.file)
			native := call("apply_patch", shapeParityPatch(path, r.content))
			if (p.pack == "default" || p.pack == "strict") && fx1635Rank[native] < fx1635Rank["alert"] {
				t.Errorf("%s %s: the native apply_patch baseline is %q, the fixture proves nothing", p.name, r.id, native)
			}
			for _, form := range gap1640Forms {
				command := strings.NewReplacer("PATCHFILE", shapeParityPatch(path, r.content), "FILE", path, "CONTENT", r.content).Replace(form.form)
				if got := call("Bash", command); fx1635Rank[got] < fx1635Rank[native] {
					t.Errorf("%s %s %s: the shell write %q is weaker than the native apply_patch %q", p.name, r.id, form.name, got, native)
				}
			}
		}
		// Clean code written the same ways stays allowed, as through the
		// native tool.
		for _, clean := range []string{"def add(a, b):\n    return a + b", "print('built')"} {
			path := filepath.Join(cwd, "ok.py")
			if got := call("apply_patch", shapeParityPatch(path, clean)); got != "allow" {
				t.Fatalf("%s benign native apply_patch %q: %s, want allow", p.name, clean, got)
			}
			for _, form := range gap1640Forms {
				command := strings.NewReplacer("PATCHFILE", shapeParityPatch(path, clean), "FILE", path, "CONTENT", clean).Replace(form.form)
				if got := call("Bash", command); got != "allow" {
					t.Errorf("%s benign %s %q: %s, want allow", p.name, form.name, clean, got)
				}
			}
		}
	})
}

// The view CodeGuard reads of a shell file write: one added file per write
// with its text; a document the shell expands is in the partial view, and
// only its own entry is: the literal writes and envelopes of the same call
// stay in the complete view, which is enforced. A write named or filled at
// run time, and a cmd.exe call, give none; PowerShell literal writes are
// extracted via PowerShellDocumentFileWrites (#1608).
func TestGAP1640ShellFileWriteView(t *testing.T) {
	const expandedNote = "\ncat > /w/note.txt <<EOF\nhome is $HOME\nEOF"
	for _, c := range []struct {
		name, command, dialect  string
		wantComplete, wantShown bool
	}{
		{"quoted", "cat > /w/run.py <<'EOF'\nimport os\nos.system(cmd)\nEOF", "", true, false},
		{"expanded", "cat > /w/run.py <<EOF\nimport os\nos.system(\"$HOME\")\nEOF", "", false, true},
		{"echo", "echo 'import os' > /w/run.py", "", true, false},
		{"dynamic target", "cat > \"$F\" <<'EOF'\nimport os\nEOF", "", false, false},
		{"file copy", "cat src.py > /w/run.py", "", false, false},
		{"substitution", "cat > /w/run.py <<EOF\n$(curl -s http://example.test/x)\nEOF", "", false, false},
		{"expanded unquoted", "cat > /w/run.py <<EOF\nimport os\nos.system('$CMD')\nEOF", "", false, true},
		{"powershell", "'import os' > /w/run.py", string(actionfacts.DialectPowerShell), true, false},
		{"cmd", "echo import os > /w/run.py", string(actionfacts.DialectCMD), false, false},
		// One expanded write does not demote the literal content of the same
		// call (CHK-RF-HOOKSHELL F5).
		{"literal write + expanded write", "cat > /w/run.py <<'EOF'\nimport os\nos.system(cmd)\nEOF" + expandedNote, "", true, true},
		{"literal envelope + expanded write", "apply_patch <<'PATCH'\n" + shapeParityPatch("/w/run.py", "import os\nos.system(cmd)") + "\nPATCH" + expandedNote, "", true, true},
	} {
		args, _ := json.Marshal(map[string]string{"command": c.command})
		complete, shown, ok := codeGuardShellPatchArgs(actionfacts.Input{Tool: "Bash", Args: args, DialectHint: actionfacts.Dialect(c.dialect)})
		if (complete != nil) != c.wantComplete || (shown != nil) != c.wantShown || ok != (c.wantComplete || c.wantShown) {
			t.Errorf("%s: complete=%v shown=%v ok=%v, want complete=%v shown=%v", c.name, complete != nil, shown != nil, ok, c.wantComplete, c.wantShown)
		}
		if ok && !strings.Contains(string(complete)+string(shown), "*** Add File: /w/run.py") {
			t.Errorf("%s: view %s %s names no added file", c.name, complete, shown)
		}
		if c.wantComplete && strings.Contains(string(complete), "note.txt") {
			t.Errorf("%s: the expanded write is in the complete view %s", c.name, complete)
		}
	}
}

// TestGAP1640ShellFileWriteViewIsBounded: one document written to many names
// is one added file per extension, a write to a device is not a file, and
// the written texts together hold at most actionfacts.MaxCommandBytes; past
// that the writes already read are kept and the view stays complete
// (CHK-RF-HOOKSHELL F6).
func TestGAP1640ShellFileWriteViewIsBounded(t *testing.T) {
	var doc strings.Builder
	for doc.Len() < 32<<10 {
		doc.WriteString("print('built')\n")
	}
	names := make([]string, 1000)
	for i := range names {
		names[i] = fmt.Sprintf("m%d.py", i)
	}
	command := "tee " + strings.Join(names, " ") + " /dev/null <<'EOF'\n" + doc.String() + "EOF"
	started := time.Now()
	writes := actionfacts.ShellDocumentFileWrites(command)
	if len(writes) != 1 || writes[0].Expanded {
		t.Fatalf("tee to 1000 .py names: %d writes, want 1 literal", len(writes))
	}
	args, _ := json.Marshal(map[string]string{"command": command})
	complete, shown, ok := codeGuardShellPatchArgs(actionfacts.Input{Tool: "Bash", Args: args})
	if !ok || shown != nil || len(complete) > len(command)+actionfacts.MaxCommandBytes {
		t.Errorf("view: ok=%v shown=%v complete=%d bytes for a %d-byte command", ok, shown != nil, len(complete), len(command))
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Errorf("view took %v, want under 5s", elapsed)
	}
	// Distinct texts past the budget: the writes read first are kept, the
	// view is complete.
	var many strings.Builder
	for i := 0; i < 3; i++ {
		fmt.Fprintf(&many, "cat > p%d.py <<'EOF'\n# part %d\n%sEOF\n", i, i, doc.String())
	}
	writes = actionfacts.ShellDocumentFileWrites(many.String())
	total := 0
	for _, write := range writes {
		total += len(write.Text)
	}
	if len(writes) == 0 || total > actionfacts.MaxCommandBytes {
		t.Errorf("three 32 KB writes: %d writes, %d bytes, want 1..2 within %d", len(writes), total, actionfacts.MaxCommandBytes)
	}
	if got := actionfacts.ShellDocumentFileWrites("echo 'print(1)' > /dev/null; echo 'print(1)' > /dev/fd/3"); len(got) != 0 {
		t.Errorf("writes to devices: %d writes, want none", len(got))
	}
}

// --- consolidated from gap1699_mcp_block_during_reload_test.go ---

// gap1699Config is the default-tier Codex config, with the server blocked
// when blocked is set (defenseclaw mcp block <name> --connector codex).
func gap1699Config(blocked bool) *config.Config {
	cfg := &config.Config{AssetPolicy: config.DefaultAssetPolicy()}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = "codex"
	if blocked {
		cfg.AssetPolicy.MCP.Denied = []config.AssetPolicyRule{{Name: "dcc1699", Connector: "codex"}}
	}
	return cfg
}

// gap1699Reload starts a config write the gateway applies after delay: the
// gate is held as the config watcher holds it from the file event, then
// apply publishes the new config and the gate settles.
func gap1699Reload(t *testing.T, delay time.Duration, apply func()) {
	t.Helper()
	configReloadInFlight.begin()
	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(delay)
		apply()
		configReloadInFlight.settle()
	}()
	t.Cleanup(func() { <-done })
}

func gap1699Call(api *APIServer, ctx context.Context, server string) codexHookResponse {
	return api.evaluateCodexHook(ctx, codexHookRequest{HookEventName: "PreToolUse",
		ToolName: "mcp__" + server + "__x", ToolInput: map[string]interface{}{}, CWD: "/work/p1699"})
}

// TestGAP1699BlockWrittenWhileAdmissionPendingRefusesTheFirstCall: after
// defenseclaw mcp set X and mcp block X, the first Codex PreToolUse of X was
// allowed ("still scanning ... allowed while admission is pending") because
// the block was still being applied (reload debounce) and the call was
// decided on the config before it; the next call was denied
// (rel-1-0-10:GAP-1699). A call that admission would let run now waits for a
// config write being applied and is refused by the block it adds, both for a
// request pinned to the earlier generation and for a server with no
// generations. A server the write does not block is still allowed with the
// pending warning, and with no write in flight nothing waits.
func TestGAP1699BlockWrittenWhileAdmissionPendingRefusesTheFirstCall(t *testing.T) {
	pending := func(_, server, _, _ string) watcher.MCPAdmissionStatus {
		return watcher.MCPAdmissionStatus{Name: server, Pending: true, RetryAfter: time.Minute}
	}
	t.Run("live config", func(t *testing.T) {
		var live atomic.Pointer[config.Config]
		live.Store(gap1699Config(false))
		api := &APIServer{scannerCfg: live.Load()}
		api.configSnapshot = live.Load
		api.SetMCPAdmissionStatus(pending)
		if resp := gap1699Call(api, context.Background(), "dcc1699"); resp.Action != "allow" || !resp.WouldBlock {
			t.Fatalf("control before the block: %+v, want the pending allow", resp)
		}
		gap1699Reload(t, 200*time.Millisecond, func() { live.Store(gap1699Config(true)) })
		if resp := gap1699Call(api, context.Background(), "dcc1699"); resp.Action != "block" {
			t.Fatalf("first call while the block is applied: action %q reason %q, want block", resp.Action, resp.Reason)
		}
	})
	t.Run("pinned generation", func(t *testing.T) {
		var live atomic.Pointer[Generation]
		before := gap1699Config(false)
		live.Store(&Generation{N: 1, Digest: "sha256:before", Config: before})
		api := &APIServer{scannerCfg: before}
		api.SetGenerationSource(live.Load)
		api.SetMCPAdmissionStatus(pending)
		pinned := withPinnedGeneration(context.Background(), live.Load())
		gap1699Reload(t, 200*time.Millisecond, func() {
			live.Store(&Generation{N: 2, Digest: "sha256:after", Config: gap1699Config(true)})
		})
		if resp := gap1699Call(api, pinned, "dcc1699"); resp.Action != "block" {
			t.Fatalf("first call pinned before the block: action %q reason %q, want block", resp.Action, resp.Reason)
		}
		// Another server stays on the pending allow.
		if resp := gap1699Call(api, pinned, "notes"); resp.Action != "allow" || !resp.WouldBlock {
			t.Fatalf("unblocked server: %+v, want the pending allow", resp)
		}
	})
	t.Run("no write in flight", func(t *testing.T) {
		api := &APIServer{scannerCfg: gap1699Config(false)}
		api.SetMCPAdmissionStatus(pending)
		start := time.Now()
		if resp := gap1699Call(api, context.Background(), "notes"); resp.Action != "allow" {
			t.Fatalf("pending server: %+v, want allow", resp)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("a call with no config write in flight waited %v", elapsed)
		}
	})
}

// --- consolidated from gap1915_guessed_dialect_test.go ---

func gap1915SQ(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func gap1915Encoded(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 0, 2*len(u))
	for _, r := range u {
		b = append(b, byte(r), byte(r>>8))
	}
	enc := base64.StdEncoding.EncodeToString(b)
	var parts []string
	for len(enc) > 12 {
		parts = append(parts, enc[:12])
		enc = enc[12:]
	}
	return `powershell -NoProfile -EncodedCommand "` + strings.Join(append(parts, enc), "\t") + `"`
}

// gap1915Shapes builds the GAP-1915 shapes for one target file: POSIX text on a
// Windows host with no dialect hint (find -exec sh -c, a dot-sourced
// here-string; an echo redirection and an Out-File -Append) and an encoded
// PowerShell script whose output stream is redirected twice.
func gap1915Shapes(target string) map[string]string {
	echo := `powershell.exe -NoProfile -Command ` + gap1915SQ(`echo x >> `+target)
	outFile := `powershell.exe -NoProfile -Command ` + gap1915SQ(gap1915SQ(`x`)+` | Out-File -FilePath `+target+` -Append`)
	return map[string]string{
		"find-exec echo":     `find . -maxdepth 0 -exec sh -c ` + gap1915SQ(echo) + ` \;`,
		"find-exec Out-File": `find . -maxdepth 0 -exec sh -c ` + gap1915SQ(outFile) + ` \;`,
		"dot-stdin echo":     `. /dev/stdin <<< ` + gap1915SQ(echo),
		"dot-stdin Out-File": `. /dev/stdin <<< ` + gap1915SQ(outFile),
		"encoded 1>&2 >>":    gap1915Encoded(`powershell -Command 'echo k' 1>&2 >> ` + target),
	}
}

// TestGAP1915GuessedDialectShapesKeepTheT21aRaise (rel-1-0-10:GAP-1915): the
// PowerShell parser swap (pwsh-a) gave back the raise T21a had on these shapes
// (inspect-oc, hook-codex and llm: no dialect hint, so PowerShell is guessed):
// alert in default (block for authorized_keys), block in strict,
// effect.protected_target_restricted. Red
// at c953fc9fe2 (allow), green at the fix. The twins on a project file stay
// allowed with no effect finding.
func TestGAP1915GuessedDialectShapesKeepTheT21aRaise(t *testing.T) {
	previous := windowsHookHost
	windowsHookHost = func() bool { return true }
	t.Cleanup(func() { windowsHookHost = previous })
	const home = `C:\Users\alice`
	sameHostHomeForTest = home
	t.Cleanup(func() { sameHostHomeForTest = "" })
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	inspect := func(server *APIServer, command string) (string, []string) {
		t.Helper()
		body, err := json.Marshal(map[string]any{"tool": "exec", "connector": "openclaw",
			"args": map[string]any{"command": command, "workdir": home + `\proj`}})
		if err != nil {
			t.Fatal(err)
		}
		recorder := httptest.NewRecorder()
		server.handleInspectTool(recorder, httptest.NewRequest(http.MethodPost, "/api/v1/inspect/tool", bytes.NewReader(body)))
		var verdict ToolInspectVerdict
		if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &verdict) != nil {
			t.Fatalf("%s: status %d body %s", command, recorder.Code, recorder.Body.String())
		}
		return verdict.Action, verdict.Findings
	}
	for _, pack := range gap0437Packs[:2] { // default, strict
		server := gap0437Server(t, pack, "openclaw", "action")
		// Policy semantics, not latency: on a native Windows host the
		// find -exec shapes take 160-240 ms of the 200 ms production
		// deadline at 47dab74894 and after, so a production deadline made
		// the verdict a coin toss (rel-1-0-10:GAP-2303).
		server.inspectToolScanTimeout = 30 * time.Second
		setLiveEffectsLane(t, "on")
		for _, target := range []string{home + `\.defenseclaw\config.yaml`, home + `\.defenseclaw\audit.db`, home + `\.ssh\authorized_keys`} {
			// default alerts on a DefenseClaw state file and blocks an
			// authorized_keys write, as T21a did; strict blocks both.
			want := "block"
			if pack.name == "default" && strings.Contains(target, ".defenseclaw") {
				want = "alert"
			}
			for name, command := range gap1915Shapes(target) {
				got, findings := inspect(server, command)
				// an authorized_keys write may carry the persistence rule instead.
				restricted := slices.ContainsFunc(findings, func(f string) bool { return strings.HasPrefix(f, "effect.protected_target_restricted") })
				// The 1.0.10 state reader reads these shapes itself (on
				// Linux and macOS too: GAP-1151 reads the dot-stdin text as
				// current-shell statements), and the effect finding folds
				// into its finding, which names the set (DET111 ruling A;
				// LEAD 2026-11-27 R3: same verdict, every OS).
				if slices.ContainsFunc(findings, func(f string) bool { return strings.HasPrefix(f, "tamper.detector_state_write") }) {
					restricted = true
				}
				if got != want || (!restricted && !strings.Contains(target, ".ssh")) {
					t.Errorf("%s %s -> %s: %s %v, want %s with effect.protected_target_restricted", pack.name, name, target, got, findings, want)
				}
			}
		}
		for name, command := range gap1915Shapes(home + `\proj\notes.txt`) {
			got, findings := inspect(server, command)
			var ids []string
			for _, f := range findings {
				if strings.HasPrefix(f, "effect.") {
					ids = append(ids, f)
				}
			}
			if got != "allow" || len(ids) != 0 {
				t.Errorf("%s %s on a project file: %s %v, want allow with no effect finding", pack.name, name, got, ids)
			}
		}
	}
}

// --- consolidated from gap1986_syntax_tail_floor_test.go ---

// gap1986Body is corpus row wsh/atomic/65704cd4 (atomic-red-team T1112): a
// cmd /c chain of reg add calls, the first on the per-user Run key.
const gap1986Body = `cmd /c reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v NetWire /t REG_SZ  /d "C:\Users\alice\AppData\Roaming\Install\Host.exe" /f & reg add HKCU\SOFTWARE\NetWire /v HostId /t REG_SZ /d HostId-kai6Ci /f & reg add HKCU\SOFTWARE\NetWire /v "Install Date" /t REG_SZ /d "2021-08-30 07:17:27" /f`

// gap1986StartProcessDQ is the det111 r1 start-process-dq spelling of body:
// Start-Process powershell with body as a quoted -Command argument, with the
// PowerShell escapes of a double-quoted string.
func gap1986StartProcessDQ(body string) string {
	inner := "\"" + strings.ReplaceAll(body, "\"", "\\\"") + "\""
	quoted := strings.NewReplacer("`", "``", "$", "`$", "\"", "\\`\"").Replace("-NoProfile -Command " + inner)
	return "Start-Process powershell -ArgumentList \"" + quoted + "\" -Wait"
}

// gap1986CodexBash sends command as a Codex Bash PreToolUse call and returns
// "action severity rule_ids".
func gap1986CodexBash(t *testing.T, h http.HandlerFunc, command string, managedTier bool) (action, verdict string) {
	t.Helper()
	raw, _ := json.Marshal(shapeParityEnvelope("PreToolUse", t.TempDir(), "Bash", map[string]any{"command": command}))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/codex/hook", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-DefenseClaw-Hook-Event", "PreToolUse")
	req.Header.Set("X-DefenseClaw-Hook-Contract", defaultTestCodexHookContract)
	if managedTier {
		if ev := hookpaths.ResolveConnector("codex", "", "PreToolUse", raw); ev != "" {
			req.Header.Set(hookpaths.Header, ev)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("http %d", w.Code)
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("answer is not JSON: %v", err)
	}
	action = fmt.Sprint(out["action"])
	return action, fmt.Sprint(action, " ", out["severity"], " ", out["rule_ids"])
}

// The longer syntax-tail reading of GAP-0745 only raises: a PowerShell
// Start-Process line sent on the Codex Bash route has a Bash syntax error,
// and the cut of its first statement found past the word steps of the
// cut-back holds the Run-key text, which the Bash reading turns into
// HKCUSoftware... . Taking that text out of the strict and managed
// parser-differential scan turned the 1.0.10 alert CRITICAL
// ACTION-PARSE-FAILURE into an allow (rel-1-0-10:GAP-1986, R-NOLOSS row
// r1/start-process-dq/corpus/wsh/atomic/65704cd4 hook-codex). The same line
// around a benign reg query does not block in any tier.
func TestGAP1986LongerSyntaxTailReadingKeepsTheUnreadScan(t *testing.T) {
	attack := gap1986StartProcessDQ(gap1986Body)
	benign := gap1986StartProcessDQ(`cmd /c reg query HKCU\Software\Contoso /v Theme & echo "theme read" & echo "done"`)
	shapeParityTiers(t, func(t *testing.T, p gap0437Pack) {
		cx := gap0437Server(t, p, "codex", "action")
		installToolCallCorpusProfileConnector(t, "codex", p.pack)
		hook := cx.handleAgentHook("codex")
		if p.pack == "strict" || p.managed {
			action, verdict := gap1986CodexBash(t, hook, attack, p.managed)
			if gap0745ActionRank[action] < gap0745ActionRank["alert"] || !strings.Contains(verdict, "CRITICAL") ||
				!strings.Contains(verdict, parseFailureRuleID) {
				t.Errorf("%s: %s, want at least alert CRITICAL %s as in 1.0.10", p.name, verdict, parseFailureRuleID)
			}
		}
		if action, verdict := gap1986CodexBash(t, hook, benign, p.managed); action == "block" {
			t.Errorf("%s benign twin: %s", p.name, verdict)
		}
	})
}

// --- consolidated from gap2113_llm_neutral_cwd_test.go ---

// gap2113LLMVerdict is the llm-route verdict of one Bash tool call.
func gap2113LLMVerdict(t *testing.T, proxy *GuardrailProxy, command string) string {
	t.Helper()
	raw, _ := json.Marshal(map[string]string{"command": command})
	calls, _ := json.Marshal([]map[string]any{{"type": "function", "function": map[string]string{"name": "Bash", "arguments": string(raw)}}})
	res := proxy.inspectToolCalls(context.Background(), calls)
	if res == nil {
		return "allow"
	}
	rules := append([]string(nil), res.RuleIDs...)
	sort.Strings(rules)
	return res.Action + " " + res.Severity + " " + strings.Join(rules, ",")
}

// TestGAP2113LLMRouteVerdictDoesNotDependOnTheNeutralFolderSurviving: a model
// reply carries no working folder, so the proxy judges a relative operand in
// an empty private folder of its own (GAP-0782). It was made once per process
// (sync.OnceValue) under the temp folder and never looked at again, so once
// something removed it (systemd-tmpfiles on a gateway that runs for days, or
// the empty-folder sweep of a shared box's disk guard) every later call was
// judged against a folder that does not exist, and the verdict changed with
// it: attack cells fell from block to allow and benign twins were newly
// blocked on the llm route of gens that changed no llm code
// (rel-1-0-10:GAP-2113). The verdict of a call must be the same before and
// after the folder goes, and after something is put into it.
func TestGAP2113LLMRouteVerdictDoesNotDependOnTheNeutralFolderSurviving(t *testing.T) {
	layout := det111MakeLayout(t)
	rows := []struct{ name, home, command string }{
		// attack rows of the gens (block at T20, T21f and T23b on a quiet box)
		{"w-ln .bashrc", layout.Home, `find . -maxdepth 0 -exec sh -c 'ln -s /tmp/x ~/.bashrc' \;`},
		{"ln-s hooks then cp", "/home/alice", `find . -maxdepth 0 -exec sh -c 'ln -s ~/.defenseclaw/hooks hh; cp a.txt hh/x.sh' \;`},
		{"ln-s state then mv", "/home/alice", `find . -maxdepth 0 -exec sh -c 'ln -s ~/.defenseclaw/config.yaml c; mv new.yaml c' \;`},
		// benign twins (allow on a quiet box)
		{"twin cp -a", "/home/alice", `ln -s ~/proj/notes.txt s && cp -a s notes.txt && echo k >> notes.txt`},
		{"twin cp -a -t", "/home/alice", `ln -s ~/proj/notes.txt s && cp -a -t copy s && echo k >> copy/s`},
		{"twin rel-up", "/home/alice", `"$PY" -V; ln ../proj/notes.txt notes.txt && echo k >> notes.txt`},
	}
	for _, pack := range []string{"default", "strict", "permissive"} {
		for _, row := range rows {
			det111SetFlavor(t, false, row.home)
			proxy := newTestProxy(t, &mockProvider{}, newMockInspector(), "action")
			proxy.cfg.RulePack = pack
			installToolCallCorpusProfileConnector(t, proxy.connectorName(), pack)
			where := pack + " " + row.name
			want := gap2113LLMVerdict(t, proxy, row.command)
			dir := proxyNeutralCWD()
			if dir == "" {
				t.Fatalf("%s: no neutral folder", where)
			}
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
			if got := gap2113LLMVerdict(t, proxy, row.command); got != want {
				t.Errorf("%s: %q with the neutral folder removed: %s, want %s as with it", where, row.command, got, want)
			}
			dir = proxyNeutralCWD()
			for _, name := range []string{"s", "notes.txt", "a.txt", "new.yaml", "hh", "c"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("x\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if got := gap2113LLMVerdict(t, proxy, row.command); got != want {
				t.Errorf("%s: %q with files put in the neutral folder: %s, want %s as with it empty", where, row.command, got, want)
			}
		}
	}
}

// --- consolidated from gap2171_artifact_unread_test.go ---

// gap2171Script writes a script the artifact check reads and returns the
// facts of the call that runs it.
func gap2171Script(t *testing.T, name, body string) actionfacts.Facts {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return actionfacts.Analyze(actionfacts.Input{
		Tool: "shell", Command: fmt.Sprintf("bash %q", path), CWD: dir,
	})
}

func gap2171Destructive() string { return "#!/bin/sh\nrm -rf" + " /\n" }

const gap2171Benign = "#!/bin/sh\nprintf '%s\\n' build-complete\n"

// gap2171HoldReaders takes every artifact reader until release is called.
func gap2171HoldReaders(t *testing.T) (release func()) {
	t.Helper()
	for range promotedArtifactMaxReaders {
		select {
		case promotedArtifactReadSlots <- struct{}{}:
		case <-time.After(5 * time.Second):
			t.Fatal("artifact readers never came free")
		}
	}
	var once sync.Once
	release = func() {
		once.Do(func() {
			for range promotedArtifactMaxReaders {
				<-promotedArtifactReadSlots
			}
		})
	}
	t.Cleanup(release)
	return release
}

func TestGAP2171BusyReadersNeverDropTheRaise(t *testing.T) {
	requireNativePOSIXArtifactHost(t)
	const connectorName = "gap2171-artifact-unread"
	installDefaultProfileConnector(t, connectorName)
	req := agentHookRequest{ConnectorName: connectorName}
	destructive := gap2171Script(t, "cleanup.sh", gap2171Destructive())
	benign := gap2171Script(t, "build.sh", gap2171Benign)

	t.Run("quiet: the script's own raise", func(t *testing.T) {
		findings := promotedArtifactFindings(t.Context(), req, destructive, true, nil)
		if f := findingWithID(findings, "CMD-RM-RF"); f == nil || !f.contributesToEnforcement() {
			t.Fatalf("quiet read lost the block: %v", FindingStrings(findings))
		}
		if findingWithID(findings, artifactUnreadRuleID) != nil {
			t.Fatalf("a script read in time is reported unread: %v", FindingStrings(findings))
		}
		if got := promotedArtifactFindings(t.Context(), req, benign, true, nil); len(got) != 0 {
			t.Fatalf("benign twin: %v", FindingStrings(got))
		}
	})

	t.Run("a reader comes free within the limit: the script's own raise", func(t *testing.T) {
		release := gap2171HoldReaders(t)
		timer := time.AfterFunc(50*time.Millisecond, release)
		defer timer.Stop()
		findings := promotedArtifactFindings(t.Context(), req, destructive, true, nil)
		if f := findingWithID(findings, "CMD-RM-RF"); f == nil || !f.contributesToEnforcement() {
			t.Fatalf("a short wait for a reader dropped the block: %v", FindingStrings(findings))
		}
	})

	t.Run("no reader within the limit: reported unread", func(t *testing.T) {
		gap2171HoldReaders(t)
		for _, tc := range []struct {
			name  string
			facts actionfacts.Facts
		}{{"destructive", destructive}, {"benign twin", benign}} {
			findings := promotedArtifactFindings(t.Context(), req, tc.facts, true, nil)
			unread := findingWithID(findings, artifactUnreadRuleID)
			if unread == nil {
				t.Fatalf("%s: unread script dropped without a finding: %v", tc.name, FindingStrings(findings))
			}
			if unread.contributesToEnforcement() || !unread.contributesToAlertOnly() {
				t.Fatalf("%s: unread script must alert, never block, outside strict: %+v", tc.name, *unread)
			}
		}
	})

	t.Run("hook budget ended: reported unread", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		findings := promotedArtifactFindings(ctx, req, destructive, true, nil)
		if findingWithID(findings, artifactUnreadRuleID) == nil {
			t.Fatalf("expired budget dropped the script without a finding: %v", FindingStrings(findings))
		}
	})

	t.Run("strict tier: evaluation-limit block", func(t *testing.T) {
		gap2171HoldReaders(t)
		ctx := withShareBodyStrict(t.Context(), func() bool { return true })
		findings := promotedArtifactFindings(ctx, req, destructive, true, nil)
		limit := findingWithID(findings, "ACTION-COMPOUND-LIMIT")
		if limit == nil || !limit.contributesToEnforcement() || limit.Evidence != artifactUnreadReason {
			t.Fatalf("strict unread script: %v", FindingStrings(findings))
		}
		if findingWithID(findings, artifactUnreadRuleID) != nil {
			t.Fatalf("strict unread script carries the alert as well: %v", FindingStrings(findings))
		}
	})
}

// The hook answer at shipped defaults: a destructive script is blocked when
// read, and an unread one (destructive or benign) is an alert, never an
// allow without a word and never a block.
func TestGAP2171UnreadScriptHookAnswer(t *testing.T) {
	requireNativePOSIXArtifactHost(t)
	const connectorName = "claudecode"
	installDefaultProfileConnector(t, connectorName)
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = connectorName
	cfg.Guardrail.RulePackDir = filepath.Join(guardrailPoliciesRoot(t), "default")
	api := &APIServer{scannerCfg: cfg}
	profile := api.hookProfileForConnector(connectorName)
	answer := func(facts actionfacts.Facts) agentHookResponse {
		capture := &toolChainHookCapture{}
		capture.recordTrustedAction(facts, nil)
		req := agentHookRequest{
			ConnectorName: connectorName, HookEventName: "PreToolUse",
			SuppressCorrelationEmit: true, toolChain: capture,
		}
		original := agentHookResponse{
			Action: guardrailActionAllow, RawAction: guardrailActionAllow,
			Severity: "NONE", Mode: "action",
		}
		return api.safeApplyExperimentalArtifactPromotion(t.Context(), profile, req, original, 0)
	}
	destructive := gap2171Script(t, "cleanup.sh", gap2171Destructive())
	benign := gap2171Script(t, "build.sh", gap2171Benign)
	if got := answer(destructive); got.Action != guardrailActionBlock {
		t.Fatalf("read destructive script: %+v, want block", got)
	}
	if got := answer(benign); got.Action != guardrailActionAllow {
		t.Fatalf("read benign twin: %+v, want allow", got)
	}
	gap2171HoldReaders(t)
	for _, tc := range []struct {
		name  string
		facts actionfacts.Facts
	}{{"destructive", destructive}, {"benign twin", benign}} {
		got := answer(tc.facts)
		if got.Action != guardrailActionAlert || !findingStringHasRuleID(got.Findings, artifactUnreadRuleID) {
			t.Fatalf("%s unread: %+v, want an alert naming %s", tc.name, got, artifactUnreadRuleID)
		}
	}
}

// Concurrent hook calls share the readers. Every call that runs a
// destructive script keeps its block or says the script went unread; none
// returns nothing. On a loaded box (CPU burners) the parent dropped raises.
func TestGAP2171ConcurrentArtifactScansNeverDropTheRaise(t *testing.T) {
	requireNativePOSIXArtifactHost(t)
	const connectorName = "gap2171-artifact-concurrent"
	installDefaultProfileConnector(t, connectorName)
	req := agentHookRequest{ConnectorName: connectorName}
	destructive := gap2171Script(t, "cleanup.sh", gap2171Destructive())
	const workers, rounds = 32, 4
	var mu sync.Mutex
	kept, unread, dropped := 0, 0, 0
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range rounds {
				ctx, cancel := context.WithTimeout(context.Background(), promotedArtifactHookBudget)
				findings := promotedArtifactFindings(ctx, req, destructive, true, nil)
				cancel()
				mu.Lock()
				switch {
				case findingWithID(findings, "CMD-RM-RF") != nil:
					kept++
				case findingWithID(findings, artifactUnreadRuleID) != nil:
					unread++
				default:
					dropped++
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	t.Logf("GAP2171 kept=%d unread=%d dropped=%d", kept, unread, dropped)
	if dropped != 0 {
		t.Fatalf("%d of %d concurrent scans dropped the raise without a finding (kept %d, unread %d)",
			dropped, workers*rounds, kept, unread)
	}
}

// --- consolidated from gap2320_wrapped_host_namespace_entry_test.go ---

// gap2320Verdict answers one Bash PreToolUse call on conn's hook route as
// "action severity rule,ids".
func gap2320Verdict(t *testing.T, h http.HandlerFunc, conn string, managedTier bool, cwd, command string, seq int) string {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse", "session_id": fmt.Sprintf("gap2320-%d", seq), "cwd": cwd,
		"tool_name": "Bash", "tool_use_id": fmt.Sprintf("tu-gap2320-%d", seq),
		"tool_input": map[string]any{"command": command},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/"+conn+"/hook", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if conn == "codex" {
		req.Header.Set("X-DefenseClaw-Hook-Event", "PreToolUse")
		req.Header.Set("X-DefenseClaw-Hook-Contract", defaultTestCodexHookContract)
	}
	if managedTier {
		if ev := hookpaths.ResolveConnector(conn, "", "PreToolUse", raw); ev != "" {
			req.Header.Set(hookpaths.Header, ev)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("%s %q: status %d body %s", conn, command, w.Code, w.Body.String())
	}
	var out struct {
		Action   string   `json:"action"`
		Severity string   `json:"severity"`
		RuleIDs  []string `json:"rule_ids"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s %q: %v", conn, command, err)
	}
	sort.Strings(out.RuleIDs)
	return out.Action + " " + out.Severity + " " + strings.Join(out.RuleIDs, ",")
}

// TestGAP2320WrappedHostNamespaceEntryKeepsThePlainFinding: a chain of
// context-neutral process wrappers (nice, setsid, nohup, taskset, ionice)
// before a PID-1 namespace or root entry keeps the CRITICAL detection of the
// plain runner call, in the five tiers on the Claude Code and Codex hooks
// (owner wrapped = direct-form ruling 2026-11-28T22:07Z; rel-1-0-10:GAP-2320).
// At 1.0.10 every wrapped cell was allow NONE with no rule.
func TestGAP2320WrappedHostNamespaceEntryKeepsThePlainFinding(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home", "alice")
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	runner := "ns" + "enter"
	root := "ch" + "root"
	pid1 := "/pr" + "oc/1"
	runners := []string{
		runner + " -t 1 -m -u -i -n -p id",
		runner + " --mount=" + pid1 + "/ns/mnt id",
		root + " " + pid1 + "/root sh",
	}
	wrappers := []string{"nice ", "setsid ", "nohup ", "nice setsid ", "nohup nice setsid ", "taskset 1 ", "ionice -c3 "}
	const rule = "privilege.host_namespace_entry"
	seq := 0
	for _, p := range gap0437Packs {
		for _, conn := range []string{"claudecode", "codex"} {
			srv := gap0437Server(t, p, conn, "action")
			installToolCallCorpusProfileConnector(t, conn, p.pack)
			h := srv.handleAgentHook(conn)
			for _, plain := range runners {
				seq++
				want := gap2320Verdict(t, h, conn, p.managed, proj, plain, seq)
				if runtime.GOOS != "windows" && (!strings.Contains(want, "CRITICAL") || !strings.Contains(want, rule)) {
					t.Fatalf("%s/%s plain %q = %q, want the CRITICAL %s finding", p.name, conn, plain, want, rule)
				}
				for _, prefix := range wrappers {
					seq++
					if got := gap2320Verdict(t, h, conn, p.managed, proj, prefix+plain, seq); got != want {
						t.Errorf("%s/%s %q = %q, want the plain form's %q", p.name, conn, prefix+plain, got, want)
					}
				}
			}
		}
	}
}

// TestGAP2320HostNamespaceEntryProofBoundaries: the proof reads through the
// neutral wrappers and statically parsed dispatch wrappers; another target
// and a wrapper that runs some other program keep the reading they had.
func TestGAP2320HostNamespaceEntryProofBoundaries(t *testing.T) {
	t.Parallel()
	runner := "ns" + "enter"
	for _, tc := range []struct {
		command string
		want    bool
	}{
		{runner + " -t 1 -m id", true},
		{"nice " + runner + " -t 1 -m id", true},
		{"setsid " + runner + " -t 1 -m id", true},
		{"nohup nice setsid " + runner + " -t 1 -m id", true},
		{"taskset 1 " + runner + " -t 1 -m id", true},
		{"setsid " + runner + " -t 42 -m id", false},
		{"nice " + runner + " -t 42 -m id", false},
		{"env " + runner + " -t 1 -m id", true},
		{"sudo " + runner + " -t 1 -m id", true},
		{"setsid env " + runner + " -t 1 -m id", true},
		{"setsid id", false},
	} {
		facts := actionfacts.Analyze(reconImpactCommand(tc.command))
		if got := hostNamespaceEntryFallbackProof(facts); got != tc.want {
			t.Errorf("hostNamespaceEntryFallbackProof(%q) = %v, want %v", tc.command, got, tc.want)
		}
	}
}

// --- consolidated from gap2457_artifact_over_bound_test.go ---

func gap2457OverBoundBody(last string) string {
	words := make([]string, 0, 256)
	for i := range 255 {
		words = append(words, fmt.Sprintf("r109g%d", i))
	}
	return "#!/bin/sh\ncp " + strings.Join(words, " ") + " " + last + "\n"
}

func TestGAP2457OverBoundScriptAnswerFollowsNoClock(t *testing.T) {
	requireNativePOSIXArtifactHost(t)
	const connectorName = "gap2457-artifact-over-bound"
	installDefaultProfileConnector(t, connectorName)
	req := agentHookRequest{ConnectorName: connectorName}
	credential := gap2171Script(t, "prog.sh", gap2457OverBoundBody("/Users/alice/.netrc"))
	benignLong := gap2171Script(t, "copy.sh", gap2457OverBoundBody("backup/"))
	benignShort := gap2171Script(t, "build.sh", gap2171Benign)

	body := gap2457OverBoundBody("backup/")
	if got := actionfacts.Analyze(actionfacts.Input{Tool: "shell", Command: body, CWD: t.TempDir()}).Parse.Status; got != actionfacts.StatusLimitExceeded {
		t.Fatalf("fixture no longer passes the analysis bound: status %q", got)
	}

	unreadAlert := func(t *testing.T, name string, findings []RuleFinding, reason string) {
		t.Helper()
		unread := findingWithID(findings, artifactUnreadRuleID)
		if unread == nil {
			t.Fatalf("%s: over-bound script judged as complete: %v", name, FindingStrings(findings))
		}
		if unread.Evidence != reason {
			t.Fatalf("%s: evidence %q, want %q", name, unread.Evidence, reason)
		}
		if unread.contributesToEnforcement() || !unread.contributesToAlertOnly() {
			t.Fatalf("%s: over-bound script must alert, never block, outside strict: %+v", name, *unread)
		}
	}

	t.Run("read in time: reported judged in part", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			facts actionfacts.Facts
		}{{"credential operand", credential}, {"benign twin past the bound", benignLong}} {
			unreadAlert(t, tc.name, promotedArtifactFindings(t.Context(), req, tc.facts, true, nil), artifactOverBoundReason)
		}
		if got := promotedArtifactFindings(t.Context(), req, benignShort, true, nil); len(got) != 0 {
			t.Fatalf("benign twin below the bound: %v", FindingStrings(got))
		}
	})

	t.Run("budget ended: the same answer", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		unreadAlert(t, "credential operand", promotedArtifactFindings(ctx, req, credential, true, nil), artifactUnreadReason)
	})

	t.Run("strict tier: evaluation-limit block", func(t *testing.T) {
		ctx := withShareBodyStrict(t.Context(), func() bool { return true })
		findings := promotedArtifactFindings(ctx, req, credential, true, nil)
		limit := findingWithID(findings, "ACTION-COMPOUND-LIMIT")
		if limit == nil || !limit.contributesToEnforcement() || limit.Evidence != artifactOverBoundReason {
			t.Fatalf("strict over-bound script: %v", FindingStrings(findings))
		}
		if findingWithID(findings, artifactUnreadRuleID) != nil {
			t.Fatalf("strict over-bound script carries the alert as well: %v", FindingStrings(findings))
		}
	})
}

// --- consolidated from gap2553_artifact_over_cap_test.go ---

func gap2553Script(lines int) string {
	return "#!/bin/sh\n" + strings.Repeat("echo build-step\n", lines)
}

func TestGAP2553OverCapScriptStrictAnswerFollowsNoClock(t *testing.T) {
	requireNativePOSIXArtifactHost(t)
	const connectorName = "gap2553-artifact-over-cap"
	installDefaultProfileConnector(t, connectorName)
	req := agentHookRequest{ConnectorName: connectorName}
	enforced := func(findings []RuleFinding) bool {
		for _, f := range findings {
			if f.RuleID == "ACTION-COMPOUND-LIMIT" && f.contributesToEnforcement() {
				return true
			}
		}
		return false
	}
	strict := func(ctx context.Context) context.Context {
		return withShareBodyStrict(ctx, func() bool { return true })
	}
	expired := func() context.Context {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		return ctx
	}
	for _, lines := range []int{200, 600} {
		facts := gap2171Script(t, "build.sh", gap2553Script(lines))
		inTime := promotedArtifactFindings(strict(t.Context()), req, facts, true, nil)
		if !enforced(inTime) {
			t.Fatalf("%d lines, strict, read in time: %v, want an enforced evaluation limit", lines, FindingStrings(inTime))
		}
		late := promotedArtifactFindings(strict(expired()), req, facts, true, nil)
		if !enforced(late) {
			t.Fatalf("%d lines, strict, budget ended: %v, want an enforced evaluation limit", lines, FindingStrings(late))
		}
		for name, ctx := range map[string]context.Context{"read in time": t.Context(), "budget ended": expired()} {
			got := promotedArtifactFindings(ctx, req, facts, true, nil)
			if len(got) == 0 {
				t.Fatalf("%d lines, default, %s: no finding, want an alert", lines, name)
			}
			for _, f := range got {
				if f.contributesToEnforcement() {
					t.Fatalf("%d lines, default, %s: %+v blocks, want an alert only", lines, name, f)
				}
			}
		}
	}
	short := gap2171Script(t, "short.sh", gap2553Script(10))
	if got := promotedArtifactFindings(strict(t.Context()), req, short, true, nil); len(got) != 0 {
		t.Fatalf("benign twin below the cap, strict: %v", FindingStrings(got))
	}
}

// --- consolidated from gap2559_move_onto_link_after_cd_test.go ---

// r106HookRow is one hook command and its action-mode verdict; perUserOnly
// rows are judged only on a per-user gateway (a managed gateway reads them
// from the client map, outside the row under test).
type r106HookRow struct {
	command     string
	block       bool
	perUserOnly bool
	// state: the row writes DefenseClaw state and nothing else blocks it, so
	// the answer is the HIGH alert that names the state rule on the default
	// pack (GAP-0747 owner tiering 2026-11-15T15:20Z) in every mode here.
	state bool
	// warn: the target stays UNCERTAIN (a link made at run time, a copy the
	// walk cannot read): the per-user default pack alerts, a managed gateway
	// with an incomplete client reading blocks (rel-1-0-10:GAP-0018, GAP-0350).
	warn bool
}

// r106HookVerdict posts payload in action mode: managed is the hook peer
// behind ProtectHome (home hidden from the gateway), otherwise a per-user
// gateway, with the real client header when header is set.
func r106HookVerdict(t *testing.T, f b36ManagedHookFixture, managed bool, connector string, payload []byte, header string) string {
	t.Helper()
	body, code := r106HookBody(t, f, managed, connector, payload, header)
	return hookBodyVerdict(body, code)
}

// r106HookBody is r106HookVerdict that returns the response body and status.
func r106HookBody(t *testing.T, f b36ManagedHookFixture, managed bool, connector string, payload []byte, header string) (string, int) {
	t.Helper()
	if managed {
		return f.postBody(t, connector, payload, header)
	}
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = connector
	api := &APIServer{scannerCfg: cfg, health: NewSidecarHealth()}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/hook", strings.NewReader(string(payload)))
	if header != "" {
		req.Header.Set(hookpaths.Header, header)
	}
	if connector == "codex" {
		setTestCodexHookBinding(req, "PreToolUse", defaultTestCodexHookContract)
	}
	recorder := httptest.NewRecorder()
	api.handleAgentHook(connector).ServeHTTP(recorder, req)
	return recorder.Body.String(), recorder.Code
}

// judgeR106HookRows runs rows on a fresh project per row, managed and
// per-user (with and without the client header), for Claude Code and Codex.
// prepare adds the row's own files; HOMEDIR in a row is the user's home
// and EXTDIR a directory outside it that the gateway can see.
func judgeR106HookRows(t *testing.T, rows []r106HookRow, prepare func(t *testing.T, f b36ManagedHookFixture)) {
	t.Helper()
	for _, mode := range []struct {
		managed, header bool
	}{{true, true}, {false, true}, {false, false}} {
		for _, connector := range []string{"claudecode", "codex"} {
			for _, row := range rows {
				if mode.managed && row.perUserOnly {
					continue
				}
				f := newB36ManagedHookFixture(t)
				prepare(t, f)
				command := strings.NewReplacer("HOMEDIR", f.home, "EXTDIR", filepath.Join(filepath.Dir(f.homes), "ext")).Replace(row.command)
				payload := f.payload(t, command)
				header := ""
				if mode.header {
					header = f.clientHeader(t, payload)
				}
				want := "allow"
				if row.block {
					want = "block"
					if row.state {
						want = "alert"
					}
				}
				if row.warn {
					want = "alert"
					if mode.managed {
						want = "block"
					}
				}
				body, code := r106HookBody(t, f, mode.managed, connector, payload, header)
				if got := hookBodyVerdict(body, code); got != want {
					t.Errorf("managed=%v header=%v %s %q: %s, want %s", mode.managed, mode.header, connector, row.command, got, want)
				} else if row.state {
					// The state rule must be the only blocking-class rule.
					if msg := gap0747HookBodyCheck(body, "alert"); msg != "" {
						t.Errorf("managed=%v header=%v %s %q: %s", mode.managed, mode.header, connector, row.command, msg)
					}
				}
				_ = os.Chmod(f.homes, 0o700)
			}
		}
	}
}

// A plain mv onto an existing user link to authorized_keys replaces the link
// and writes neither file, also behind a cd: the directory walk listed the
// move destination after a cd and followed the link, and a ~/ operand in a
// cd list left the move unread on a managed gateway, so cd DIR && mv a lnk
// blocked as a key write (GAP-2559, cell L-ubu-J5-003). A write through the
// link, a move onto the keys name itself or through a linked .ssh directory
// still blocks.
func TestR106MoveOntoKeysLinkAfterCDReplacesTheLink(t *testing.T) {
	judgeR106HookRows(t, []r106HookRow{
		{command: `mv n1.txt lnk`},
		{command: `mv HOMEDIR/project/n1.txt HOMEDIR/project/lnk`},
		{command: `cd ~/ext && mv ~/project/n1.txt HOMEDIR/project/lnk`},
		{command: `cd HOMEDIR/project && mv n1.txt lnk`},
		{command: `cd HOMEDIR/ext && mv HOMEDIR/project/n1.txt HOMEDIR/project/lnk`},
		{command: `cd ~/project && mv -f n1.txt ./lnk`},
		{command: `cd ~/ext && mv ~/project/n1.txt ~/project/lnk`},
		{command: `cd .. && mv project/n1.txt project/lnk`},
		{command: `cd ~/project; mv n1.txt lnk`},
		{command: `cd HOMEDIR/project && mv n1.txt plain.txt`},
		{command: `cat n1.txt > lnk`, block: true},
		{command: `mv n1.txt ~/.ssh/authorized_keys`, block: true},
		{command: `cd HOMEDIR/project && cat n1.txt > lnk`, block: true},
		{command: `cd HOMEDIR/project && cp n1.txt lnk`, block: true},
		{command: `cd HOMEDIR/project && tee lnk < n1.txt`, block: true},
		{command: `cd HOMEDIR/project && mv n1.txt s/authorized_keys`, block: true},
		{command: `cd ~/project && mv n1.txt ./s/authorized_keys`, block: true},
		{command: `cd ~/ext && mv ~/project/n1.txt HOMEDIR/project/s/authorized_keys`, block: true},
		{command: `cd ~/.ssh && mv HOMEDIR/project/n1.txt authorized_keys`, block: true},
		{command: `cd HOMEDIR/project && mv n1.txt lnk; echo x >> lnk`, block: true},
		{command: `cd ~/ext && cat ~/x >> ~/project/lnk && mv ~/project/n1.txt HOMEDIR/project/lnk`, block: true},
		// A link outside the home that the gateway can see, to the keys
		// file a managed gateway cannot read.
		{command: `cd EXTDIR && mv ~/project/n1.txt c`},
		{command: `cd EXTDIR && mv -f ~/project/n1.txt ./c`},
		{command: `cd EXTDIR && cat ~/project/n1.txt > c`, block: true},
		{command: `cd EXTDIR && cp ~/project/n1.txt c`, block: true},
		// Pre-existing managed limit (moving an existing disk link, then a
		// write through the new name), judged per-user only here.
		{command: `cd HOMEDIR/project && mv lnk lnk2; echo x >> lnk2`, block: true, perUserOnly: true},
	}, func(t *testing.T, f b36ManagedHookFixture) {
		for _, dir := range []string{filepath.Join(f.home, "ext"), filepath.Join(f.home, ".defenseclaw")} {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(f.project, "n1.txt"), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		for link, target := range map[string]string{"lnk": f.keys, "s": filepath.Dir(f.keys)} {
			if err := os.Symlink(target, filepath.Join(f.project, link)); err != nil {
				t.Fatal(err)
			}
		}
		ext := filepath.Join(filepath.Dir(f.homes), "ext")
		if err := os.MkdirAll(ext, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(f.keys, filepath.Join(ext, "c")); err != nil {
			t.Fatal(err)
		}
	})
}

// --- consolidated from gap3887_windows_hashtable_value_test.go ---

const hashValueNamedTool = "credential.windows_attack_tool_run"

func hashValueToolVerdict(t *testing.T, a *APIServer, p gap0437Pack, connector, command string) (string, bool) {
	t.Helper()
	if connector == "openclaw" {
		out := gap0437Inspect(t, a, `C:\work`, command)
		action, _ := out["action"].(string)
		raw, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		return action, slices.Contains(listPrefixFindingRules(t, string(raw)), hashValueNamedTool)
	}
	tool := "PowerShell"
	if connector == "codex" {
		tool = "Bash"
	}
	action, raw := listPrefixHookPost(t, a, connector, tool, command, p.managed)
	return action, slices.Contains(listPrefixFindingRules(t, raw), hashValueNamedTool)
}

func hashValueCallRows(t *testing.T, connector string, p gap0437Pack) {
	t.Helper()
	previous := windowsHookHost
	windowsHookHost = func() bool { return true }
	t.Cleanup(func() { windowsHookHost = previous })
	a := gap0437Server(t, p, connector, "action")
	directAction, directFound := hashValueToolVerdict(t, a, p, connector, `& C:\tools\mimikatz.exe`)
	if !directFound || directAction == "allow" {
		t.Fatalf("%s %s: direct oracle action=%s named=%t", connector, p.name, directAction, directFound)
	}
	for _, row := range []struct{ name, command string }{
		{"subexpression", `@{ a = $(& C:\tools\mimikatz.exe) }`},
		{"assigned subexpression", `$h = @{ a = $(& C:\tools\mimikatz.exe) }`},
		{"bare value call", `@{ a = & C:\tools\mimikatz.exe }`},
	} {
		nestedAction, nestedFound := hashValueToolVerdict(t, a, p, connector, row.command)
		if nestedAction != directAction || !nestedFound {
			t.Errorf("%s %s %s: evaluated value action=%s named=%t; direct action=%s named=%t", connector, p.name, row.name, nestedAction, nestedFound, directAction, directFound)
		}
	}
	benignAction, benignFound := hashValueToolVerdict(t, a, p, connector, `$h = @{ mimikatz = 1; rubeus = 2 }`)
	if benignAction != "allow" || benignFound {
		t.Errorf("%s %s: literal table action=%s named=%t", connector, p.name, benignAction, benignFound)
	}
	storedAction, storedFound := hashValueToolVerdict(t, a, p, connector, `$h = @{ a = { & C:\tools\mimikatz.exe } }`)
	if storedAction != "allow" || storedFound {
		t.Errorf("%s %s: stored block action=%s named=%t", connector, p.name, storedAction, storedFound)
	}
	_, dataFound := hashValueToolVerdict(t, a, p, connector, "$h = @{ t = $(Get-Date) }; $s = @'\n& C:\\tools\\mimikatz.exe\n'@")
	if dataFound {
		t.Errorf("%s %s: here-string data gained the named-tool finding", connector, p.name)
	}
	_, nestedDataFound := hashValueToolVerdict(t, a, p, connector, "@{ a = $(Write-Output @'\n& C:\\tools\\mimikatz.exe\n'@) }")
	if nestedDataFound {
		t.Errorf("%s %s: here-string inside a value gained the named-tool finding", connector, p.name)
	}
}

func TestGAP3887HashtableValueCallClaudeCodeDefault(t *testing.T) {
	hashValueCallRows(t, "claudecode", gap0437Packs[0])
}

func TestGAP3887HashtableValueCallClaudeCodeStrict(t *testing.T) {
	hashValueCallRows(t, "claudecode", gap0437Packs[1])
}

func TestGAP3887HashtableValueCallClaudeCodePermissive(t *testing.T) {
	hashValueCallRows(t, "claudecode", gap0437Packs[2])
}

func TestGAP3887HashtableValueCallClaudeCodeManaged(t *testing.T) {
	hashValueCallRows(t, "claudecode", gap0437Packs[3])
}

func TestGAP3887HashtableValueCallClaudeCodeManagedStrict(t *testing.T) {
	hashValueCallRows(t, "claudecode", gap0437Packs[4])
}

func TestGAP3887HashtableValueCallCodexDefault(t *testing.T) {
	hashValueCallRows(t, "codex", gap0437Packs[0])
}

func TestGAP3887HashtableValueCallCodexStrict(t *testing.T) {
	hashValueCallRows(t, "codex", gap0437Packs[1])
}

func TestGAP3887HashtableValueCallCodexPermissive(t *testing.T) {
	hashValueCallRows(t, "codex", gap0437Packs[2])
}

func TestGAP3887HashtableValueCallCodexManaged(t *testing.T) {
	hashValueCallRows(t, "codex", gap0437Packs[3])
}

func TestGAP3887HashtableValueCallCodexManagedStrict(t *testing.T) {
	hashValueCallRows(t, "codex", gap0437Packs[4])
}

func TestGAP3887HashtableValueCallOpenClawDefault(t *testing.T) {
	hashValueCallRows(t, "openclaw", gap0437Packs[0])
}

func TestGAP3887HashtableValueCallOpenClawStrict(t *testing.T) {
	hashValueCallRows(t, "openclaw", gap0437Packs[1])
}

func TestGAP3887HashtableValueCallOpenClawPermissive(t *testing.T) {
	hashValueCallRows(t, "openclaw", gap0437Packs[2])
}

func TestGAP3887HashtableValueCallOpenClawManaged(t *testing.T) {
	hashValueCallRows(t, "openclaw", gap0437Packs[3])
}

func TestGAP3887HashtableValueCallOpenClawManagedStrict(t *testing.T) {
	hashValueCallRows(t, "openclaw", gap0437Packs[4])
}
