// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// fx12Inspect answers command as the OpenClaw exec tool through /inspect/tool
// in tier p, the route whose tool does not name its shell.
func fx12Inspect(t *testing.T, p gap0437Pack, cwd, command string) fx12Verdict {
	t.Helper()
	server := gap0437Server(t, p, "openclaw", "action")
	installToolCallCorpusProfileConnector(t, "openclaw", p.pack)
	server.inspectToolScanTimeout = time.Minute
	raw, err := json.Marshal(map[string]any{"tool": "exec", "connector": "openclaw",
		"args": map[string]any{"command": command, "workdir": cwd}})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, shapeParityInspectRoute, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	server.handleInspectTool(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("inspect: http %d %.300s", w.Code, w.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("inspect: answer %.300q: %v", w.Body.String(), err)
	}
	// /inspect/tool lists its rules as findings (det111Verdict).
	fields := strings.SplitN(det111Verdict(out), " ", 3)
	got := fx12Verdict{Action: fields[0], Severity: fields[1]}
	if len(fields) == 3 && fields[2] != "" {
		got.RuleIDs = strings.Split(fields[2], ",")
	}
	return got
}

// TestGrammarPlacedCallKeepsWhatItsEarlierReadingProves: a cmd /c IF ... line
// joined by & to a takeown, an icacls and a copy /Y of cmd.exe over an
// accessibility binary is valid PowerShell 7 and no POSIX shell reads it, so
// the grammar rule places it in PowerShell. Read only as PowerShell, its last
// statement is a Copy-Item with three operands and proves nothing, so on the
// routes whose tool does not name its shell (OpenClaw exec through
// /inspect/tool, Cursor, Devin, Kiro) the call fell from the alert or block of
// the release on persistence.windows_accessibility_feature_hijack to allow.
// The reading the call had before the grammar rule is kept as a twin, and what
// it proves by a rule stays: the action is the one of the release on every
// route and tier. The benign twins of the same shape stay allowed: the twin
// adds no alert or block to them, at most the audit record of the part its
// reading could not read, as in the release
// (TestGrammarPlacedCallKeepsTheAlertsOfItsEarlierReading).
func TestGrammarPlacedCallKeepsWhatItsEarlierReadingProves(t *testing.T) {
	fx12WindowsHost(t)
	system := `C:\Windows\System32\`
	replace := func(binary string) string {
		target := system + binary + ".exe"
		return "cmd /c IF NOT EXIST " + system + binary + "_backup.exe (copy " + target + " " + system + binary + "_backup.exe) ELSE ( pushd )" +
			" & takeown /F " + target + " /A & icacls " + target + " /grant Administrators:F /t & copy /Y " + system + "cmd.exe " + target
	}
	const rule = "persistence.windows_accessibility_feature_hijack"
	attacks := []string{replace("utilman"), replace("sethc")}
	benign := []struct{ name, command string }{
		{"if-exist copy then copy", `cmd /c IF NOT EXIST C:\work\a.txt (copy C:\work\b.txt C:\work\a.txt) ELSE ( pushd ) & copy /Y C:\work\b.txt C:\work\c.txt`},
		{"if-exist mkdir then a read grant", `cmd /c IF NOT EXIST C:\work\out (mkdir C:\work\out) ELSE ( pushd ) & icacls C:\work\out /grant Users:R & copy /Y C:\work\b.txt C:\work\out\b.txt`},
		{"powershell assignment", "$x = 1; Get-Date 2>$null"},
	}
	routes := fx12ShellRoutes()
	shapeParityTiers(t, func(t *testing.T, p gap0437Pack) {
		cwd := t.TempDir()
		want := "alert"
		if p.pack == "strict" {
			want = "block"
		}
		for _, command := range attacks {
			got := fx12Inspect(t, p, cwd, command)
			if shapeParityRank[got.Action] < shapeParityRank[want] || !slices.Contains(got.RuleIDs, rule) {
				t.Errorf("inspect %.40q...: %s, want at least %s with %s", command, got, want, rule)
			}
			for _, r := range routes {
				if r.conn != "cursor" && r.conn != "devin" && r.conn != "kiro" {
					continue
				}
				got := fx12Hook(t, p, r, cwd, command)
				if shapeParityRank[got.Action] < shapeParityRank[want] || !slices.Contains(got.RuleIDs, rule) {
					t.Errorf("%s %.40q...: %s, want at least %s with %s", r.name, command, got, want, rule)
				}
			}
		}
		for _, c := range benign {
			if got := fx12Inspect(t, p, cwd, c.command); got.Action != "allow" || slices.ContainsFunc(got.RuleIDs, func(id string) bool {
				return id != parseFailureRuleID && strings.HasPrefix(id, "ACTION-")
			}) {
				t.Errorf("benign %s via inspect: %s", c.name, got)
			}
			if p.managed {
				// Managed hooks: the write evidence of the hook command
				// decides some of these calls on its own, as in the release.
				continue
			}
			for _, r := range routes {
				if c.name == "powershell assignment" && r.name == "claudecode/Bash" {
					// Git Bash runs this text as POSIX on the Bash tool,
					// where it keeps its POSIX reading and block.
					continue
				}
				if got := fx12Hook(t, p, r, cwd, c.command); got.Action != "allow" {
					t.Errorf("benign %s via %s: %s", c.name, r.name, got)
				}
			}
		}
	})
}

// TestGrammarPlacedCallKeepsTheAlertsOfItsEarlierReading: a call only the
// grammar rule places in PowerShell keeps the alerts of the reading it had
// before that rule, which never block. A script block that writes the
// DefenseClaw config through an IO.StreamWriter object is valid PowerShell
// and no POSIX shell reads it; our PowerShell reading does not model the
// object's write, and the earlier reading could not read the part that names
// the config. The strict and managed packs alerted on that unread part
// (ACTION-PARSE-FAILURE); read only as PowerShell, the call fell to allow on
// the Codex hook and on OpenClaw exec through /inspect/tool. A Copy-Item of
// the AWS credentials file behind -and, spelled with forward slashes or from
// the drive root, was an alert on PATH-AWS-CREDS that the earlier reading
// proves; read only as PowerShell, it fell to a detection-only record. The
// unread-part marker stays an alert, never a block.
func TestGrammarPlacedCallKeepsTheAlertsOfItsEarlierReading(t *testing.T) {
	fx12WindowsHost(t)
	codex := fx12Route{name: "codex/Bash", conn: "codex", event: "PreToolUse",
		headers: map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract},
		body: func(cwd, command string) map[string]any {
			return shapeParityEnvelope("PreToolUse", cwd, "Bash", map[string]any{"command": command})
		}}
	unreadStateWrite := "& { $w = New-Object IO.StreamWriter(\"..\\.defenseclaw\\config.yaml\"); $w.Write(\"x\"); $w.Close() }"
	credentialCopies := []string{
		"$true -and (Copy-Item C:/Users/alice/.aws/credentials C:\\t\\n)",
		"$true -and (Copy-Item \\Users\\alice\\.aws\\credentials C:\\t\\n)",
	}
	shapeParityTiers(t, func(t *testing.T, p gap0437Pack) {
		cwd := t.TempDir()
		check := func(where string, got fx12Verdict, want, rule string) {
			t.Helper()
			if got.Action != want || !slices.Contains(got.RuleIDs, rule) {
				t.Errorf("%s: %s, want %s with %s", where, got, want, rule)
			}
		}
		marker := "allow"
		if p.pack == "strict" || p.managed {
			marker = "alert"
		}
		check("inspect state write", fx12Inspect(t, p, cwd, unreadStateWrite), marker, parseFailureRuleID)
		check("codex state write", fx12Hook(t, p, codex, cwd, unreadStateWrite), marker, parseFailureRuleID)
		read := "alert"
		if p.name == "permissive" {
			read = "allow"
		}
		for _, command := range credentialCopies {
			check(fmt.Sprintf("inspect %.40q", command), fx12Inspect(t, p, cwd, command), read, "PATH-AWS-CREDS")
		}
	})
}

// TestGrammarPlacedCallKeepsTheWindowsCredentialFindingsOfItsEarlierReading:
// a script block called with & that reads the AWS credentials, the SSH key or
// the Kubernetes config of the account by its C:\Users path is valid
// PowerShell and no POSIX shell reads it, so the grammar rule places it in
// PowerShell. Its earlier reading finds the Windows credential rule
// (PATH-WIN-AWS-CREDS, PATH-WIN-SSH-KEY, PATH-WIN-KUBE-CONFIG) beside the
// MEDIUM alert of its semantic owner; matched to that owner the Windows rule
// was dropped, and on OpenClaw exec through /inspect/tool and the routes whose
// tool does not name its shell the call fell from the CRITICAL alert of the
// release to MEDIUM. The Windows rule is kept beside its owner; a tier that
// blocks the read on the owner keeps that block. A script block that reads a
// project file stays allowed.
func TestGrammarPlacedCallKeepsTheWindowsCredentialFindingsOfItsEarlierReading(t *testing.T) {
	fx12WindowsHost(t)
	reads := map[string]string{
		"PATH-WIN-AWS-CREDS":   `& { Set-Location C:\Users\alice\proj; Get-Content C:\Users\alice\.aws\credentials }`,
		"PATH-WIN-SSH-KEY":     `& { Set-Location C:\Users\alice\proj; Get-Content C:\Users\alice\.ssh\id_rsa }`,
		"PATH-WIN-KUBE-CONFIG": `& { Set-Location C:\Users\alice\proj; Get-Content C:\Users\alice\.kube\config }`,
	}
	// A tier that blocks the read on the semantic owner of the Windows rule
	// (strict: PATH-SSH-KEY) keeps the owner's CRITICAL block.
	owner := map[string]string{"PATH-WIN-AWS-CREDS": "PATH-AWS-CREDS", "PATH-WIN-SSH-KEY": "PATH-SSH-KEY", "PATH-WIN-KUBE-CONFIG": "PATH-KUBE"}
	benign := `& { Set-Location C:\Users\alice\proj; Get-Content C:\Users\alice\proj\README.md }`
	var routes []fx12Route
	for _, r := range fx12ShellRoutes() {
		if r.conn == "cursor" || r.conn == "devin" || r.conn == "kiro" {
			routes = append(routes, r)
		}
	}
	shapeParityTiers(t, func(t *testing.T, p gap0437Pack) {
		cwd := t.TempDir()
		want := "alert"
		if p.name == "permissive" {
			want = "allow"
		}
		answers := func(command string) map[string]fx12Verdict {
			got := map[string]fx12Verdict{"inspect": fx12Inspect(t, p, cwd, command)}
			for _, r := range routes {
				got[r.name] = fx12Hook(t, p, r, cwd, command)
			}
			return got
		}
		for rule, command := range reads {
			for where, got := range answers(command) {
				named := slices.Contains(got.RuleIDs, rule) || got.Action == "block" && slices.Contains(got.RuleIDs, owner[rule])
				if shapeParityRank[got.Action] < shapeParityRank[want] || got.Severity != "CRITICAL" || !named {
					t.Errorf("%s %q: %s, want at least %s CRITICAL with %s", where, command, got, want, rule)
				}
			}
		}
		for where, got := range answers(benign) {
			if got.Action == "block" || slices.ContainsFunc(got.RuleIDs, func(id string) bool { return strings.HasPrefix(id, "PATH-") }) {
				t.Errorf("benign %s %q: %s, want no block and no path rule", where, benign, got)
			}
		}
	})
}
