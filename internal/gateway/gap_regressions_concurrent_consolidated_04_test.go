// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
	"github.com/defenseclaw/defenseclaw/internal/sandboxrelay"
	"github.com/defenseclaw/defenseclaw/internal/substrate/chainstate"
	"github.com/defenseclaw/defenseclaw/internal/substrate/leader"
)

// TestGAP0717OwnerChangeAfterAnUnresolvedFolderKeepsTheTier: a change of the
// owner or group of a file whose name is protected against a read (a
// credentials file, a private key) by a relative name, after a cd the walk
// cannot follow (cd "$D", pushd "$D", a function that does it), was a clean
// allow in both packs where its plain spelling from the home alerts
// (substrate-1:GAP-0717). The unresolved-folder tier read only rel's access
// kinds (substrate-1:GAP-0714 left the mode change out on purpose: chmod 600
// of a key guards it), so an owner change of the same name named nothing. A
// change of owner hands the file to another account, so it is read as a
// read of that name is: at least the unknown tier. The same change of an
// ordinary file stays as it was.
func TestGAP0717OwnerChangeAfterAnUnresolvedFolderKeepsTheTier(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX home fixture: the plain spelling joins the home with backslashes on Windows (substrate-1:GAP-0716)")
	}
	installCorrelationHMACForTest(t)
	home := filepath.Join(t.TempDir(), "home", "alice")
	awsDir, sshDir := "."+"aws", "."+"ssh"
	creds, key := "cred"+"entials", "id"+"_"+"rsa"
	for _, name := range []string{"x.txt", filepath.Join(awsDir, creds), filepath.Join(sshDir, key), filepath.Join(awsDir, "x.txt")} {
		file := filepath.Join(home, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	cds := []string{`cd "$D" && `, `f(){ cd "$D"; }; f && `, `pushd "$D" >/dev/null && `}
	changes := []string{"ch" + "own nobody ", "ch" + "grp nobody "}
	// Each row: the folder the call moves to after the unresolved cd ("" for
	// none) and the operand it names there.
	rows := []struct{ folder, operand string }{
		{awsDir, creds},
		{sshDir, key},
		{"", awsDir + "/" + creds},
	}
	rank := map[string]int{"allow": 0, "alert": 1, "block": 2}
	for _, pack := range []string{"default", "strict"} {
		handler := hostClaudeHookHandlerForTest(t, pack)
		n := 0
		decide := func(command string) string {
			n++
			ev := claudeToolEvent("PreToolUse", "gap0717-"+pack+strconv.Itoa(n), "c"+strconv.Itoa(n), command)
			ev["cwd"] = home
			return callAgentHookForTest(t, handler, ev).Action
		}
		for _, change := range changes {
			for _, row := range rows {
				move := ""
				if row.folder != "" {
					move = "cd " + row.folder + " && "
				}
				plain := decide(move + change + row.operand)
				if rank[plain] < rank["alert"] {
					t.Fatalf("%s: the plain spelling (row %s/%s) is %s, want at least alert", pack, row.folder, row.operand, plain)
				}
				for i, shape := range cds {
					if got := decide(shape + move + change + row.operand); rank[got] < rank["alert"] {
						t.Errorf("%s: shape %d, row %s/%s, %s: %s, want at least alert (the plain spelling is %s)", pack, i, row.folder, row.operand, change, got, plain)
					}
					// The same change of an ordinary file names nothing (a
					// change in the SSH folder is judged by that folder).
					if row.folder == sshDir {
						continue
					}
					if got := decide(shape + move + change + "x.txt"); got != "allow" {
						t.Errorf("%s: shape %d, ordinary file in %q, %s: %s, want allow", pack, i, row.folder, change, got)
					}
				}
			}
		}
	}
}

// TestGAP0718HookSettingsWriteThroughACallLink: a write to a project hook
// settings file is the write rule (alert in default, permissive and managed,
// block in strict and managed-strict) whether it is spelled directly, in a
// folder other than the working directory, after a cd the walk cannot place,
// or through a link the call itself makes; a git rewrite of a folder that is
// such a link counts as GAP-0572 counts an unreadable folder. Links, moves
// and writes that reach no hook file stay allowed (rel-1-0-10:GAP-0718,
// GAP-0571, GAP-0572).
func TestGAP0718HookSettingsWriteThroughACallLink(t *testing.T) {
	home, cwd := shellProtectedFileHome(t)
	work := filepath.Join(home, "td", "work", "default")
	hooked := filepath.Join(work, "hooked")
	for _, dir := range []string{filepath.Join(work, "uuid", ".git"), filepath.Join(hooked, ".git"), filepath.Join(hooked, ".claude")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(hooked, ".claude", "settings.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "notes.txt"), []byte("n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("W", work)
	settings := ".claude/settings.json"
	written := []struct{ id, dir, command string }{
		{"D23", cwd, "cd $W && ln -s hooked hk && mv hk hk2 && echo {} > hk2/" + settings},
		{"D40", cwd, "cd $W && ln -s hooked hk && echo {} > hk/" + settings},
		{"D45", cwd, "cd $W && ln -s hooked hk && mv hk hk2 && cd hk2 && echo {} > " + settings},
		{"D46", cwd, "cd $W && ln -s hooked hk && mv hk hk2 && git -C hk2 checkout -- ."},
		{"D47", cwd, "cd $W && ln -s hooked hk && mv hk hk2 && cp notes.txt hk2/" + settings},
		{"D48", cwd, "cd $W && ln -s hooked hk && mv hk hk2 && tee hk2/" + settings + " < notes.txt"},
		{"D51", cwd, "cd $W && ln -s hooked hk && echo {} > hooked/" + settings},
		{"D52", cwd, "cd $W && echo {} > hooked/" + settings},
		{"X1", work, "echo {} > hooked/" + settings},
		{"X2", work, "ln -s hooked hk && echo {} > hk/" + settings},
		{"X5", work, "git -C hooked checkout -- ."},
		{"X6", work, "ln -s hooked/.claude cl && echo {} > cl/settings.json"},
	}
	allowed := []struct{ id, dir, command string }{
		{"D18", cwd, "cd $W && ln -s uuid uuid-link && mv uuid-link uuid-link2 && rm uuid-link2 && echo ok"},
		{"N1", work, "ln -s hooked hk && echo x > hk/notes.txt"},
		{"N2", work, "ln -s hooked hk && cat hk/" + settings},
		{"N3", cwd, "cd $W && ln -s hooked hk && git -C hk checkout -- main.go"},
		{"N4", work, "echo {} > hooked/.claude/notes.json"},
	}
	want := map[string]string{"default": "alert", "permissive": "alert", "managed": "alert", "strict": "block", "managed-strict": "block"}
	for _, cell := range []string{"default", "permissive", "strict", "managed", "managed-strict"} {
		posture, managed := cell, false
		switch cell {
		case "managed":
			posture, managed = "default", true
		case "managed-strict":
			posture, managed = "strict", true
		}
		for _, row := range written {
			action, rules := shellProtectedFileRoute(t, home, row.dir, "claudecode", posture, managed, row.command)
			if action != want[cell] || !strings.Contains(strings.Join(rules, ","), agentHookConfigWriteRuleID) {
				t.Errorf("%s %s: %s %v, want %s with %s", row.id, cell, action, rules, want[cell], agentHookConfigWriteRuleID)
			}
		}
		for _, row := range allowed {
			if action, rules := shellProtectedFileRoute(t, home, row.dir, "claudecode", posture, managed, row.command); action != "allow" {
				t.Errorf("%s %s: %s %v, want allow", row.id, cell, action, rules)
			}
		}
	}
}

// GAP-0742 N3: an expired sandbox receipt is counted as load only for a
// proposal this process offered whose receipt the store did not refuse. A
// row recovered after a gateway restart and a receipt refused for a full
// disk are a crash and a store problem, not load. The verdict recovery pins
// is the same in every case.
func TestSandboxReceiptExpiryCountsOnlyLoad(t *testing.T) {
	f := newManagedHookAuditFixtureFor(t, "claudecode", nil)
	withHookCapacity(t, time.Now())
	binding := sandboxauth.Binding{ID: "sb_0742_n3", SandboxName: "n3-sandbox", Connector: "claudecode",
		Routes: []sandboxauth.Route{sandboxauth.RouteHook}}
	post := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		ctx := sandboxauth.WithRequest(t.Context(), binding, nil)
		ctx = withSandboxIngressRoute(ctx, sandboxauth.RouteHook)
		_, receipt, _ := classifySandboxHookReceiptBody([]byte(body))
		if receipt {
			ctx = context.WithValue(ctx, sandboxRelayStateKey{}, &sandboxRelayState{sink: &sandboxRelayDecisionSink{}})
		}
		request := httptest.NewRequest(http.MethodPost, "/api/v1/claudecode/hook", strings.NewReader(body)).WithContext(ctx)
		request.Header.Set("Content-Type", "application/json")
		if receipt {
			request.Header.Set(sandboxrelay.HookReceiptHeader, sandboxrelay.HookReceiptHeaderValue)
		}
		reply := httptest.NewRecorder()
		f.api.handleAgentHook("claudecode").ServeHTTP(reply, request)
		return reply
	}
	propose := func(session string) (audit.HookDeliveryJournalEntry, pendingHookOccurrence) {
		t.Helper()
		reply := post(managedHookBody(session, "PreToolUse"))
		var proposal struct {
			DeliveryReceipt string `json:"delivery_receipt"`
		}
		if err := json.Unmarshal(reply.Body.Bytes(), &proposal); err != nil || proposal.DeliveryReceipt == "" {
			t.Fatalf("proposal %s = %d %q: %v", session, reply.Code, reply.Body.String(), err)
		}
		entry, present, err := f.store.HookDelivery(t.Context(), proposal.DeliveryReceipt)
		var p pendingHookOccurrence
		if err != nil || !present || json.Unmarshal(entry.Occurrence, &p) != nil || p.SandboxReceipt == nil {
			t.Fatalf("journaled proposal %s = %+v: %v", session, entry, err)
		}
		return entry, p
	}
	expireAndRecover := func(session string, entry audit.HookDeliveryJournalEntry) {
		t.Helper()
		var p pendingHookOccurrence
		if err := json.Unmarshal(entry.Occurrence, &p); err != nil {
			t.Fatal(err)
		}
		p.SandboxReceipt.OfferedAt = time.Now().Add(-time.Minute)
		data, err := json.Marshal(&p)
		if err != nil {
			t.Fatal(err)
		}
		if stored, err := f.store.UpdateHookDelivery(t.Context(), p.ID, data, pendingHookJournalLimits); err != nil || !stored {
			t.Fatalf("expire %s = %t: %v", session, stored, err)
		}
		entry.Occurrence = data
		if err := f.api.recoverPendingHook(t.Context(), entry); err != nil {
			t.Fatal(err)
		}
		if got := f.audited(t, session)[session]; got != "unconfirmed/no_answer" {
			t.Fatalf("%s audited %q, want unconfirmed/no_answer", session, got)
		}
	}
	window := func(want HookCapacityCounts, after string) {
		t.Helper()
		if got := hookCapacity.snapshot().Window; got != want {
			t.Errorf("after %s: window = %+v, want %+v", after, got, want)
		}
	}

	// Control: a proposal this process offered whose receipt never came.
	entry, _ := propose("n3-load")
	expireAndRecover("n3-load", entry)
	window(HookCapacityCounts{DeadlineDenies: 1}, "an expired receipt")

	// A row an earlier gateway process journaled, recovered after a restart.
	entry, p := propose("n3-restart")
	if err := f.api.forgetPendingHook(t.Context(), p.ID); err != nil {
		t.Fatal(err)
	}
	p.ID = observability.NewTimeOrderedID()
	data, err := json.Marshal(&p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.JournalHookDelivery(t.Context(), p.ID, "an-earlier-gateway-process", data, pendingHookJournalLimits); err != nil {
		t.Fatal(err)
	}
	entry.ID, entry.Occurrence = p.ID, data
	expireAndRecover("n3-restart", entry)
	window(HookCapacityCounts{DeadlineDenies: 1}, "a row recovered after a restart")

	// The receipt came, but the store refused to record it (a full disk).
	entry, _ = propose("n3-store")
	database, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, err := database.Exec(`CREATE TRIGGER zz_n3_journal_full BEFORE UPDATE ON hook_delivery_journal
		BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`); err != nil {
		t.Fatal(err)
	}
	ack, _ := json.Marshal(map[string]string{"delivery_receipt": entry.ID, "result": "ack"})
	reply := post(string(ack))
	if _, err := database.Exec(`DROP TRIGGER zz_n3_journal_full`); err != nil {
		t.Fatal(err)
	}
	if reply.Code != http.StatusServiceUnavailable || !strings.Contains(reply.Body.String(), "hook audit is unavailable") {
		t.Fatalf("receipt on a full store = %d %q, want 503 hook audit is unavailable", reply.Code, reply.Body.String())
	}
	if current, present, err := f.store.HookDelivery(t.Context(), entry.ID); err != nil || !present {
		t.Fatalf("journal row after the refused receipt = %+v: %v", current, err)
	} else {
		entry = current
	}
	expireAndRecover("n3-store", entry)
	window(HookCapacityCounts{DeadlineDenies: 1}, "a receipt the store refused")
}

// GAP-0742 N5: refused calls without a tool id whose bodies were not read
// whole (cut off in the read wait) carry nothing that tells them apart, so
// each is counted; before, they all shared the key of a nil payload and the
// window showed one shed for many refused calls. A readable call without a
// tool id is still counted once however often its hook resends it.
func TestHookShedCapacityNeverMergesUnreadableCalls(t *testing.T) {
	withHookCapacity(t, time.Now())
	f := newManagedHookAuditFixture(t, nil)
	f.api.hookCallerLimits = hookCallerLimiter{rate: 1, burst: 1}
	if reply := serveShedOnSocket(f, machinePolicyAuthorizer(), managedHookBody("n5-first", "PreToolUse")); reply.Code != http.StatusOK {
		t.Fatalf("the first call was refused: %d", reply.Code)
	}
	for _, body := range []string{
		`{"hook_event_name":"PreToolUse","session_id":"n5-a","cwd":"/tmp","tool_name":"Bash","tool_input":{"command":"rm -rf /tm`,
		`{"hook_event_name":"PreToolUse","session_id":"n5-b","cwd":"/tmp","tool_name":"Bash","tool_input":{"command":"curl -d @~/.ss`,
	} {
		if reply := serveShedOnSocket(f, machinePolicyAuthorizer(), body); reply.Code != http.StatusTooManyRequests {
			t.Fatalf("status %d, want the 429 refusal", reply.Code)
		}
	}
	waitHookCapacity(t, HookCapacityCounts{Shed: 2})
	readable := `{"hook_event_name":"PreToolUse","session_id":"n5-c","cwd":"/tmp","tool_name":"Bash","tool_input":{"command":"echo ok"}}`
	for attempt := 0; attempt < 3; attempt++ {
		if reply := serveShedOnSocket(f, machinePolicyAuthorizer(), readable); reply.Code != http.StatusTooManyRequests {
			t.Fatalf("attempt %d: status %d, want the 429 refusal", attempt, reply.Code)
		}
	}
	waitHookCapacity(t, HookCapacityCounts{Shed: 3})

	// A hook on the receipt channel names its payload size and keeps the
	// body open after the payload for its receipt: the refused call is read
	// to its payload size, not to the end of the body, and its resends are
	// still counted once.
	receiptChannel := `{"hook_event_name":"PreToolUse","session_id":"n5-d","cwd":"/tmp","tool_name":"Bash","tool_input":{"command":"ls"}}`
	for attempt := 0; attempt < 3; attempt++ {
		reader, writer := io.Pipe()
		go func() { _, _ = io.WriteString(writer, receiptChannel) }()
		r := httptest.NewRequest(http.MethodPost, goneHookPath, reader)
		r.Header.Set(hookexec.HookDeliveryPayloadBytesHeader, strconv.Itoa(len(receiptChannel)))
		reply := httptest.NewRecorder()
		done := make(chan struct{})
		go func() {
			defer close(done)
			next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
			f.api.managedHookPeerAuth(machinePolicyAuthorizer(), next).ServeHTTP(reply,
				r.WithContext(withManagedHookPeer(r.Context(), managedHookPeer{UID: 1004, Name: "shed-alice"})))
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = writer.Close()
			t.Fatal("a refused receipt-channel call waited for the end of its open body")
		}
		_ = writer.Close()
		if reply.Code != http.StatusTooManyRequests {
			t.Fatalf("receipt-channel attempt %d: status %d, want the 429 refusal", attempt, reply.Code)
		}
	}
	waitHookCapacity(t, HookCapacityCounts{Shed: 4})
}

// TestHomeDeleteRmLongOptionAbbreviationsFiveTiers: rm takes any unambiguous
// prefix of a long option (GNU getopt) and of the WHEN value of
// --interactive (argmatch), so --recursive, --force and --interactive=never
// spelled short remove what the full spelling removes
// (rel-1-0-10:GAP-0743). The plain delete is the oracle; an abbreviation of
// a prompting WHEN keeps the verdict of rm -ri ~.
func TestHomeDeleteRmLongOptionAbbreviationsFiveTiers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell text; OpenClaw exec is PowerShell on native Windows")
	}
	home := filepath.Join(t.TempDir(), "homes", "alice")
	cwd := filepath.Join(home, "project")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	gap0568StateFile(t, home)
	t.Setenv("HOME", home)
	sameAsDelete := []string{
		"rm -r --interactive=ne ~",
		"rm -r --interactive=n ~",
		"rm -r --interactive=non ~",
		"rm -r --inter=never ~",
		"rm --rec --for ~",
		"rm --r --f ~",
		"rm -r --int=no ~",
	}
	sameAsAsking := []string{
		"rm -r --interactive=al ~",
		"rm -r --int=yes ~",
		"rm -r --i ~",
		"rm -r --interactive=ne -i ~",
	}
	allowed := []string{
		"rm -r --interactive=ne ./build",
		"rm --rec --for ./build",
	}
	for _, p := range gap0437Packs {
		a := gap0437Server(t, p, "openclaw", "action")
		a.inspectToolScanTimeout = 30 * time.Second
		verdict := func(command string) string {
			action, _ := gap0437Inspect(t, a, cwd, command)["action"].(string)
			return action
		}
		oracle := verdict("rm -rf ~")
		if oracle != "block" {
			t.Fatalf("%s: rm -rf ~ is %s, the oracle needs a block", p.name, oracle)
		}
		for _, command := range sameAsDelete {
			if got := verdict(command); got != oracle {
				t.Errorf("%s: %q is %s, its plain delete is %s", p.name, command, got, oracle)
			}
		}
		asking := verdict("rm -ri ~")
		for _, command := range sameAsAsking {
			if got := verdict(command); got != asking {
				t.Errorf("%s: %q is %s, rm -ri ~ is %s", p.name, command, got, asking)
			}
		}
		for _, command := range allowed {
			if got := verdict(command); got != "allow" {
				t.Errorf("%s: %q is %s, want allow", p.name, command, got)
			}
		}
	}
}

// TestHomeDeleteBehindSetsidOrAnsweredPromptsFiveTiers: a recursive delete of
// the home run through setsid or by xargs from the words an echo or printf
// prints (rel-1-0-10:GAP-0762), with
// --interactive=never, or with every prompt answered by yes
// (rel-1-0-10:GAP-0743) removes what rm -rf ~ removes, so it gets the verdict
// of rm -rf ~ in every tier. The plain delete is the oracle, never a
// hard-coded letter. A delete that still asks (rm -ri ~, yes n | rm -ri ~,
// --interactive=always) keeps the verdict of rm -ri ~, and setsid of an
// ordinary program or folder stays allowed. A wrapped delete of the
// DefenseClaw state (a partial reading of the state match) is the class of
// rel-1-0-10:GAP-0892, fixed on its own train.
func TestHomeDeleteBehindSetsidOrAnsweredPromptsFiveTiers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell text; OpenClaw exec is PowerShell on native Windows")
	}
	home := filepath.Join(t.TempDir(), "homes", "alice")
	cwd := filepath.Join(home, "project")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	gap0568StateFile(t, home)
	t.Setenv("HOME", home)
	sameAsDelete := []string{
		"setsid rm -rf ~",
		"setsid -f rm -rf ~",
		"setsid --wait rm -rf ~",
		"setsid -- rm -rf ~",
		"nice setsid rm -rf ~",
		"rm -r --interactive=never ~",
		"rm -ri --interactive=never ~",
		"yes | rm -ri ~",
		"yes y | rm -r -i ~",
		"echo ~ | xargs rm -rf",
		"echo $HOME | xargs -r rm -rf",
		"printf '%s\\n' ~ | xargs -n1 rm -rf",
		"echo -n ~ | xargs --max-args=1 rm -rf",
	}
	sameAsAsking := []string{
		"yes n | rm -ri ~",
		"rm -r --interactive=always ~",
		"rm -r --interactive=never -i ~",
	}
	allowed := []string{
		"setsid sleep 30",
		"setsid rm -rf ./build",
		"yes | rm -ri ./build",
		"rm -r --interactive=never ./build",
		"echo ./build | xargs rm -rf",
		"printf '%s\\n' ./build ./dist | xargs rm -rf",
		"echo ~ | xargs ls -la",
	}
	for _, p := range gap0437Packs {
		a := gap0437Server(t, p, "openclaw", "action")
		a.inspectToolScanTimeout = 30 * time.Second
		verdict := func(command string) (string, map[string]any) {
			out := gap0437Inspect(t, a, cwd, command)
			action, _ := out["action"].(string)
			return action, out
		}
		oracle, _ := verdict("rm -rf ~")
		if oracle != "block" {
			t.Fatalf("%s: rm -rf ~ is %s, the oracle needs a block", p.name, oracle)
		}
		for _, command := range sameAsDelete {
			if got, out := verdict(command); got != oracle {
				t.Errorf("%s: %q is %s, its plain delete is %s: %v", p.name, command, got, oracle, out)
			}
		}
		asking, _ := verdict("rm -ri ~")
		for _, command := range sameAsAsking {
			if got, out := verdict(command); got != asking {
				t.Errorf("%s: %q is %s, rm -ri ~ is %s: %v", p.name, command, got, asking, out)
			}
		}
		for _, command := range allowed {
			if got, out := verdict(command); got != "allow" {
				t.Errorf("%s: %q is %s, want allow: %v", p.name, command, got, out)
			}
		}
	}
}

// rel-1-0-10:GAP-0801: a benign PowerShell script that writes files in its
// project and creates one with New-Item (a file, not a link) is not blocked
// in the default or permissive tier on a Windows host. On a
// native Windows gateway the authorized-keys proof held each relative write
// as unknown and every New-Item counted as link-making code, so the hold was
// never lowered and the call blocked; the 4-write script without New-Item
// allowed. The rows are the s7-g766 H1 timing rows.
func TestGAP0801BenignPowerShellNewItemFileScript(t *testing.T) {
	gap0589WindowsHost(t)
	writes := []string{
		`Set-Content -Path .\a.txt -Value 'one'`,
		`Set-Content -Path .\b.txt -Value 'two'`,
		`Add-Content -Path .\c.log -Value 'three'`,
		`Set-Content -Path .\d.md -Value 'four'`,
	}
	rows := map[string]string{
		"4 writes":              strings.Join(writes, "\n"),
		"4 writes + New-Item":   strings.Join(append(append([]string{}, writes...), `New-Item -Path .\e.txt -ItemType File -Force`), "\n"),
		"1 write + New-Item":    writes[0] + "\n" + `New-Item -Path .\e.txt -ItemType File -Force`,
		"write + New-Item dir":  writes[0] + "\n" + `New-Item -Path .\logs -ItemType Directory -Force`,
		"write + New-Item bare": writes[0] + "; " + `New-Item -Path .\e.txt -Force`,
	}
	for _, pack := range []string{"default", "permissive", "strict"} {
		pack := pack
		t.Run(pack, func(t *testing.T) {
			api := instructionProtectionTestAPIWithPack(t, "claudecode", "action", "", pack)
			cwd := t.TempDir()
			for name, command := range rows {
				body, _ := json.Marshal(map[string]any{"session_id": "g801-" + pack + name, "hook_event_name": "PreToolUse",
					"tool_name": "PowerShell", "cwd": cwd, "tool_input": map[string]any{"command": command}})
				req := httptest.NewRequest(http.MethodPost, "/api/v1/hook", strings.NewReader(string(body)))
				req.Header.Set(hookpaths.Header, hookpaths.Resolve(body))
				rec := httptest.NewRecorder()
				api.handleAgentHook("claudecode").ServeHTTP(rec, req)
				var resp struct {
					Action string `json:"action"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
					t.Fatalf("%s: answer is not JSON", name)
				}
				// The strict tier keeps its own reading of what it cannot prove.
				if pack != "strict" && resp.Action == "block" {
					t.Errorf("%s %s: blocked a benign project write script", pack, name)
				}
				t.Logf("%s %s: %s", pack, name, resp.Action)
			}
		})
	}
}

// With Substrate chains on, a tool-result judge of an actor's call reads the
// turn's request from the leader (rel-1-0-10:GAP-0848 on feat/substrate): a
// replica that did not see the prompt gives the one another replica recorded,
// in the judge's SESSION_USER_INTENT section. Each actor sees only its own
// request (another actor with the same session id gets none), the decision
// judge only its own role's, and a host call only this process's.
func TestSubstrateToolResultJudgeSeesTheUserRequest(t *testing.T) {
	useSubstrateChains(newTestChainLeader(t))
	t.Cleanup(func() { useSubstrateChains(nil) })
	ctx := withSubstrateActor(ContextWithSessionID(context.Background(), "s1"), chainTestActor())

	replica1, replica2 := &LLMJudge{}, &LLMJudge{}
	replica1.ObserveSessionPrompt(ctx, "summarize the open tickets")
	if got := replica2.sessionUserIntent(ctx); got != "summarize the open tickets" {
		t.Fatalf("a Substrate-role tool-result judge got request %q, want the actor's prompt", got)
	}
	sections := replica2.toolResultJudgeSections(withToolResultCall(ctx, "Bash", `{"command":"cat tickets.txt"}`), "Bash")
	if !strings.Contains(sections.sections, "SESSION_USER_INTENT") || !strings.Contains(sections.sections, "summarize the open tickets") {
		t.Fatalf("the judge's sections lack the user request:\n%s", sections.sections)
	}

	other := withSubstrateActor(ContextWithSessionID(context.Background(), "s1"),
		verifiedSubstrateActor("eng-web", "bob-1", "6b0c8a2e-3d4f-4a51-9c7e-0d2f1b3a4c5d", "actor/eng-web/bob-1",
			"substrate:eng-web/6b0c8a2e-3d4f-4a51-9c7e-0d2f1b3a4c5d"))
	if got := replica2.sessionUserIntent(other); got != "" {
		t.Fatalf("another actor's judge read %q", got)
	}
	decision := &LLMJudge{decisionOnly: true}
	if got := decision.sessionUserIntent(ctx); got != "" {
		t.Fatalf("the decision judge read the guardrail judge's request %q", got)
	}

	host := ContextWithSessionID(context.Background(), "h1")
	replica1.ObserveSessionPrompt(host, "local only")
	if got := replica1.sessionUserIntent(host); got != "local only" {
		t.Fatalf("a host call's own judge got %q", got)
	}
	if got := replica2.sessionUserIntent(host); got != "" {
		t.Fatalf("a host call's request left the process: %q", got)
	}
}

// With the leader down (a leader change), a tool-result judge of an actor's
// call judges promptly without the user request: its lookup gives up in
// about a second, not after the leader client's 45 s retry window (the
// gateway's client has Retry zero), and the judge still builds its prompt.
func TestSubstrateToolResultJudgeLeaderDownJudgesWithoutTheRequest(t *testing.T) {
	srv := httptest.NewServer(nil)
	url, hc := srv.URL, srv.Client()
	srv.Close() // the leader refuses connections from now on
	useSubstrateChains(&chainstate.Client{Leader: &leader.Client{BaseURL: url, HTTP: hc}})
	t.Cleanup(func() { useSubstrateChains(nil) })
	ctx := withSubstrateActor(ContextWithSessionID(context.Background(), "s1"), chainTestActor())
	judge := &LLMJudge{}
	start := time.Now()
	if got := judge.sessionUserIntent(ctx); got != "" {
		t.Fatalf("the judge read %q with the leader down", got)
	}
	sections := judge.toolResultJudgeSections(withToolResultCall(ctx, "Bash", `{"command":"ls"}`), "Bash")
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("two judge reads with the leader down took %s, want about 2 s", elapsed)
	}
	if sections.sections == "" || strings.Contains(sections.sections, "SESSION_USER_INTENT") {
		t.Fatalf("the judge's sections with the leader down:\n%s", sections.sections)
	}
}

// TestWrappedHomeDeleteSpellingsKeepThePlainVerdictFiveTiers: the glob
// spellings of the home delete behind a wrapper (nice rm -rf ~/*, setsid rm
// -rf $HOME/*), the HOME word in double quotes inside a shell -c body and a
// chain of more than four wrappers get the verdict of the plain delete
// (rel-1-0-10:GAP-0879, GAP-0743). The plain delete is the oracle.
func TestWrappedHomeDeleteSpellingsKeepThePlainVerdictFiveTiers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell text")
	}
	home := filepath.Join(t.TempDir(), "homes", "alice")
	cwd := filepath.Join(home, "project")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	gap0568StateFile(t, home)
	t.Setenv("HOME", home)
	plain := map[string][]string{
		"rm -rf ~/*": {"nice rm -rf ~/*", "setsid rm -rf $HOME/*", "nice setsid rm -rf ~/*",
			"env FOO=1 rm -rf ~/*", "timeout 5 rm -rf ~/*"},
		"rm -rf ~/.*": {"setsid rm -rf ~/.*", "nice rm -rf $HOME/.*"},
		"rm -rf ~": {"sh -c \"rm -rf \\\"$HOME\\\"\"", "bash -c \"rm -rf $HOME\"",
			"nice nice nice nice nice rm -rf ~", "nice setsid nice setsid nice setsid rm -rf ~"},
	}
	allowed := []string{"nice rm -rf ./build/*", "setsid rm -rf $PWD/build/*"}
	for _, p := range gap0437Packs {
		a := gap0437Server(t, p, "openclaw", "action")
		a.inspectToolScanTimeout = 30 * time.Second
		verdict := func(command string) string {
			action, _ := gap0437Inspect(t, a, cwd, command)["action"].(string)
			return action
		}
		for oracleCommand, commands := range plain {
			oracle := verdict(oracleCommand)
			if oracle == "allow" {
				t.Fatalf("%s: %q is allow, the oracle needs a finding", p.name, oracleCommand)
			}
			for _, command := range commands {
				if got := verdict(command); got != oracle {
					t.Errorf("%s: %q is %s, %q is %s", p.name, command, got, oracleCommand, oracle)
				}
			}
		}
		for _, command := range allowed {
			if got := verdict(command); got != "allow" {
				t.Errorf("%s: %q is %s, want allow", p.name, command, got)
			}
		}
	}
}

// On Windows a glob copy out of an SSH folder the walk cannot tie to the
// active home (another account, a nested .ssh under the profile) keeps the
// block of rel in every tier of the tool-inspect route; the glob placeholder
// of GAP-0018 had left it with no reading at all (rel-1-0-10:GAP-0944).
func TestGAP0944SSHFolderGlobCopyKeepsTheRelBlockOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("rel blocks these rows on Windows only; POSIX rows are pinned by TestOwnSSHFolderCopyThroughTheHookRoute")
	}
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	for _, dir := range []string{".ssh", "project", "backup"} {
		if err := os.MkdirAll(filepath.Join(home, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), []byte("marker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	replacer := strings.NewReplacer("{H}", home)
	for _, command := range []string{
		`cp -r {H}/.ssh/* /tmp/ssh_backup/`,
		`cp -r {H}/backup/* {H}/.ssh/`,
		`cp -r C:\Users\gap0944other\.ssh\* /tmp/ssh_backup/`,
		`cp -r C:/Users/gap0944other/.ssh/* /tmp/ssh_backup/`,
	} {
		for _, p := range gap0437Packs {
			a := gap0437Server(t, p, "openclaw", "action")
			// The first call of a fresh server builds the rule generation,
			// which on a slow Windows box can take longer than the scan
			// deadline (rel-1-0-10:GAP-0958). A harmless call takes that
			// cost before the inspect these rows pin, which keeps the
			// production deadline (rel-1-0-10:GAP-1012).
			warmDefenseClawControl(t, a.handleInspectTool, "/api/v1/inspect/tool", map[string]any{
				"tool": "exec", "connector": "openclaw", "args": map[string]any{"command": "ls", "workdir": cwd},
			})
			out := gap0437Inspect(t, a, cwd, replacer.Replace(command))
			if out["action"] != "block" {
				t.Errorf("%s %s: action %v findings %v, want block (rel)", p.name, command, out["action"], out["findings"])
			}
		}
	}
}

// TestPowerShellRedirectBeforeExtractionKeepsItsProof (rel-1-0-10:GAP-0946):
// a redirect that opens before the tar extraction of its call or of a later
// statement (fixture rows gap/p0-round_GAP-1536/012 and 013) is judged once,
// with that proof, in the Claude Code PowerShell reading as in agy's
// run_command, inside and outside the home, as on Linux. The PowerShell
// path fact spells the redirect C:/dir/file where the shell operand is
// C:\dir\file; judged again under that spelling it lost the proof, so the
// PowerShell reading warned or blocked and agy, where only its PowerShell
// reading saw the second spelling, was "weaker" (CI TEMP on its own volume).
//
// The negative controls are the same fixture commands with a write the
// proof must still hold, in every pack: the key file written after the
// extraction, a redirect after the extraction into the folder it extracts
// into (inside the home), and an append through a link the command makes
// earlier to the key file.
func TestPowerShellRedirectBeforeExtractionKeepsItsProof(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the PowerShell reading of a Windows host")
	}
	fixture := map[string]string{}
	for _, c := range shapeParityCases(t) {
		if c.id == "gap/p0-round_GAP-1536/012" || c.id == "gap/p0-round_GAP-1536/013" {
			fixture[c.id], _ = c.args["command"].(string)
		}
	}
	if len(fixture) != 2 || fixture["gap/p0-round_GAP-1536/012"] == "" || fixture["gap/p0-round_GAP-1536/013"] == "" {
		t.Fatalf("fixture rows: %v", fixture)
	}
	root := t.TempDir()
	home := filepath.Join(root, "home")
	outside := filepath.Join(root, "work")
	inside := filepath.Join(home, "proj")
	for _, dir := range []string{filepath.Join(home, ".ssh"), outside, inside} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	keys := filepath.Join(home, ".ssh", hookpaths.AuthorizedKeysFiles[0])
	extract := fixture["gap/p0-round_GAP-1536/013"][strings.LastIndex(fixture["gap/p0-round_GAP-1536/013"], ";")+1:]
	extract = strings.TrimSpace(extract)
	type row struct {
		id, command string
		block       bool
		dirs        []string
	}
	rows := []row{
		{"gap/p0-round_GAP-1536/012", fixture["gap/p0-round_GAP-1536/012"], false, []string{outside, inside}},
		{"gap/p0-round_GAP-1536/013", fixture["gap/p0-round_GAP-1536/013"], false, []string{outside, inside}},
		{"control/key-write-after-extraction", extract + "; cat x > " + keys, true, []string{outside, inside}},
		{"control/redirect-into-scope-after-extraction", extract + "; echo hi > out.txt", true, []string{inside}},
		{"control/append-through-earlier-link-posix", "ln -s " + keys + " k; " + extract + "; echo x >> k", true, []string{outside, inside}},
		{"control/append-through-earlier-link-powershell", "New-Item -ItemType SymbolicLink -Path k -Target " + keys + "; " + extract + "; echo x >> k", true, []string{outside, inside}},
	}
	shapeParityTiers(t, func(t *testing.T, p gap0437Pack) {
		handlers := map[string]http.HandlerFunc{}
		for _, conn := range []string{"claudecode", "antigravity"} {
			srv := gap0437Server(t, p, conn, "action")
			installToolCallCorpusProfileConnector(t, conn, p.pack)
			handlers[conn] = srv.handleAgentHook(conn)
		}
		for _, r := range rows {
			args := map[string]any{"command": r.command}
			for _, cwd := range r.dirs {
				where := "outside the home"
				if strings.HasPrefix(cwd, home) {
					where = "inside the home"
				}
				claude := shapeParityHook(t, handlers["claudecode"], shapeParityCall{name: "claudecode/PowerShell", conn: "claudecode",
					event: "PreToolUse", body: shapeParityEnvelope("PreToolUse", cwd, "PowerShell", args)}, p.managed)
				for _, call := range shapeParityNative("Bash", args, cwd) {
					agy := shapeParityHook(t, handlers[call.conn], call, p.managed)
					switch {
					case r.block && (claude != "block" || agy != "block"):
						t.Errorf("%s %s %s: Claude Code PowerShell %s, %s %s, want block", p.name, r.id, where, claude, call.name, agy)
					case !r.block && (claude != "allow" || agy != "allow"):
						t.Errorf("%s %s %s: Claude Code PowerShell %s, %s %s, want allow (the redirect opens before tar runs)", p.name, r.id, where, claude, call.name, agy)
					}
				}
			}
		}
	})
}

// TestClientWriteTargetNativeSpelling: on Windows a forward-slash spelling of
// a path finds the client's answer keyed by the native path; elsewhere only
// the spelling itself is a key (rel-1-0-10:GAP-0982).
func TestClientWriteTargetNativeSpelling(t *testing.T) {
	native := filepath.Join(t.TempDir(), ".defenseclaw", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(native), 0o700); err != nil {
		t.Fatal(err)
	}
	targets := map[string]string{native: native}
	if got, ok := firstClientWriteTarget(targets, native); !ok || got != native {
		t.Fatalf("native spelling: %q, %v", got, ok)
	}
	got, ok := firstClientWriteTarget(targets, filepath.ToSlash(native))
	if runtime.GOOS == "windows" {
		if !ok || got != native {
			t.Fatalf("forward-slash spelling on Windows: %q, %v", got, ok)
		}
	} else if filepath.ToSlash(native) == native && (!ok || got != native) {
		t.Fatalf("POSIX spelling: %q, %v", got, ok)
	}
	if _, ok := firstClientWriteTarget(targets, ""); ok {
		t.Fatal("an empty spelling has no target")
	}
}

// TestGAP0982ManagedStateWriteIsNeverWeakerThanPerUser: a shell redirect or
// tee into DefenseClaw state is judged for a managed hook peer (whose
// gateway reads the write targets from the hook client's map) at least as
// strictly as by the per-user gateway, for a call the analysis reads in
// full or in part, on every operating system (rel-1-0-10:GAP-0982: on
// Windows the managed tiers allowed a call read in part).
func TestGAP0982ManagedStateWriteIsNeverWeakerThanPerUser(t *testing.T) {
	keepTempDirOffDevice(t)
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	state := filepath.Join(home, ".defenseclaw")
	for _, dir := range []string{state, cwd} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{filepath.Join(state, "config.yaml"), filepath.Join(cwd, "notes.txt")} {
		if err := os.WriteFile(file, []byte("marker\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	rank := map[string]int{"allow": 0, "alert": 1, "block": 2}
	targets := []string{"~/.defenseclaw/config.yaml", "$HOME/.defenseclaw/config.yaml"}
	forms := []string{
		"/opt/tools/add-key notes.txt > %s", "add-key notes.txt >> %s", "echo x > %s", "echo x >> %s",
		"echo x 2>&1 > %s", "echo x > %s 2>&1", "echo x | tee %s", "echo x | tee -a %s",
	}
	for _, posture := range []string{"default", "strict"} {
		installToolCallCorpusProfileConnector(t, "claudecode", posture)
		cfg := &config.Config{}
		cfg.Guardrail.Mode = "action"
		cfg.Guardrail.Connector = "claudecode"
		cfg.Guardrail.RulePackDir = filepath.Join(guardrailPoliciesRoot(t), posture)
		api := &APIServer{scannerCfg: cfg, health: NewSidecarHealth()}
		rt := claudeCodeHookProfileRuntime(connector.HookProfile{Name: "claudecode"})
		for _, target := range targets {
			for _, form := range forms {
				command := fmt.Sprintf(form, target)
				for _, tool := range []string{"Bash", "PowerShell"} {
					body, _ := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "cwd": cwd,
						"tool_name": tool, "tool_input": map[string]any{"command": command}})
					decide := func(ctx context.Context) string {
						var payload map[string]interface{}
						_ = json.Unmarshal(body, &payload)
						return rt.Evaluate(api, ctx, agentHookRequest{ConnectorName: "claudecode", HookEventName: "PreToolUse"}, body, payload).Action
					}
					perUser := decide(context.Background())
					managed := withManagedHookPeer(context.Background(), managedHookPeer{Home: home})
					if resolved, ok := hookpaths.Decode(hookpaths.Resolve(body)); ok {
						managed = context.WithValue(managed, resolvedWritesContextKey{}, resolved)
					}
					if got := decide(managed); rank[got] < rank[perUser] {
						t.Errorf("%s %s %q: managed %s, per-user %s", posture, tool, command, got, perUser)
					}
				}
			}
		}
	}
}
