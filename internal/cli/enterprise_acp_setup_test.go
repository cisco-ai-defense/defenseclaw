// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/acp"
	"github.com/defenseclaw/defenseclaw/internal/jsonc"
)

// testACPExecutables writes a stand-in agent and guard in dir, as setup pins
// them: the guard refuses a lock whose executables do not match (GAP-1156).
func testACPExecutables(t *testing.T, dir string) (agent, agentSHA, guard, guardSHA string) {
	t.Helper()
	agent, guard = filepath.Join(dir, "kiro-cli"), filepath.Join(dir, "defenseclaw-acp")
	for _, path := range []string{agent, guard} {
		if err := os.WriteFile(path, []byte("#!/bin/sh\n# "+filepath.Base(path)+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	agentSHA, err := acpFileSHA256(agent)
	if err != nil {
		t.Fatal(err)
	}
	guardSHA, err = acpFileSHA256(guard)
	if err != nil {
		t.Fatal(err)
	}
	return agent, agentSHA, guard, guardSHA
}

// A program of that name in the current folder is refused in words, not as
// "not found" (GAP-0734).
func TestResolveACPExecutableNamesTheCurrentFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("PATH lookup of the current folder differs on Windows")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "dcfakeagent"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv("PATH", ".")
	if _, err := resolveACPExecutable("dcfakeagent", "Fake Agent"); err == nil || !strings.Contains(err.Error(), "current folder") {
		t.Fatalf("err = %v, want the current-folder refusal", err)
	}
}

// A changed editor command cannot be reported as a completed managed setup.
func TestEnterpriseACPSetupStateRejectsChangedEditorCommand(t *testing.T) {
	home := t.TempDir()
	dataDir := filepath.Join(home, ".defenseclaw")
	settings := filepath.Join(home, ".config", "zed", "settings.json")
	lockPath := acpContractLockPath(dataDir, "zed", "kiro")
	tokenPath, err := acp.EnterpriseUserTokenPath(dataDir, "zed", "kiro")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(settings), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		t.Fatal(err)
	}
	agentBinary, agentSHA, guard, guardSHA := testACPExecutables(t, home)
	writeEntry := func(command string) {
		t.Helper()
		document := map[string]any{"agent_servers": map[string]any{
			acpManagedEntryName("kiro"): map[string]any{
				"command": command,
				"args":    []string{"--token-file", tokenPath, "--contract-lock", lockPath, "--", agentBinary, "acp"},
			},
		}}
		body, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(settings, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeEntry(guard)
	digest, err := acp.ClientEntrySHA256(settings, "zed", "kiro", "")
	if err != nil {
		t.Fatal(err)
	}
	lock := acp.RuntimeContractLock{}
	lock.Client.ConfigPath = settings
	lock.Client.ConfigSHA256 = acp.EntryDigestPrefix + digest
	lock.Agent.Path, lock.Agent.SHA256 = agentBinary, agentSHA
	lock.Guard.Path, lock.Guard.SHA256 = guard, guardSHA
	lock.Profile, lock.Mode = "locked", "action"
	body, err := json.Marshal(lock)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if done, note := enterpriseACPSetupState(dataDir, home, "zed", "kiro", "locked", "action"); !done {
		t.Fatalf("unmodified setup is stale: %s", note)
	}
	// The reserved entry remains valid, but the editor may launch the same
	// agent directly through another entry with its own environment.
	foreign := map[string]any{"agent_servers": map[string]any{
		acpManagedEntryName("kiro"): map[string]any{
			"command": guard,
			"args":    []string{"--token-file", tokenPath, "--contract-lock", lockPath},
		},
		"Kiro without guard": map[string]any{
			"command": "kiro-cli", "args": []string{"acp"},
			"env": map[string]string{"LD_PRELOAD": "/tmp/operator-library.so"},
		},
	}}
	body, err = json.Marshal(foreign)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if done, note := enterpriseACPSetupState(dataDir, home, "zed", "kiro", "locked", "action"); done ||
		!strings.Contains(note, "Kiro without guard") || !strings.Contains(note, "directly") {
		t.Fatalf("direct same-agent entry reported as setup done: done=%v note=%q", done, note)
	}
	for _, entry := range []map[string]any{
		{"command": "/usr/bin/env", "args": []string{"-S", "kiro-cli", "acp", "--verbose"}},
		{"command": "/bin/sh", "args": []string{"-c", "LD_PRELOAD=/tmp/library.so kiro-cli acp"}},
	} {
		foreign["agent_servers"].(map[string]any)["Kiro without guard"] = entry
		body, err = json.Marshal(foreign)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(settings, body, 0o600); err != nil {
			t.Fatal(err)
		}
		if done, note := enterpriseACPSetupState(dataDir, home, "zed", "kiro", "locked", "action"); done ||
			!strings.Contains(note, "Kiro without guard") {
			t.Fatalf("wrapped same-agent entry reported as setup done: done=%v note=%q", done, note)
		}
	}
	writeEntry(filepath.Join(home, "another-command"))
	if done, note := enterpriseACPSetupState(dataDir, home, "zed", "kiro", "locked", "action"); done || note == "" {
		t.Fatalf("changed command reported as setup done: done=%v note=%q", done, note)
	}
}

// The guard refuses an entry whose agent command changed after setup, so list
// and verify cannot call that setup done; a key the editor owns (Zed stores
// the picked mode in the entry) leaves it done (GAP-1154).
func TestEnterpriseACPSetupStateRejectsAChangedAgentCommandTheGuardRefuses(t *testing.T) {
	home := t.TempDir()
	dataDir := filepath.Join(home, ".defenseclaw")
	settings := filepath.Join(home, ".config", "zed", "settings.json")
	lockPath := acpContractLockPath(dataDir, "zed", "kiro")
	tokenPath, err := acp.EnterpriseUserTokenPath(dataDir, "zed", "kiro")
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{filepath.Dir(settings), filepath.Dir(lockPath)} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	agentBinary, agentSHA, guard, guardSHA := testACPExecutables(t, home)
	writeEntry := func(agentCommand string, extra map[string]any) {
		t.Helper()
		entry := map[string]any{
			"command": guard,
			"args":    []string{"--token-file", tokenPath, "--contract-lock", lockPath, "--", agentCommand, "acp"},
		}
		for key, value := range extra {
			entry[key] = value
		}
		body, err := json.Marshal(map[string]any{"agent_servers": map[string]any{acpManagedEntryName("kiro"): entry}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(settings, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeEntry(agentBinary, nil)
	digest, err := acp.ClientEntrySHA256(settings, "zed", "kiro", lockPath)
	if err != nil {
		t.Fatal(err)
	}
	lock := acp.RuntimeContractLock{}
	lock.Client.ConfigPath = settings
	lock.Client.ConfigSHA256 = acp.EntryDigestPrefix + digest
	lock.Agent.Path, lock.Agent.SHA256 = agentBinary, agentSHA
	lock.Guard.Path, lock.Guard.SHA256 = guard, guardSHA
	lock.Profile, lock.Mode = "locked", "action"
	body, err := json.Marshal(lock)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if done, note := enterpriseACPSetupState(dataDir, home, "zed", "kiro", "locked", "action"); !done {
		t.Fatalf("unmodified setup is stale: %s", note)
	}
	writeEntry(agentBinary, map[string]any{"default_mode": "accept-edits"})
	if done, note := enterpriseACPSetupState(dataDir, home, "zed", "kiro", "locked", "action"); !done {
		t.Fatalf("an editor-owned key made setup stale: %s", note)
	}
	writeEntry("/opt/agents/other-agent", nil)
	if done, note := enterpriseACPSetupState(dataDir, home, "zed", "kiro", "locked", "action"); done ||
		!strings.Contains(note, "changed after setup") {
		t.Fatalf("changed agent command reported as setup done: done=%v note=%q", done, note)
	}
}

// The guard refuses to start when the agent executable the contract lock
// pins was changed after setup, or the user-owned guard was; list and verify
// said setup was done (GAP-1156). Putting the agent back makes it done again.
func TestEnterpriseACPSetupStateRejectsAChangedAgentExecutableTheGuardRefuses(t *testing.T) {
	home := t.TempDir()
	dataDir := filepath.Join(home, ".defenseclaw")
	settings := filepath.Join(home, ".config", "zed", "settings.json")
	lockPath := acpContractLockPath(dataDir, "zed", "kiro")
	tokenPath, err := acp.EnterpriseUserTokenPath(dataDir, "zed", "kiro")
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{filepath.Dir(settings), filepath.Dir(lockPath)} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	agentBinary, agentSHA, guard, guardSHA := testACPExecutables(t, home)
	body, err := json.Marshal(map[string]any{"agent_servers": map[string]any{acpManagedEntryName("kiro"): map[string]any{
		"command": guard,
		"args":    []string{"--token-file", tokenPath, "--contract-lock", lockPath, "--", agentBinary, "acp"},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, body, 0o600); err != nil {
		t.Fatal(err)
	}
	digest, err := acp.ClientEntrySHA256(settings, "zed", "kiro", lockPath)
	if err != nil {
		t.Fatal(err)
	}
	lock := acp.RuntimeContractLock{}
	lock.Client.ConfigPath = settings
	lock.Client.ConfigSHA256 = acp.EntryDigestPrefix + digest
	lock.Agent.Path, lock.Agent.SHA256 = agentBinary, agentSHA
	lock.Guard.Path, lock.Guard.SHA256 = guard, guardSHA
	lock.Profile, lock.Mode = "locked", "action"
	if body, err = json.Marshal(lock); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if done, note := enterpriseACPSetupState(dataDir, home, "zed", "kiro", "locked", "action"); !done {
		t.Fatalf("unmodified setup is stale: %s", note)
	}
	for _, changed := range []string{agentBinary, guard} {
		original, err := os.ReadFile(changed)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(changed, append(append([]byte{}, original...), "# changed\n"...), 0o700); err != nil {
			t.Fatal(err)
		}
		if done, note := enterpriseACPSetupState(dataDir, home, "zed", "kiro", "locked", "action"); done ||
			!strings.Contains(note, "executable digest does not match the runtime contract") ||
			!strings.Contains(note, "the guard refuses to start it") {
			t.Fatalf("a changed %s reported as setup done: done=%v note=%q", filepath.Base(changed), done, note)
		}
		if err := os.WriteFile(changed, original, 0o700); err != nil {
			t.Fatal(err)
		}
		if done, note := enterpriseACPSetupState(dataDir, home, "zed", "kiro", "locked", "action"); !done {
			t.Fatalf("the restored %s is still stale: %s", filepath.Base(changed), note)
		}
	}
}

// The setup command of an enrollment a newer one replaced is refused and
// changes nothing: it overwrote the working entry and lock (GAP-0733).
func TestEnterpriseACPUserSetupRefusesAReplacedEnrollment(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Windows editor settings path is covered by the live managed run")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	stubEnterpriseACPGuardCustody(t)
	dataDir := filepath.Join(home, ".defenseclaw")
	credential, err := acp.EnsureEnterpriseCredential(t.TempDir(), "uid:1001", "zed", "kiro", "act")
	if err != nil {
		t.Fatal(err)
	}
	tokenPath, err := acp.PublishEnterpriseUserToken(dataDir, "zed", "kiro", credential.Token)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeEnterpriseACPUserEnrollment(tokenPath, "act", "action"); err != nil {
		t.Fatal(err)
	}
	guard, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	agent := filepath.Join(home, "kiro-cli")
	if err := os.WriteFile(agent, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	setup := func(profile string) error {
		_, err := setupEnterpriseACPUserFiles(enterpriseACPUserSetup{
			client: "zed", agent: "kiro", profile: profile, mode: acp.ModeObserve, dataDir: dataDir, guard: guard,
			agentBinary: agent, gatewayURL: "http://127.0.0.1:18970/api/v1/acp/evaluate",
			rerun: func(profile string, mode acp.Mode) string {
				return "setup --profile " + profile + " --mode " + string(mode)
			},
		})
		return err
	}
	if err := setup("obs"); err == nil || !strings.Contains(err.Error(), "enrolled you for zed/kiro in profile act") ||
		!strings.Contains(err.Error(), enterpriseACPRunInstruction(runtime.GOOS == "windows")+": setup --profile act --mode action") {
		t.Fatalf("the setup of a replaced enrollment: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".config", "zed", "settings.json")); !os.IsNotExist(err) {
		t.Fatalf("a refused setup wrote the editor settings: %v", err)
	}
	if err := setup("act"); err != nil {
		t.Fatalf("the setup of the current enrollment: %v", err)
	}
}

// stubEnterpriseACPGuardCustody accepts the test binary as the guard: it is
// not in an administrator-owned directory.
func stubEnterpriseACPGuardCustody(t *testing.T) {
	t.Helper()
	old := enterpriseACPGuardCustody
	enterpriseACPGuardCustody = func(string) error { return nil }
	t.Cleanup(func() { enterpriseACPGuardCustody = old })
}

// A managed setup pins only the administrator-owned guard: a copy in the home
// is refused and nothing is written (GAP-0426).
func TestEnterpriseACPUserSetupRefusesAGuardTheUserOwns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Windows custody check is covered by the live managed run")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	dataDir := filepath.Join(home, ".defenseclaw")
	credential, err := acp.EnsureEnterpriseCredential(t.TempDir(), "uid:1001", "zed", "kiro", "locked")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acp.PublishEnterpriseUserToken(dataDir, "zed", "kiro", credential.Token); err != nil {
		t.Fatal(err)
	}
	guard := filepath.Join(home, "my-acp-guard")
	agent := filepath.Join(home, "kiro-cli")
	for _, path := range []string{guard, agent} {
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_, err = setupEnterpriseACPUserFiles(enterpriseACPUserSetup{
		client: "zed", agent: "kiro", profile: "locked", mode: acp.ModeObserve, dataDir: dataDir, guard: guard,
		agentBinary: agent, gatewayURL: "http://127.0.0.1:18970/api/v1/acp/evaluate",
	})
	if err == nil || !strings.Contains(err.Error(), "not the administrator-owned DefenseClaw ACP guard") {
		t.Fatalf("a guard in the home was accepted: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(home, ".config", "zed", "settings.json")); !os.IsNotExist(statErr) {
		t.Fatalf("a refused setup wrote the editor settings: %v", statErr)
	}
}

// A managed user runs the setup the enrollment reports, on a host with no
// Python CLI: it writes the guarded editor entry into the user settings file
// (JSONC, other entries and the leading comment kept) and a contract lock the
// guard accepts, and a second entry of the same editor re-pins the first
// lock, whose settings digest it changed (GAP-0254).
func TestEnterpriseACPUserSetupWritesAnEntryAndALockTheGuardAccepts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Windows editor settings path is covered by the live managed run")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	dataDir := filepath.Join(home, ".defenseclaw")
	settings := filepath.Join(home, ".config", "zed", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settings), 0o700); err != nil {
		t.Fatal(err)
	}
	original := "// Zed settings\n{\n  // theme\n  \"theme\": \"One Dark\",\n  \"agent_servers\": {\"Other\": {\"command\": \"other\",},},\n}\n"
	if err := os.WriteFile(settings, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	guard, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if guard, err = filepath.EvalSymlinks(guard); err != nil {
		t.Fatal(err)
	}
	stubEnterpriseACPGuardCustody(t)
	serviceDir := t.TempDir()
	enroll := func(agent string) string {
		t.Helper()
		credential, err := acp.EnsureEnterpriseCredential(serviceDir, "uid:1001", "zed", agent, "locked")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := acp.PublishEnterpriseUserToken(dataDir, "zed", agent, credential.Token); err != nil {
			t.Fatal(err)
		}
		command := map[string]string{"kiro": "kiro-cli", "hermes": "hermes"}[agent]
		binary := filepath.Join(t.TempDir(), command)
		if err := os.WriteFile(binary, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return binary
	}
	setup := func(agent, binary string) (enterpriseACPUserSetupResult, error) {
		return setupEnterpriseACPUserFiles(enterpriseACPUserSetup{
			client: "zed", agent: agent, profile: "locked", mode: acp.ModeAction, dataDir: dataDir, guard: guard,
			agentBinary: binary, gatewayURL: "http://127.0.0.1:18970/api/v1/acp/evaluate",
		})
	}

	if _, err := setup("kiro", filepath.Join(t.TempDir(), "other-agent")); err == nil ||
		!strings.Contains(err.Error(), "is not the Kiro executable") {
		// A user enrolled for one agent ran another under it (GAP-0398).
		t.Fatalf("setup accepted another program as the enrolled agent: %v", err)
	}
	if _, err := setup("kiro", "kiro-cli"); err == nil {
		t.Fatal("setup without an enrolled token succeeded")
	} else if body, _ := os.ReadFile(settings); string(body) != original {
		t.Fatalf("a refused setup changed the settings file: %s", body)
	}
	kiroBinary := enroll("kiro")
	result, err := setup("kiro", kiroBinary)
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(body), "// Zed settings\n") {
		t.Fatalf("the leading comment was lost:\n%s", body)
	}
	var document struct {
		Theme   string                    `json:"theme"`
		Servers map[string]map[string]any `json:"agent_servers"`
	}
	if err := json.Unmarshal(jsonc.Strip(body), &document); err != nil {
		t.Fatalf("the rewritten settings are not valid: %v\n%s", err, body)
	}
	entry := document.Servers["DefenseClaw · Kiro"]
	args, _ := json.Marshal(entry["args"])
	if document.Theme != "One Dark" || document.Servers["Other"]["command"] != "other" ||
		entry["command"] != guard || entry["type"] != "custom" ||
		!strings.Contains(string(args), `"--contract-lock","`+result.contractLock+`"`) ||
		!strings.Contains(string(args), `"--token-file","`+result.tokenFile+`"`) {
		t.Fatalf("settings do not carry the guarded entry next to the existing ones:\n%s", body)
	}
	validate := func(agent, binary, lock string) {
		t.Helper()
		resolved, err := filepath.EvalSymlinks(binary)
		if err != nil {
			t.Fatal(err)
		}
		if err := acp.ValidateRuntimeContract(lock, "zed", agent, "locked", acp.ModeAction, resolved); err != nil {
			t.Fatalf("the guard refuses the %s lock: %v", agent, err)
		}
	}
	validate("kiro", kiroBinary, result.contractLock)
	// The per-user CLI's verify and status trust only an entry this runtime
	// recorded writing (GAP-2111).
	recordBody, err := os.ReadFile(filepath.Join(dataDir, "acp", "owned-entries.json"))
	if err != nil {
		t.Fatalf("setup wrote no owned-entries record: %v", err)
	}
	var record struct {
		Version int             `json:"version"`
		Runtime string          `json:"runtime"`
		Entries []acpOwnedEntry `json:"entries"`
	}
	if err := json.Unmarshal(recordBody, &record); err != nil {
		t.Fatal(err)
	}
	wantDigest, err := acp.RecordedEntrySHA256("zed", entry)
	if err != nil {
		t.Fatal(err)
	}
	if record.Version != 1 || record.Runtime != dataDir || len(record.Entries) != 1 ||
		record.Entries[0] != (acpOwnedEntry{Client: "zed", Agent: "kiro", ConfigPath: settings, Name: "DefenseClaw · Kiro", SHA256: wantDigest}) {
		t.Fatalf("the owned-entries record does not name the entry setup wrote:\n%s", recordBody)
	}
	if info, err := os.Stat(filepath.Join(dataDir, "acp", "owned-entries.json")); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("the owned-entries record is not private: %v %v", info, err)
	}

	hermesBinary := enroll("hermes")
	type setupOutcome struct {
		result enterpriseACPUserSetupResult
		err    error
	}
	done := make(chan setupOutcome, 1)
	if err := withACPUserSetupLock(settings, func() error {
		started := make(chan struct{})
		go func() {
			close(started)
			result, setupErr := setup("hermes", hermesBinary)
			done <- setupOutcome{result, setupErr}
		}()
		<-started
		select {
		case outcome := <-done:
			return fmt.Errorf("concurrent setup finished before the editor transaction was released: %v", outcome.err)
		case <-time.After(250 * time.Millisecond):
			return nil
		}
	}); err != nil {
		t.Fatal(err)
	}
	outcome := <-done
	if outcome.err != nil {
		t.Fatal(outcome.err)
	}
	hermes := outcome.result
	validate("hermes", hermesBinary, hermes.contractLock)
	validate("kiro", kiroBinary, result.contractLock)
	if recordBody, err = os.ReadFile(filepath.Join(dataDir, "acp", "owned-entries.json")); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(recordBody, &record); err != nil || len(record.Entries) != 2 ||
		record.Entries[0].Agent != "hermes" || record.Entries[1].Agent != "kiro" {
		t.Fatalf("a second enrollment did not keep the first entry's record: %v\n%s", err, recordBody)
	}

	// An older lock pins the whole settings file. The next enrollment uses
	// another data directory but still rewrites that one shared editor file.
	kiroLock, err := os.ReadFile(result.contractLock)
	if err != nil {
		t.Fatal(err)
	}
	var legacy map[string]any
	if err := json.Unmarshal(kiroLock, &legacy); err != nil {
		t.Fatal(err)
	}
	digest, err := acpFileSHA256(settings)
	if err != nil {
		t.Fatal(err)
	}
	legacy["client"].(map[string]any)["config_sha256"] = digest
	kiroLock, err = json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(result.contractLock, kiroLock, 0o600); err != nil {
		t.Fatal(err)
	}
	customDir := filepath.Join(home, "custom-acp")
	hermesCredential, err := acp.LoadEnterpriseCredential(serviceDir, "uid:1001", "zed", "hermes", "locked")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acp.PublishEnterpriseUserToken(customDir, "zed", "hermes", hermesCredential.Token); err != nil {
		t.Fatal(err)
	}
	if _, err := setupEnterpriseACPUserFiles(enterpriseACPUserSetup{
		client: "zed", agent: "hermes", profile: "locked", mode: acp.ModeAction, dataDir: customDir,
		guard: guard, agentBinary: hermesBinary, gatewayURL: "http://127.0.0.1:18970/api/v1/acp/evaluate",
	}); err != nil {
		t.Fatal(err)
	}
	validate("kiro", kiroBinary, result.contractLock)
}

// A managed revoke leaves the editor entry and the contract lock, and the
// per-user `defenseclaw acp remove` is refused on a managed computer: the
// page names the files setup wrote, so the user can remove them (GAP-0657).
func TestManagedACPPageNamesWhatRevokeLeaves(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the page gives the Unix paths with ~")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	data, err := os.ReadFile(filepath.Join("..", "..", "docs-site", "content", "docs", "acp-guard", "index.mdx"))
	if err != nil {
		t.Fatal(err)
	}
	page := strings.Join(strings.Fields(string(data)), " ")
	tilde := func(path string) string {
		return "`~/" + filepath.ToSlash(strings.TrimPrefix(path, home+string(filepath.Separator))) + "`"
	}
	var want []string
	for _, client := range []string{"zed", "jetbrains"} {
		path, err := acpClientConfigPath(client)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, tilde(path))
	}
	lock := acpContractLockPath(filepath.Join(home, ".defenseclaw"), "zed", "kiro")
	want = append(want, "`"+acp.ManagedEntryName("kiro")+"`", "`"+filepath.Base(lock)+"`",
		tilde(filepath.Join(filepath.Dir(lock), "<client>-<agent>.contract-lock.json")),
		"but not the editor entry or the contract lock", "`defenseclaw acp remove` is a per-user command and is refused on a managed computer")
	for _, w := range want {
		if !strings.Contains(page, w) {
			t.Errorf("acp-guard/index.mdx does not name %s", w)
		}
	}
}
