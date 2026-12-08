// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"reflect"
	"sync"
	"testing"
)

func TestAnalyzeCallScopeReuseAndEviction(t *testing.T) {
	end := BeginCallScope()
	in := Input{
		Tool:        "Bash",
		Command:     "echo hello > out.txt && cat ~/.ssh/id_rsa",
		CWD:         "/home/dev/project",
		ActiveHome:  "/home/dev",
		DialectHint: DialectPOSIX,
	}
	f1 := Analyze(in)
	f2 := Analyze(in)
	if f1.Parse.Status != f2.Parse.Status || len(f1.Commands) != len(f2.Commands) || len(f1.Paths) != len(f2.Paths) {
		t.Fatalf("cached Analyze output mismatch: %+v vs %+v", f1, f2)
	}
	// Mutating appended slice on f1 must not corrupt cached f2.
	f1.Paths = append(f1.Paths, PathFact{Value: "/tmp/mutated"})
	f3 := Analyze(in)
	if len(f3.Paths) != len(f2.Paths) {
		t.Fatalf("appending to caller Paths mutated cached slice: got %d, want %d", len(f3.Paths), len(f2.Paths))
	}
	// analyzeWithRedirectTargets must hit the same scope entry.
	f4, cap4 := analyzeWithRedirectTargets(in, "")
	if !reflect.DeepEqual(f4.Commands, f2.Commands) || cap4.source == "" {
		t.Fatalf("analyzeWithRedirectTargets mismatch: commands=%d source=%q", len(f4.Commands), cap4.source)
	}

	end()
	end()

	analyzeScope.mu.Lock()
	remaining := len(analyzeScope.entries)
	analyzeScope.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("analyzeScope leaked %d entries after end", remaining)
	}
}

func TestAnalyzeCallScopeConcurrentRaceFree(t *testing.T) {
	var wg sync.WaitGroup
	cmds := []string{
		"git status",
		"rm -rf ~/.defenseclaw/config.yaml",
		"for f in *.go; do echo \"$f\"; done",
	}
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			end := BeginCallScope()
			defer end()
			in := Input{
				Tool:        "Bash",
				Command:     cmds[id%len(cmds)],
				CWD:         "/home/dev/project",
				ActiveHome:  "/home/dev",
				DialectHint: DialectPOSIX,
			}
			_ = Analyze(in)
			_ = Analyze(in)
		}(g)
	}
	wg.Wait()
	analyzeScope.mu.Lock()
	remaining := len(analyzeScope.entries)
	analyzeScope.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("concurrent analyzeScopes leaked %d entries", remaining)
	}
}

func TestAnalyzeCallScopeDistinguishesPowerShellLauncherBody(t *testing.T) {
	end := BeginCallScope()
	defer end()

	base := Input{
		Tool:            "PowerShell",
		Command:         `Set-Content -Path $HOME/.defenseclaw/config.yaml -Value x`,
		CWD:             `C:\Users\alice\proj`,
		ActiveHome:      "/nonexistent-home",
		DialectHint:     DialectPowerShell,
		WindowsHookHost: true,
	}
	plain := Analyze(base)
	launcherIn := base
	launcherIn.PowerShellLauncherBody = true
	launcher := Analyze(launcherIn)

	if analyzeInputEqual(base, launcherIn) {
		t.Fatal("analyzeInputEqual must distinguish PowerShellLauncherBody")
	}
	foundPlain, foundLauncher := false, false
	for _, p := range plain.Paths {
		if p.Normalized == "/nonexistent-home/.defenseclaw/config.yaml" {
			foundPlain = true
		}
	}
	for _, p := range launcher.Paths {
		if p.Normalized == "/nonexistent-home/.defenseclaw/config.yaml" {
			foundLauncher = true
		}
	}
	if foundPlain {
		t.Fatalf("unexpected expanded home path on plain WindowsHookHost PowerShell input: %+v", plain.Paths)
	}
	if !foundLauncher {
		t.Fatalf("PowerShellLauncherBody=true missed expanded POSIX home path (stale CallScope cache hit): %+v", launcher.Paths)
	}
}

func TestAnalyzeInputEqualCoversEveryInputField(t *testing.T) {
	// Every Input field except CredentialWalkBudget and ClientSearchCredentialReads
	// (attached after analyzeReading) must differentiate analyzeInputEqual.
	excluded := map[string]bool{
		"CredentialWalkBudget":        true,
		"ClientSearchCredentialReads": true,
	}
	rt := reflect.TypeOf(Input{})
	var base Input
	for i := range rt.NumField() {
		f := rt.Field(i)
		if excluded[f.Name] {
			continue
		}
		var mod Input
		v := reflect.ValueOf(&mod).Elem().Field(i)
		switch f.Type.Kind() {
		case reflect.String:
			if v.CanSet() {
				v.SetString("x")
			} else {
				// unexported string (none currently)
				t.Fatalf("unhandled unexported string field %s", f.Name)
			}
		case reflect.Bool:
			if v.CanSet() {
				v.SetBool(true)
			} else if f.Name == "folderUnknown" {
				mod.folderUnknown = true
			} else {
				t.Fatalf("unhandled unexported bool field %s", f.Name)
			}
		case reflect.Slice:
			switch f.Name {
			case "Args":
				mod.Args = []byte(`{"command":"x"}`)
			case "Argv":
				mod.Argv = []string{"x"}
			case "ActiveAgentFiles":
				mod.ActiveAgentFiles = []string{"/a"}
			case "ActiveAgentFilesCaseInsensitive":
				mod.ActiveAgentFilesCaseInsensitive = []string{"/a"}
			case "ClientWorkingDirectories":
				mod.ClientWorkingDirectories = []string{"/a"}
			case "CurlCapabilities":
				mod.CurlCapabilities = []CurlCapability{{Executable: "/usr/bin/curl"}}
			default:
				t.Fatalf("unhandled slice field %s", f.Name)
			}
		case reflect.Map:
			switch f.Name {
			case "ActiveStateTreeNames":
				mod.ActiveStateTreeNames = map[string]string{"k": "1"}
			case "ClientResolvedTargets":
				mod.ClientResolvedTargets = map[string]string{"k": "/v"}
			case "ClientNativeFileContents":
				mod.ClientNativeFileContents = map[string]string{"/k": "v"}
			default:
				t.Fatalf("unhandled map field %s", f.Name)
			}
		case reflect.Array:
			if f.Name == "CredentialLineageHMACKey" {
				mod.CredentialLineageHMACKey[0] = 1
			} else {
				t.Fatalf("unhandled array field %s", f.Name)
			}
		default:
			t.Fatalf("unhandled field %s kind=%s", f.Name, f.Type.Kind())
		}
		if analyzeInputEqual(base, mod) {
			t.Errorf("analyzeInputEqual ignored Input.%s", f.Name)
		}
	}
}
