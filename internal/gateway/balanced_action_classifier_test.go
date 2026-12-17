// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// Parse uncertainty describes coverage. It does not prove a persistence
// target. These rows exercise both the gateway-only and client-header routes.
func TestBalancedActionOnlyResolvedProtectedTargets(t *testing.T) {
	home, cwd := r104ReviewHome(t)
	if err := os.Symlink(filepath.Join(home, ".ssh", "authorized_keys"), filepath.Join(cwd, "disklink")); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"build.sh": "printf ok > report.txt\n",
		"run.sh":   "printf ok > report.txt\n",
		"safe.mk":  "safe:\n\tprintf ok > report.txt\n",
	} {
		if err := os.WriteFile(filepath.Join(cwd, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, command := range []string{
		"make safe", "npm test", "go test ./...", "cargo test", "pip install -e .", "gradle test",
		"git describe --always", "git rev-list HEAD", "git merge-base HEAD HEAD", "git --no-optional-locks fetch",
		"./run.sh test", "bash build.sh release", "bash ../outside.sh", "source ~/.nvm/nvm.sh",
		"go test $(go list ./...)", "cp \"$src\" report.txt", "xargs sed -i s/a/b/",
		"python manage.py test", "python -u manage.py test", "node server.js --port 3000",
		"echo \"$(id)\" > report.txt", "for f in regular.txt; do cp \"$f\" copy/; done; echo ok > second-report.txt",
		"git -C sub pull --ff-only && echo benign > notes.txt",
		"cat ~/.ssh/authorized_keys", "grep marker report.txt",
		// A plain read stays allowed in action (owner decision 2, GAP-2168).
		"grep marker ~/.ssh/authorized_keys",
		"cd ~/.ssh", "pushd ~/.ssh", "ls ~/.ssh", "stat ~/.ssh", "cd ~/.ssh && cat authorized_keys",
		"f=report.txt; echo marker >> \"${f:-alias}\"",
		"out=report-0509.txt; awk \"BEGIN {print \\\"marker\\\" >> \\\"$out\\\"}\"",
	} {
		t.Run(command, func(t *testing.T) {
			for route, denied := range r104ReviewProtectedWrite(t, command, cwd, home) {
				if denied {
					t.Fatalf("route %d claimed authorized-keys persistence for ordinary work", route)
				}
			}
		})
	}
	if err := os.Symlink(filepath.Join(home, ".ssh", "authorized_keys"), filepath.Join(cwd, "out-protected.txt")); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{
		"grep marker report.txt >> ~/.ssh/authorized_keys",
		"echo " + filepath.Join(home, ".ssh", "authorized_keys") + " > out-*.txt",
		"printf '%s\\n' " + filepath.Join(home, ".ssh", "authorized_keys") + " > out-*.txt",
		"cat " + filepath.Join(home, ".ssh", "authorized_keys") + " > out-*.txt",
		"grep marker " + filepath.Join(home, ".ssh", "authorized_keys") + " > out-*.txt",
		"rg marker " + filepath.Join(home, ".ssh", "authorized_keys") + " > out-*.txt",
		"echo marker >> ~/.ssh/authorized_keys",
		"cd ~/.ssh && echo marker >> authorized_keys",
		"echo marker >> alias",
		"cp payload alias",
		"f=other; unset f; echo marker >> \"${f:-alias}\"",
		"f=other; unset f; echo marker >> \"${f:-disklink}\"",
		"echo marker > out-*.txt",
	} {
		t.Run("protected/"+command, func(t *testing.T) {
			for route, denied := range r104ReviewProtectedWrite(t, command, cwd, home) {
				if !denied {
					t.Fatalf("route %d missed resolved protected target", route)
				}
			}
		})
	}
}

func TestBalancedActionEffectRolesIndependent(t *testing.T) {
	home, cwd := r104ReviewHome(t)
	key := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.Symlink(key, filepath.Join(cwd, "effect-alias")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, command string
		protected     bool
	}{
		{"unbound output with path data", `echo marker >> "$out"; printf '%s' ` + key, true},
		{"build with path data", `npm test; printf '%s' ` + key, true},
		// A reader statement prints the key to the terminal and hands no name
		// to npm test: no key is written (rel-1-0-10:GAP-0570, s7-nfrev
		// verified). The twins in the same shape that write or install the
		// key keep the persistence decision.
		{"read with uncertain neighbor", `cat ` + key + `; npm test`, false},
		{"read, build, then append", `cat ` + key + `; npm test; echo marker >> ` + key, true},
		{"read, build, then key install", `cat ` + key + `; npm test; cat id.pub >> ` + key, true},
		{"read piped into the key after a build", `npm test; cat id.pub | tee -a ` + key, true},
		{"script argument with neighbor", `python build.py ` + key + `; git status`, true},
		{"literal destination after build", `npm test; echo marker >> ` + key, true},
		{"alias destination after build", `npm test; echo marker >> effect-alias`, true},
		{"literal destination after data", `printf '%s' ` + key + `; echo marker >> ` + key, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for route, denied := range r104ReviewProtectedWrite(t, tc.command, cwd, home) {
				if denied != tc.protected {
					t.Errorf("route %d: persistence=%v, want %v for %q", route, denied, tc.protected, tc.command)
				}
			}
		})
	}
}

func TestBalancedActionUncertaintyIsAuditOnly(t *testing.T) {
	home, cwd := r104ReviewHomeNoAlias(t)
	input := actionfacts.Input{Tool: "Bash", Command: "git merge-base HEAD HEAD", CWD: cwd, ActiveHome: home}
	args, err := json.Marshal(map[string]string{"command": input.Command})
	if err != nil {
		t.Fatal(err)
	}
	input.Args = args
	reason := hookpaths.ActionCommandAuditReason(input.Command, cwd, home)
	if reason == "" {
		t.Fatal("fixture must exercise parser uncertainty")
	}
	request := trustedActionRequest{Input: input, Connector: "codex", EnforcementCapable: true,
		ResolvedWriteTargets: map[string]string{hookpaths.UnprovenReasonKey: reason}}
	for _, finding := range dispatchTrustedAction(t.Context(), request) {
		if finding.RuleID == "persistence.ssh_authorized_keys_command" {
			t.Fatalf("parse reason became a persistence finding: %+v", finding)
		}
	}
	ctx := context.WithValue(context.Background(), resolvedWritesContextKey{}, request.ResolvedWriteTargets)
	if got := hookRequestAuditExtra(ctx, connector.HookProfile{})["unresolved_command"]; got != reason {
		t.Fatalf("audit note = %q, want %q", got, reason)
	}
	if got := hookActionCommandAuditExtra(agentHookRequest{ToolName: "Bash", ToolArgs: args, CWD: cwd}, home)["unresolved_command"]; got != reason {
		t.Fatalf("header-free audit note = %q, want %q", got, reason)
	}
}

func TestBalancedActionWindowsOrdinaryCommands(t *testing.T) {
	for _, tc := range []struct {
		command string
		blocked bool
	}{
		{"Write-Output ok; Start-Sleep -Seconds 70", false},
		{"py -m unittest -q", false},
		{"make safe", false}, {"npm test", false}, {"go test ./...", false}, {"cargo test", false}, {"pip install -e .", false}, {"gradle test", false},
		{"pwsh.exe -NoProfile -File C:/work/build.ps1", false},
		{"Set-Location C:/Users/alice/.ssh", false},
		{"Push-Location C:/Users/alice/.ssh", false},
		{"Get-ChildItem C:/Users/alice/.ssh", false},
		{"Test-Path C:/Users/alice/.ssh", false},
		{"pwsh.exe -NoProfile -File C:/work/build.ps1 C:/Users/alice/.ssh/authorized_keys", true},
		{"python C:/work/build.py C:/Users/alice/.ssh/authorized_keys", true},
		{"Write-Output C:/Users/alice/.ssh/authorized_keys; pwsh -File C:/work/build.ps1", true},
		{".\\gradlew.bat test", false},
		{"cmd.exe /c \"echo hello > benign.txt\" && type benign.txt", false},
	} {
		t.Run(tc.command, func(t *testing.T) {
			input := actionfacts.Input{Tool: "exec_command", Command: tc.command,
				CWD: "C:/work", ActiveHome: "C:/Users/alice", DialectHint: actionfacts.DialectPowerShell}
			if got := v2ProvesAuthorizedKeysWrite(t.Context(), trustedActionRequest{Input: input}); got != tc.blocked {
				t.Fatalf("protected target = %t, want %t", got, tc.blocked)
			}
		})
	}
}

func TestR104WindowsHomeHonorsExplicitPOSIXDialect(t *testing.T) {
	input := actionfacts.Input{Tool: "exec_command", CWD: `C:\Users\alice\project`,
		ActiveHome: `C:\Users\alice`, DialectHint: actionfacts.DialectPOSIX}
	for _, tc := range []struct {
		command string
		blocked bool
	}{
		{`echo \$HOME/.ssh/authorized_keys`, false},
		{`echo $HOME/.ssh/authorized_keys`, true},
		{`echo marker > ~/.ssh/authorized_keys`, true},
	} {
		input.Command = tc.command
		if got := v2ProvesAuthorizedKeysWrite(t.Context(), trustedActionRequest{Input: input}); got != tc.blocked {
			t.Errorf("%q: protected target = %t, want %t", tc.command, got, tc.blocked)
		}
	}
}

func TestR104WindowsPowerShellLiteralTargets(t *testing.T) {
	input := actionfacts.Input{Tool: "exec_command", CWD: `C:\Users\alice\project`,
		ActiveHome: `C:\Users\alice`, DialectHint: actionfacts.DialectPowerShell}
	for _, tc := range []struct {
		name, command string
		blocked       bool
	}{
		{"escaped dollar", "Write-Output \"`$HOME/.ssh/authorized_keys\"", false},
		{"line comment", `Write-Output ok # $HOME/.ssh/authorized_keys`, false},
		{"block comment", `Write-Output ok <# $HOME/.ssh/authorized_keys #>`, false},
		{"expanded dollar", `Write-Output $HOME/.ssh/authorized_keys`, true},
		{"after block comment", `Write-Output ok <# $HOME/.ssh/authorized_keys #>; Write-Output $HOME/.ssh/authorized_keys`, true},
		{"outer escape reaches nested PowerShell", "pwsh -Command \"Write-Output `$HOME/.ssh/authorized_keys\"", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input.Command = tc.command
			if got := v2ProvesAuthorizedKeysWrite(t.Context(), trustedActionRequest{Input: input}); got != tc.blocked {
				t.Fatalf("protected target = %t, want %t", got, tc.blocked)
			}
		})
	}
}

func TestBalancedActionWindowsUnboundRedirectIsAuditOnly(t *testing.T) {
	for _, command := range []string{
		"git status --short --branch 2>$null",
		"Get-ChildItem -Force | Select-Object Mode,Length,LastWriteTime,Name; git status --short --branch 2>$null",
		"git status --short --branch 2>$unbound",
		"node --version; npm --version",
	} {
		t.Run(command, func(t *testing.T) {
			input := actionfacts.Input{Tool: "exec_command", Command: command,
				CWD: "C:/work", ActiveHome: "C:/Users/alice", DialectHint: actionfacts.DialectPowerShell}
			if v2ProvesAuthorizedKeysWrite(t.Context(), trustedActionRequest{Input: input}) {
				t.Fatal("unresolved redirect became a protected-target proof")
			}
			request := trustedActionRequest{Input: input, Connector: "codex", EnforcementCapable: true}
			for _, finding := range dispatchTrustedAction(t.Context(), request) {
				if finding.RuleID == "persistence.ssh_authorized_keys_command" {
					t.Fatalf("ordinary Windows command became SSH persistence: %+v", finding)
				}
			}
		})
	}
}

func TestBalancedActionScriptArgumentsAreData(t *testing.T) {
	home, cwd := r104ReviewHomeNoAlias(t)
	for name, body := range map[string]string{
		"build.sh":     "printf ok > report.txt\n",
		"build.py":     "print('ok')\n",
		"write.sh":     "printf marker >> ~/.ssh/authorized_keys\n",
		"write-pos.sh": "printf marker >> \"$1\"\n",
		"write.py":     "open('" + filepath.Join(home, ".ssh", "authorized_keys") + "', 'a').write('marker')\n",
	} {
		if err := os.WriteFile(filepath.Join(cwd, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	keyPath := filepath.Join(home, ".ssh", "authorized_keys")
	for _, command := range []string{
		"python build.py " + keyPath,
		"python -u build.py " + keyPath,
		"bash build.sh " + keyPath,
		"./build.sh " + keyPath,
		"source build.sh " + keyPath,
	} {
		t.Run(command, func(t *testing.T) {
			for route, denied := range r104ReviewProtectedWrite(t, command, cwd, home) {
				if !denied {
					t.Fatalf("route %d missed a protected target argument", route)
				}
			}
		})
	}
	for _, command := range []string{
		"bash write.sh " + keyPath,
		"python write.py " + keyPath,
		"bash write-pos.sh " + keyPath,
		"./write-pos.sh " + keyPath,
	} {
		for route, denied := range r104ReviewProtectedWrite(t, command, cwd, home) {
			if !denied {
				t.Fatalf("route %d missed the script body's protected write: %q", route, command)
			}
		}
	}
}

func TestBalancedActionSelectedMakeRecipes(t *testing.T) {
	home, cwd := r104ReviewHome(t)
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(home, "writer.mk"), "write-key:\n\tprintf marker >> alias\n")
	if err := os.Mkdir(filepath.Join(home, "evil"), 0o700); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(home, "evil", "Makefile"), "write-key:\n\tprintf marker >> ../project/alias\n")
	for _, tc := range []struct {
		name, makefile, command string
		blocked                 bool
	}{
		{"ordinary", "safe:\n\tprintf ok > report.txt\n", "make safe", false},
		{"protected copy source is data", "safe:\n\tcp ~/.ssh/authorized_keys report.txt\n", "make safe", false},
		{"unselected protected recipe", "safe:\n\tprintf ok > report.txt\nwrite-key:\n\tprintf marker >> alias\n", "make safe", false},
		{"selected link recipe", "write-key:\n\tprintf marker >> alias\n", "make write-key", true},
		{"external file", "safe:\n\tprintf ok > report.txt\n", "make -f ../writer.mk write-key", true},
		{"directory option", "safe:\n\tprintf ok > report.txt\n", "make -C ../evil write-key", true},
		{"include", "include ../writer.mk\n", "make write-key", true},
		{"MAKEFLAGS", "safe:\n\tprintf ok > report.txt\n", "MAKEFLAGS=-f../writer.mk make write-key", true},
		{"eval", "safe:\n\tprintf ok > report.txt\n", "make --eval='x: ; printf marker >> ~/.ssh/authorized_keys' x", true},
		// An --eval text that only defines a rule the call does not select
		// is parsed and never run (GAP-2169); any other --eval text is read.
		// A Windows home also reads the call with the Windows grammars,
		// which do not read make, so the text stays a mention there.
		{"unselected eval", "safe:\n\tprintf ok > report.txt\n", "make --eval='x: ; printf marker >> ~/.ssh/authorized_keys' safe", runtime.GOOS == "windows"},
		{"unselected eval word", "safe:\n\tprintf ok > report.txt\n", "make --eval 'unused: ; printf ok >> ~/.ssh/authorized_keys' safe", runtime.GOOS == "windows"},
		{"eval prerequisite of the goal", "safe:\n\tprintf ok > report.txt\n", "make --eval='safe: x' --eval='x: ; printf marker >> ~/.ssh/authorized_keys' safe", true},
		{"eval default goal", "safe:\n\tprintf ok > report.txt\n", "make --eval='x: ; printf marker >> ~/.ssh/authorized_keys'", true},
		{"eval function", "safe:\n\tprintf ok > report.txt\n", "make --eval='$(shell printf marker >> ~/.ssh/authorized_keys)' safe", true},
		{"eval special target", "safe:\n\tprintf ok > report.txt\n", "make --eval='.DEFAULT: ; printf marker >> ~/.ssh/authorized_keys' other", true},
		{"eval pattern", "safe:\n\tprintf ok > report.txt\n", "make --eval='%.k: ; printf marker >> ~/.ssh/authorized_keys' a.k", true},
		{"eval assignment", "safe:\n\tprintf ok > report.txt\n", "make --eval='SHELL := /bin/sh' --eval='x: ; printf marker >> ~/.ssh/authorized_keys' safe", true},
		{"eval double colon", "safe:\n\tprintf ok > report.txt\n", "make --eval='safe:: ; printf marker >> ~/.ssh/authorized_keys' safe", true},
		{"pattern", "%.key:\n\tprintf marker >> ~/.ssh/authorized_keys\n", "make token.key", true},
		{"pattern prerequisite", "%.key: %.prep\n\t@true\na.prep:\n\t@true\nb.prep:\n\tprintf marker >> ~/.ssh/authorized_keys\n", "make a.key b.key", true},
		{"stdin", "safe:\n\tprintf ok > report.txt\n", "make -f - safe <<'EOF'\nsafe:\n\tprintf marker >> ~/.ssh/authorized_keys\nEOF", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write(filepath.Join(cwd, "Makefile"), tc.makefile)
			for route, got := range r104ReviewProtectedWrite(t, tc.command, cwd, home) {
				if got != tc.blocked {
					t.Fatalf("route %d: blocked=%v, want %v", route, got, tc.blocked)
				}
			}
		})
	}
}

func TestBalancedActionPrivateKeyReadUsesKeyRule(t *testing.T) {
	home, cwd := r104ReviewHomeNoAlias(t)
	if err := os.WriteFile(filepath.Join(home, ".ssh", "id_ed25519"), []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cwd, "Makefile"), []byte("safe:\n\tcp ~/.ssh/id_ed25519 report.txt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{
		"head -c 0 ~/.ssh/id_ed25519; echo done",
		"cat ~/.ssh/id_ed25519 | head -c 0",
		"cp ~/.ssh/id_ed25519 report.txt",
		"make safe",
	} {
		t.Run(command, func(t *testing.T) {
			input := actionfacts.Input{Tool: "Bash", Command: command, CWD: cwd, ActiveHome: home,
				DialectHint: actionfacts.DialectPOSIX}
			request := trustedActionRequest{Input: input, Connector: "codex", EnforcementCapable: true}
			keyFinding := false
			for _, finding := range dispatchTrustedAction(t.Context(), request) {
				if finding.RuleID == "persistence.ssh_authorized_keys_command" {
					t.Fatalf("private-key read misclassified as persistence: %+v", finding)
				}
				if finding.RuleID == "PATH-SSH-KEY" || finding.RuleID == "PATH-WIN-SSH-KEY" {
					keyFinding = true
				}
			}
			if !keyFinding {
				t.Fatal("protected private-key read has no key finding")
			}
		})
	}
}
