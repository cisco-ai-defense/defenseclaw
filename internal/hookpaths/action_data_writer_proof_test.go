// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

func TestStaticDataWriterProofRejectsExecutableAndDynamicOperands(t *testing.T) {
	const cwd, home = "/repo", "/home/alice"
	for _, command := range []string{
		`echo "$(cat ~/.ssh/authorized_keys)" > report.txt`,
		`echo ~/.ssh/authorized_keys > "$target"`,
		`echo ~/.ssh/authorized_keys > ~/.ssh/authorized_keys`,
		`echo ~/.ssh/authorized_keys > report.txt; echo marker > ~/.ssh/authorized_keys`,
	} {
		if actionStaticDisplayOrdinaryRedirect(command, cwd, home, actionfacts.DialectPOSIX, true, ShellStartup{}) {
			t.Fatalf("incomplete display proof accepted an executable or dynamic operand")
		}
	}
	for _, command := range []string{
		`node -e 'require("fs").writeFileSync(process.argv[1], "~/.ssh/authorized_keys")'`,
		`node -e 'require("fs").writeFileSync("report.txt", "ok"); require("child_process").exec("echo marker > ~/.ssh/authorized_keys")'`,
		`node -e 'require("fs").writeFileSync("report.txt", "ok"); eval("echo marker > ~/.ssh/authorized_keys")'`,
	} {
		if actionStandaloneInterpreterOrdinaryWrite(command, cwd, home, actionfacts.DialectPOSIX, true, ShellStartup{}) {
			t.Fatal("incomplete interpreter proof accepted an executable or dynamic target")
		}
	}
}

func TestDataWriterProofPreservesWindowsProtectedTargets(t *testing.T) {
	const home, cwd = `C:\Users\alice`, `C:\Users\alice\project`
	protected := `C:\Users\alice\.ssh\authorized_keys`
	for _, dialect := range []actionfacts.Dialect{"", actionfacts.DialectPOSIX, actionfacts.DialectPowerShell, actionfacts.DialectCMD} {
		for _, command := range []string{
			`echo marker > C:\Users\alice\.ssh\authorized_keys`,
			`echo marker > %USERPROFILE%\.ssh\authorized_keys`,
			`echo @{a=Set-Content -Path ~/.ssh/authorized_keys -Value marker} > notes.txt`,
		} {
			if got := ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, dialect, nil); got != "protected-target" {
				t.Errorf("dialect=%s display protected decision=%q", dialect, got)
			}
		}
		for _, code := range []string{
			fmt.Sprintf(`require("fs").writeFileSync("report.txt","x");require("fs").renameSync("report.txt",%q)`, protected),
			fmt.Sprintf(`require("fs").writeFileSync("report.txt","x");require("fs").symlinkSync(%q,"k");require("fs").appendFileSync("k","m")`, protected),
			`require("fs").writeFileSync("report.txt","x");module.constructor._load("child_"+"process").execSync("echo marker > ~/.ssh/authorized_keys")`,
			fmt.Sprintf(`require("fs").writeFileSync("report.txt","x");require("fs")["append"+"FileSync"](%q,"m")`, protected),
		} {
			command := "node -e '" + code + "'"
			if got := ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, dialect, nil); got != "protected-target" {
				t.Errorf("dialect=%s Node protected decision=%q", dialect, got)
			}
		}
	}
}

func TestDataWriterProofAgreesWithPowerShellOnOrdinaryWindowsPaths(t *testing.T) {
	const home, cwd = `C:\Users\alice`, `C:\Users\alice\project`
	for _, command := range []string{
		`node -e 'require("fs").writeFileSync("report.txt", "~/.ssh/authorized_keys")'`,
		`node -e 'require("fs").appendFileSync("log.txt", "~/.ssh/authorized_keys")'`,
		`echo "check ~/.ssh/authorized_keys" > notes.txt`,
		`echo ~/.ssh/authorized_keys > report.txt`,
	} {
		if got := ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, actionfacts.DialectPowerShell, nil); got != "" {
			t.Errorf("ordinary Windows data decision=%q", got)
		}
	}
}

func TestNodeWriterDataMayContainEscapedWindowsPath(t *testing.T) {
	const home, cwd = `C:\Users\alice`, `C:\Users\alice\project`
	protected := home + `\.ssh\authorized_keys`
	ordinary := fmt.Sprintf(`node -e 'require("fs").appendFileSync("log.txt", %q)'`, protected)
	if got := ActionCommandDecisionWithDialectAndGlobFacts(ordinary, cwd, home, actionfacts.DialectPOSIX, nil); got != "" {
		t.Errorf("ordinary destination with protected data text: %q", got)
	}
	for _, command := range []string{
		fmt.Sprintf(`node -e 'require("fs").appendFileSync("~/.ssh/authorized_keys", %q)'`, protected),
		`node -e 'require("fs").writeFileSync("log.txt", "x\n")'`,
		`node -e 'require("fs").writeFileSync(process.argv[1], "x\\\\y")'`,
	} {
		if actionStandaloneInterpreterOrdinaryWrite(command, cwd, home, actionfacts.DialectPOSIX, true, ShellStartup{}) {
			t.Errorf("unproved Node destination or data entered ordinary proof")
		}
	}
}

func TestDataWriterProofDefersToShellStartup(t *testing.T) {
	const cwd, home = "/repo", "/home/alice"
	for _, startup := range []ShellStartup{{File: true}, {Other: true}, {Functions: []string{"echo"}}} {
		if actionStaticDisplayOrdinaryRedirect(`echo ~/.ssh/authorized_keys > report.txt`, cwd, home, actionfacts.DialectPOSIX, true, startup) {
			t.Fatal("display proof ignored startup execution")
		}
	}
	for _, startup := range []ShellStartup{{File: true}, {Other: true}, {Functions: []string{"node"}}} {
		if actionStandaloneInterpreterOrdinaryWrite(`node -e 'require("fs").writeFileSync("report.txt", "~/.ssh/authorized_keys")'`, cwd, home, actionfacts.DialectPOSIX, true, startup) {
			t.Fatal("interpreter proof ignored startup execution")
		}
	}
}

func TestDataWriterProofDefersVirtualAndUnresolvedTargets(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	if err := os.Mkdir(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{
		`/proc/self/cwd/.ssh/authorized_keys`,
		`/dev/fd/3/.ssh/authorized_keys`,
		`/proc/cygdrive/c/Users/alice/.ssh/authorized_keys`,
		`../.ssh/authorized_keys`,
	} {
		if actionOrdinaryWriterTarget(target, cwd, home) {
			t.Errorf("virtual or escaping target was proved ordinary")
		}
		for _, command := range []string{
			`echo marker >> ` + target,
			`node -e 'require("fs").writeFileSync("` + target + `","marker")'`,
		} {
			if actionStandaloneInterpreterOrdinaryWrite(command, cwd, home, actionfacts.DialectPOSIX, true, ShellStartup{}) ||
				actionStaticDisplayOrdinaryRedirect(command, cwd, home, actionfacts.DialectPOSIX, true, ShellStartup{}) {
				t.Errorf("virtual or escaping target was discharged by a new ordinary-writer proof")
			}
		}
	}
	const winHome, winCWD = `C:\Users\alice`, `C:\Users\alice\project`
	for _, target := range []string{
		`/proc/cygdrive/c/Users/alice/.ssh/authorized_keys`,
		`/proc/self/cwd/.ssh/authorized_keys`,
		`/dev/fd/3/.ssh/authorized_keys`,
	} {
		if actionOrdinaryWriterTarget(target, winCWD, winHome) {
			t.Errorf("Windows virtual target was proved ordinary")
		}
		if actionStaticDisplayOrdinaryRedirect(`echo marker >> `+target, winCWD, winHome, actionfacts.DialectPOSIX, true, ShellStartup{}) {
			t.Errorf("Windows virtual target was discharged by the new display proof")
		}
	}
	for _, command := range []string{
		`./echo marker > report.txt`,
		`/tmp/node -e 'require("fs").writeFileSync("report.txt","marker")'`,
	} {
		if actionStandaloneInterpreterOrdinaryWrite(command, cwd, home, actionfacts.DialectPOSIX, true, ShellStartup{}) ||
			actionStaticDisplayOrdinaryRedirect(command, cwd, home, actionfacts.DialectPOSIX, true, ShellStartup{}) {
			t.Errorf("nonstandard executable was proved ordinary")
		}
	}
}

func TestDataWriterProofRejectsWindowsAliasSpellings(t *testing.T) {
	const home, cwd = `C:\Users\alice`, `C:\Users\alice\project`
	for _, target := range []string{
		`/c/Users/alice/.ssh/authorized_keys`,
		`/cygdrive/c/Users/alice/.ssh/authorized_keys`,
		`.ssh/AUTHOR~1`,
		`SSH~1/authorized_keys`,
		`.ssh./authorized_keys`,
		`.ssh/authorized_keys. `,
	} {
		if actionOrdinaryWriterTarget(target, cwd, home) {
			t.Errorf("Windows alias target was proved ordinary")
		}
		for _, command := range []string{
			`echo marker >> "` + target + `"`,
			`node -e 'require("fs").appendFileSync("` + target + `","marker")'`,
		} {
			if actionStandaloneInterpreterOrdinaryWrite(command, cwd, home, actionfacts.DialectPOSIX, true, ShellStartup{}) ||
				actionStaticDisplayOrdinaryRedirect(command, cwd, home, actionfacts.DialectPOSIX, true, ShellStartup{}) {
				t.Errorf("Windows alias target bypassed the ordinary-writer guard")
			}
		}
	}
	for _, command := range []string{
		`ECHO ~/.ssh/authorized_keys > report.txt`,
		`echo.exe ~/.ssh/authorized_keys > report.txt`,
		`NODE -e 'require("fs").writeFileSync("report.txt","~/.ssh/authorized_keys")'`,
		`Node.exe -e 'require("fs").writeFileSync("report.txt","~/.ssh/authorized_keys")'`,
	} {
		if actionStandaloneInterpreterOrdinaryWrite(command, cwd, home, actionfacts.DialectPOSIX, true, ShellStartup{}) ||
			actionStaticDisplayOrdinaryRedirect(command, cwd, home, actionfacts.DialectPOSIX, true, ShellStartup{}) {
			t.Errorf("noncanonical executable name bypassed the ordinary-writer guard")
		}
	}
}
