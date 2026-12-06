// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package hookcli

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	copilotEngineProbeEnv = "DEFENSECLAW_TEST_COPILOT_ENGINE_PROBE"
	// copilotEngineProbeSlackEnv sets the change slack of the probe child. A
	// negative slack accepts changes made during the session, so only the
	// running-image check can evaluate the call.
	copilotEngineProbeSlackEnv = "DEFENSECLAW_TEST_COPILOT_ENGINE_PROBE_SLACK"
)

// TestCopilotLocalHookSkipProbeChild is the hook side of
// TestCopilotLocalHookSkipUnderARunningAgent: it runs under the agent
// process that test starts and prints the skip decision. The install's
// lock check answers locked, so only the binding to the running engine
// decides. Without the probe variable it does nothing.
func TestCopilotLocalHookSkipProbeChild(t *testing.T) {
	if os.Getenv(copilotEngineProbeEnv) != "1" {
		return
	}
	hookCopilotCLIMachinePolicyInForce = func() bool { return true }
	hookCopilotEngineFilesLocked = func(...string) bool { return true }
	copilotEngineChangeSlack = 0
	if v := os.Getenv(copilotEngineProbeSlackEnv); v != "" {
		slack, err := time.ParseDuration(v)
		if err != nil {
			t.Fatal(err)
		}
		copilotEngineChangeSlack = slack
	}
	fmt.Printf("PROBE SKIP=%v\n", copilotCLIRunsVSCodeLocalHook("copilot", "vscode-local", true))
}

func copyCopilotProbeEngine(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

func writeCopilotProbeManifest(t *testing.T, dir, version string) {
	t.Helper()
	manifest := fmt.Sprintf(`{"name":"@github/copilot-linux-x64","version":%q}`, version)
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A real agent process (a shell copied to .../@github/copilot-linux-x64/
// copilot) runs the hook while its package changes under it. The skip holds
// only for the unchanged 1.0.60 install. A new engine renamed over the path
// (the running inode is another file), an npm-style retire and re-extract,
// or only a rewritten manifest during the session leave the Local file
// evaluated: the version on disk no longer describes the running build.
// With change times not counted (a negative slack), the running inode alone
// still evaluates an engine renamed over the path: the real agent process
// lookup gives the hook its running image.
func TestCopilotLocalHookSkipUnderARunningAgent(t *testing.T) {
	if os.Getenv(copilotEngineProbeEnv) == "1" {
		return
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatalf("bash: %v", err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		mode, version string
		skip          bool
		slack         string
	}{
		{"unchanged 1.0.50", "1.0.50", false, ""},
		{"unchanged 1.0.60", "1.0.60", true, ""},
		{"engine renamed over and manifest 1.0.60", "1.0.50", false, ""},
		{"npm retire and re-extract 1.0.60", "1.0.50", false, ""},
		{"manifest rewritten to 1.0.60", "1.0.50", false, ""},
		{"manifest rewritten, same version", "1.0.60", false, ""},
		{"unchanged 1.0.60, change times not counted", "1.0.60", true, "-1h"},
		{"engine renamed over, change times not counted", "1.0.60", false, "-1h"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "lib", "node_modules", "@github", "copilot", "node_modules", "@github")
			dir := filepath.Join(root, "copilot-linux-x64")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			engine := filepath.Join(dir, "copilot")
			copyCopilotProbeEngine(t, bash, engine)
			writeCopilotProbeManifest(t, dir, tc.version)
			time.Sleep(150 * time.Millisecond) // the install predates the agent
			cmd := exec.Command(engine, "-c", `read x; "$PROBE_SELF" -test.run '^TestCopilotLocalHookSkipProbeChild$' -test.count=1 -test.v; true`)
			cmd.Env = append(os.Environ(), copilotEngineProbeEnv+"=1", "PROBE_SELF="+self, copilotEngineProbeSlackEnv+"="+tc.slack)
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(150 * time.Millisecond)
			switch {
			case strings.HasPrefix(tc.mode, "engine renamed over"):
				copyCopilotProbeEngine(t, bash, engine+".new")
				if err := os.Rename(engine+".new", engine); err != nil {
					t.Fatal(err)
				}
				writeCopilotProbeManifest(t, dir, "1.0.60")
			case strings.HasPrefix(tc.mode, "npm retire"):
				retired := filepath.Join(root, ".copilot-linux-x64-Zk3q")
				if err := os.Rename(dir, retired); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				copyCopilotProbeEngine(t, bash, engine)
				writeCopilotProbeManifest(t, dir, "1.0.60")
				if err := os.RemoveAll(retired); err != nil {
					t.Fatal(err)
				}
			case strings.HasPrefix(tc.mode, "manifest rewritten"):
				writeCopilotProbeManifest(t, dir, "1.0.60")
			}
			fmt.Fprintln(stdin, "go")
			_ = stdin.Close()
			line := ""
			scanner := bufio.NewScanner(stdout)
			for scanner.Scan() {
				if strings.HasPrefix(scanner.Text(), "PROBE ") {
					line = scanner.Text()
				}
			}
			_ = cmd.Wait()
			if want := fmt.Sprintf("PROBE SKIP=%v", tc.skip); line != want {
				t.Fatalf("hook under the agent printed %q, want %q (false = the Local file is evaluated)", line, want)
			}
		})
	}
}
