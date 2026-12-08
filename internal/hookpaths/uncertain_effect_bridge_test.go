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

package hookpaths

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

func TestHookpathsDelegatesToActionfactsSingleSourceOfTruth(t *testing.T) {
	// 1. Env var classification agrees with actionfacts.
	for _, sensitive := range []string{"BASH_ENV", "ENV", "LD_PRELOAD", "GIT_SSH_COMMAND", "MANPAGER", "PROMPT_COMMAND"} {
		if !IsExecutionSensitiveEnvVar(sensitive) {
			t.Errorf("expected %s to be execution-sensitive", sensitive)
		}
	}
	for _, inert := range []string{"LANG", "TZ", "NO_COLOR", "GIT_TERMINAL_PROMPT", "CGO_ENABLED"} {
		if IsExecutionSensitiveEnvVar(inert) {
			t.Errorf("expected %s to be inert", inert)
		}
	}

	// 2. Shell command uncertainty delegates directly to actionfacts.
	got := ShellCommandUncertainEffects(`nohup env BASH_ENV=/tmp/p bash -c true`, "/home/dev/project", "/home/dev")
	if len(got) == 0 || got[0].Reason != actionfacts.UncertainStartupEnv || !got[0].ProtectedReach {
		t.Fatalf("expected UncertainStartupEnv with ProtectedReach, got %+v", got)
	}

	// 3. Complex find dispatch agrees with actionfacts.
	res, complex := FindDispatchUncertain([]string{"find", "-L", ".", "-exec", "sh", "-c", "cat {}", ";"}, "/home/dev/project", "/home/dev")
	if !complex || !res.ProtectedReach {
		t.Fatalf("expected complex find with ProtectedReach, got res=%+v complex=%v", res, complex)
	}
	resSafe, complexSafe := FindDispatchUncertain([]string{"find", "src", "-maxdepth", "3", "-name", "*.go"}, "/home/dev/project", "/home/dev")
	if complexSafe || resSafe.ProtectedReach {
		t.Fatalf("expected safe read-only find, got res=%+v complex=%v", resSafe, complexSafe)
	}
}

func TestHookpathsCollapsedWalkersDelegateToActionfactsSSOT(t *testing.T) {
	// 1. Exported bash function parsing & shell code runners agree with actionfacts.
	fn, valid, exported := actionfacts.ParseExportedBashFunc("BASH_FUNC_cp%%")
	if !exported || !valid || fn != "cp" {
		t.Fatalf("ParseExportedBashFunc(BASH_FUNC_cp%%%%) = (%q, %v, %v)", fn, valid, exported)
	}
	if _, validBad, exportedBad := actionfacts.ParseExportedBashFunc("BASH_FUNC_weird"); !exportedBad || validBad {
		t.Fatalf("expected invalid exported bash func, got valid=%v exported=%v", validBad, exportedBad)
	}
	if !actionfacts.IsShellCodeRunner("/bin/bash") || !actionfacts.IsShellCodeRunner("eval") || actionfacts.IsShellCodeRunner("ls") {
		t.Fatalf("IsShellCodeRunner mismatch")
	}

	// 2. Unified GNU/BSD find parser agrees across actionfacts and hookpaths.
	spec := actionfacts.ParseFindArgv([]string{"-L", "/tmp/work", "-maxdepth", "2", "-name", "*.json", "-exec", "rm", "-f", "{}", ";"})
	if !spec.FollowsLinks || spec.MaxDepth != 2 || spec.MaxDepthCount != 1 || len(spec.Roots) != 1 || spec.Roots[0] != "/tmp/work" || len(spec.Actions) != 1 || spec.Actions[0].Kind != "-exec" {
		t.Fatalf("unexpected ParseFindArgv spec: %+v", spec)
	}

	// 3. Unified runner child offset (xargs, flock, chroot, git) agrees with actionfacts.
	if off, ok := actionfacts.RunnerChildOffset("xargs", []string{"-0", "-n", "1", "-I", "{}", "sed", "-i", "s/a/b/", "{}"}, nil); !ok || off != 5 {
		t.Fatalf("RunnerChildOffset(xargs) = (%d, %v), want (5, true)", off, ok)
	}
	if off, ok := actionfacts.RunnerChildOffset("flock", []string{"-n", "/tmp/lock", "cp", "a", "b"}, nil); !ok || off != 2 {
		t.Fatalf("RunnerChildOffset(flock) = (%d, %v), want (2, true)", off, ok)
	}

	// 4. wrapperChangesDirectory delegates env -C / sudo -D / find -execdir to actionfacts.
	if !wrapperChangesDirectory("env", []string{"env", "-C", "/etc", "cp", "a", "b"}, []bool{true, true, true, true, true, true}) {
		t.Fatalf("expected env -C to change directory")
	}
	if !wrapperChangesDirectory("sudo", []string{"sudo", "-D", "/etc", "cp", "a", "b"}, []bool{true, true, true, true, true, true}) {
		t.Fatalf("expected sudo -D to change directory")
	}
	if !wrapperChangesDirectory("find", []string{"find", ".", "-execdir", "rm", "{}", ";"}, []bool{true, true, true, true, true, true}) {
		t.Fatalf("expected find -execdir to change directory")
	}
	if wrapperChangesDirectory("env", []string{"env", "FOO=1", "cp", "a", "b"}, []bool{true, true, true, true, true}) {
		t.Fatalf("expected plain env FOO=1 not to change directory")
	}
}
