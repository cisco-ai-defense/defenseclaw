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
