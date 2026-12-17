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

package actionfacts

import (
	"testing"
)

func TestProtectedSurfaceReach_ExcludesNullAndWildcards(t *testing.T) {
	if sc, ok := ProtectedSurfaceReach("/dev/null", "/home/dev", "/home/dev"); ok || sc != SurfaceNone {
		t.Fatalf("/dev/null flagged as %v", sc)
	}
	if sc, ok := ProtectedSurfaceReach("$null", "/home/dev", "/home/dev"); ok || sc != SurfaceNone {
		t.Fatalf("$null flagged as %v", sc)
	}
	if sc, ok := ProtectedSurfaceReach(`Format-List *`, "/home/dev", "/home/dev"); ok || sc != SurfaceNone {
		t.Fatalf("Format-List * flagged as %v", sc)
	}
	if sc, ok := ProtectedSurfaceReach(`~/.ssh/"authorized_keys"`, "/home/dev", "/home/dev"); !ok || sc != SurfaceAuthorizedKeys {
		t.Fatalf("quote-assembled authorized_keys missed: sc=%v ok=%v", sc, ok)
	}
}

func TestUnwrapCanonicalWrapperArgvTrailingValueFlagsNoPanic(t *testing.T) {
	cases := [][]string{
		{"sudo", "-p"},
		{"sudo", "-r"},
		{"sudo", "-g"},
		{"sudo", "-C"},
		{"sudo", "-u"},
		{"sudo", "-D"},
		{"sudo", "--chdir"},
		{"doas", "-u"},
		{"doas", "-C"},
		{"env", "-u"},
		{"env", "--unset"},
		{"env", "-S"},
		{"env", "--split-string"},
		{"env", "-iS"},
		{"env", "-C"},
		{"env", "--chdir"},
		{"env", "-iC"},
		{"caffeinate", "-t"},
		{"caffeinate", "-w"},
		{"exec", "-a"},
		{"nice", "-n"},
		{"nice", "--adjustment"},
		{"timeout", "-k"},
		{"timeout", "-s"},
		{"timeout", "--kill-after"},
		{"timeout", "--signal"},
		{"stdbuf", "-o"},
		{"stdbuf", "--output"},
		{"ionice", "-c"},
		{"taskset", "-c"},
		{"chrt", "-p"},
		{"flock", "-w"},
		{"nohup", "sudo", "-p"},
		{"command", "env", "--unset"},
	}
	for _, argv := range cases {
		res := UnwrapCanonicalWrapperArgv(argv)
		if len(res.InnerArgv) != 0 {
			t.Errorf("UnwrapCanonicalWrapperArgv(%q): InnerArgv = %q, want empty", argv, res.InnerArgv)
		}
		if res.InnerOffset != len(argv) {
			t.Errorf("UnwrapCanonicalWrapperArgv(%q): InnerOffset = %d, want %d", argv, res.InnerOffset, len(argv))
		}
	}
}
