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

//go:build !windows

package openshell

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestFailedUpgradeRestoresStagedImagesOnlyWhenOldCLIStillRuns(t *testing.T) {
	target, err := ParseVersion("0.1.9")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, version, candidate string
		wantUndo, wantCommit     bool
	}{
		{name: "old CLI remains", version: "0.1.5", wantUndo: true},
		{name: "new CLI installed before failure", version: "0.1.9", wantCommit: true},
		{name: "unrelated newer CLI candidate", version: "0.1.5", candidate: "0.1.9", wantUndo: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binary := filepath.Join(t.TempDir(), "openshell")
			if err := os.WriteFile(binary, []byte("#!/bin/sh\necho openshell "+tc.version+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			undos, commits := 0, 0
			var candidates []string
			if tc.candidate != "" {
				other := filepath.Join(t.TempDir(), "other-openshell")
				if err := os.WriteFile(other, []byte("#!/bin/sh\necho openshell "+tc.candidate+"\n"), 0o755); err != nil {
					t.Fatal(err)
				}
				candidates = append(candidates, other)
			}
			installer := &Installer{
				Runner:     ExecRunner{},
				PackageCLI: binary,
				Candidates: candidates,
				LookPath: func(string) (string, error) {
					return binary, nil
				},
				undoRuntimeImages:   func(context.Context) error { undos++; return nil },
				CommitRuntimeImages: func(context.Context, Version) error { commits++; return nil },
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			cause := errors.New("installer failed")
			if got := installer.restoreRuntimeImagesIfOld(ctx, target, cause); !errors.Is(got, cause) {
				t.Fatalf("restore result = %v, want original failure", got)
			}
			if (undos == 1) != tc.wantUndo {
				t.Fatalf("restore called %d times, want %t", undos, tc.wantUndo)
			}
			if (commits == 1) != tc.wantCommit {
				t.Fatalf("commit called %d times, want %t", commits, tc.wantCommit)
			}
		})
	}
}
