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

package hookexec

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop/latch"
)

func TestEmergencyLatchOverridesOpenFailModeAndPreservesSecureClient(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1700000000, 0)
	curNow := now
	savedNow := emergencyLatchNow
	emergencyLatchNow = func() time.Time { return curNow }
	t.Cleanup(func() { emergencyLatchNow = savedNow })
	latchPath := filepath.Join(dir, ".emergency-stop")
	raw, err := latch.Render(5, []latch.Entry{
		{ExpiresAtUnix: now.Add(time.Hour).Unix(), ScopeKind: latch.ScopeConnectors, Connectors: []string{"claudecode"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(latchPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// OSS matching connector: overrides failMode="open" to "closed".
	opts := Options{
		Home:      dir,
		Connector: "claudecode",
		FailMode:  "open",
		Now:       func() time.Time { return now },
	}
	if got := closeDuringInstall(&opts, "open"); got != "closed" || !opts.StrictAvailability || !opts.emergencyLatchSeen || opts.emergencyLatchEpoch != 5 {
		t.Fatalf("OSS claudecode closeDuringInstall = %q, opts=%+v, want closed + latchSeen epoch 5", got, opts)
	}
	if got := noAnswerFailMode(opts, "open"); got != "closed" {
		t.Fatalf("noAnswerFailMode with active latch = %q, want closed", got)
	}

	// OSS non-matching connector: stays open.
	codexOpts := Options{
		Home:             dir,
		Connector:        "codex",
		FailMode:         "open",
		lateOrdinaryOpen: true,
		Now:              func() time.Time { return now },
	}
	if got := closeDuringInstall(&codexOpts, "open"); got != "open" || codexOpts.emergencyLatchSeen {
		t.Fatalf("OSS codex must not match claudecode-only latch: got %q", got)
	}
	if got := noAnswerFailMode(codexOpts, "open"); got != "open" {
		t.Fatalf("OSS codex noAnswerFailMode = %q, want open", got)
	}

	// Expired latch -> stays open.
	curNow = now.Add(2 * time.Hour)
	expiredOpts := Options{
		Home:             dir,
		Connector:        "claudecode",
		FailMode:         "open",
		lateOrdinaryOpen: true,
		Now:              func() time.Time { return now.Add(2 * time.Hour) },
	}
	if got := closeDuringInstall(&expiredOpts, "open"); got != "open" {
		t.Fatalf("expired latch must not close call: got %q", got)
	}
	curNow = now

	// Secure Client invariance: MUST stay open even with latch present.
	scOpts := Options{
		Home:              dir,
		Connector:         "claudecode",
		ManagedEnterprise: true,
		SecureClient:      true,
		FailMode:          "open",
		Now:               func() time.Time { return now },
	}
	if got := closeDuringInstall(&scOpts, "open"); got != "open" || scOpts.emergencyLatchSeen {
		t.Fatalf("Secure Client must ignore emergency latch in M1-M4: got %q", got)
	}

	// Corrupt latch on OSS -> fail closed!
	if err := os.WriteFile(latchPath, []byte("corrupt-data\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	corruptOpts := Options{
		Home:      dir,
		Connector: "codex",
		FailMode:  "open",
		Now:       func() time.Time { return now },
	}
	if got := closeDuringInstall(&corruptOpts, "open"); got != "closed" {
		t.Fatalf("corrupt latch must fail closed for all connectors, got %q", got)
	}
}
