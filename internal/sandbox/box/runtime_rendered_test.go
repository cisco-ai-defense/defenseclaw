// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/compile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestBoxRenderedPolicyReadsOnlyOwnedCompleteInputs(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000043")
	if _, err := r.reserveCreatingRecord(rec); err != nil {
		t.Fatal(err)
	}
	layout, err := r.prepareLayout(rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.RenderedPolicy(context.Background(), rec.Name); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("creating Box exposed an incomplete policy: %v", err)
	}
	if _, err := r.RenderedPolicy(context.Background(), "absent"); !sandboxapi.IsCode(err, sandboxapi.CodeNotFound) {
		t.Fatalf("absent Box policy was found: %v", err)
	}
	if err := r.writeRendered(rec.ID, compile.Rendered{TOML: "name = 'box'\n", Policy: "permit fs:read;\n"}); err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{"error", "uncertain"} {
		r.records[rec.Name].Phase = phase
		if _, err := r.RenderedPolicy(context.Background(), rec.Name); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
			t.Fatalf("%s Box exposed a policy: %v", phase, err)
		}
	}
	r.records[rec.Name].Phase = "ready"
	read, err := r.RenderedPolicy(context.Background(), rec.Name)
	if err != nil || read.Backend != "box" || read.Sandbox != rec.Name || read.Source != sandboxapi.RenderedSourceLive ||
		len(read.Files) != 2 || read.Files[0].Name != "box.toml" || read.Files[0].Content != "name = 'box'\n" ||
		read.Files[1].Name != "policy.dw" || read.Files[1].Content != "permit fs:read;\n" {
		t.Fatalf("Box rendered inputs = %+v, %v", read, err)
	}
	if runtime.GOOS != "windows" {
		for _, dir := range []string{r.boxRoot, layout.Private} {
			if err := os.Chmod(dir, 0o750); err != nil {
				t.Fatal(err)
			}
			if _, err := r.RenderedPolicy(context.Background(), rec.Name); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
				t.Fatalf("weakened Box parent %s was accepted: %v", filepath.Base(dir), err)
			}
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
	r.records[rec.Name].Phase = "stopped"
	if _, err := r.RenderedPolicy(context.Background(), rec.Name); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("stopped Box promised an unimplemented restart: %v", err)
	}
	r.records[rec.Name].Phase = "ready"
	policy := filepath.Join(layout.Private, "policy.dw")
	if err := os.WriteFile(policy, []byte("altered policy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.RenderedPolicy(context.Background(), rec.Name); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("changed Box policy was reported live: %v", err)
	}
	if err := os.Remove(policy); err != nil {
		t.Fatal(err)
	}
	if _, err := r.RenderedPolicy(context.Background(), rec.Name); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("partial Box policy was reported complete: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Join(layout.Private, "box.toml"), policy); err != nil {
			t.Fatal(err)
		}
		if _, err := r.RenderedPolicy(context.Background(), rec.Name); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
			t.Fatalf("linked Box policy was reported live: %v", err)
		}
		if err := os.Remove(policy); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(policy, []byte("permit fs:read;\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := r.RenderedPolicy(context.Background(), rec.Name); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
			t.Fatalf("public Box policy was reported live: %v", err)
		}
		if err := os.Chmod(policy, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := safefile.WritePrivate(policy, []byte("permit fs:read;\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.RenderedPolicy(context.Background(), rec.Name); err != nil {
		t.Fatalf("Box policy was unreadable before the empty-file probe: %v", err)
	}
	if err := safefile.WritePrivate(policy, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.RenderedPolicy(context.Background(), rec.Name); err == nil || !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) ||
		!strings.Contains(err.Error(), "policy file cannot be read safely") {
		t.Fatalf("empty Box policy was reported live: %v", err)
	}
	if err := safefile.WritePrivate(policy, []byte("permit fs:read;\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.RenderedPolicy(context.Background(), rec.Name); err != nil {
		t.Fatalf("Box policy was unreadable before the size probe: %v", err)
	}
	if err := safefile.WritePrivate(policy, make([]byte, 16<<20+1)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.RenderedPolicy(context.Background(), rec.Name); err == nil || !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) ||
		!strings.Contains(err.Error(), "policy file cannot be read safely") {
		t.Fatalf("oversized Box policy was reported live: %v", err)
	}
	if err := safefile.WritePrivate(policy, []byte("permit fs:read;\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.RenderedPolicy(context.Background(), rec.Name); err != nil {
		t.Fatalf("restored Box policy was not readable before removing its hash: %v", err)
	}
	r.mu.Lock()
	delete(r.renderedHashes, rec.ID)
	r.mu.Unlock()
	if _, err := r.RenderedPolicy(context.Background(), rec.Name); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("Box policy without a launch hash was reported live: %v", err)
	}
}
