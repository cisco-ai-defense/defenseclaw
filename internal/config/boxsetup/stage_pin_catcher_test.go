// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBoxApplyRejectsStagedBinaryChangedAfterPin(t *testing.T) {
	in := setupInput(t, false)
	before, err := os.ReadFile(in.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	// setupInput records the release pin of the original staged member.
	// Change the bytes before Apply measures the set it would publish.
	tampered := []byte("changed after release pin")
	if err := os.WriteFile(filepath.Join(in.StageDir, "box"), tampered, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), in); err == nil {
		got, readErr := os.ReadFile(in.BinaryPath)
		if readErr != nil || !bytes.Equal(got, tampered) {
			t.Fatalf("changed stage was accepted without an observed publication: %v", readErr)
		}
		t.Fatal("changed staged binary was published")
	} else if !strings.Contains(err.Error(), "release pin") {
		t.Fatalf("changed staged binary was accepted or refused for another reason: %v", err)
	}
	if got, err := os.ReadFile(in.ConfigPath); err != nil || !bytes.Equal(got, before) {
		t.Fatalf("pin refusal changed the config: %v", err)
	}
	for _, path := range []string{
		filepath.Join(in.DataDir, "sandbox", journalName),
		in.BinaryPath,
	} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("pin refusal published %s: %v", filepath.Base(path), err)
		}
	}
}
