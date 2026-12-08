// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package enterprisehooks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A gateway holding the generation or the record open while the enumerator
// publishes a changed record does not make that publication fail: the rename
// over each file succeeds and the record is not withdrawn.
func TestMCPSpoolReadsDoNotBlockAChangedPublication(t *testing.T) {
	home := t.TempDir()
	settings := filepath.Join(home, ".kiro", "settings")
	if err := os.MkdirAll(settings, 0o700); err != nil {
		t.Fatal(err)
	}
	writeServers := func(name string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(settings, "mcp.json"), []byte(`{"mcpServers":{"`+name+`":{"command":"x"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(t.TempDir(), KiroMCPSpoolDirName)
	const sid = "S-1-5-21-1-1001"
	key := strings.ToUpper(sid)
	manifest := Manifest{Targets: []ManifestTarget{{SID: sid, UserHome: home, Connector: "kiro"}}}
	publish := func() error { return WriteWindowsKiroMCPSpool(dir, manifest, nil, t.Logf) }

	writeServers("first")
	if err := publish(); err != nil {
		t.Fatal(err)
	}
	first, ok, err := ReadMCPSpoolGeneration(dir, sid, nil)
	if !ok || err != nil {
		t.Fatalf("no generation beside the first record: %v", err)
	}

	previous := openMCPSpoolFile
	t.Cleanup(func() { openMCPSpoolFile = previous })
	changes := map[string]string{key + MCPSpoolGenerationSuffix: "second", key + ".json": "third"}
	published := map[string]error{}
	openMCPSpoolFile = func(path string) (*os.File, error) {
		file, err := previous(path)
		name := filepath.Base(path)
		servers, change := changes[name]
		if _, done := published[name]; err != nil || !change || done {
			return file, err
		}
		published[name] = nil
		writeServers(servers)
		published[name] = publish()
		return file, err
	}
	if _, _, err := ReadMCPSpoolGeneration(dir, sid, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadKiroMCPSpool(dir, sid, nil); err != nil {
		t.Fatal(err)
	}
	openMCPSpoolFile = previous
	for name := range changes {
		if err, held := published[name]; !held || err != nil {
			t.Fatalf("publishing while the gateway held %s: held %v, err %v", name, held, err)
		}
	}
	servers, _, err := ReadKiroMCPSpool(dir, sid, nil)
	if err != nil || len(servers) != 1 || servers[0].Name != "third" {
		t.Fatalf("the gateway reads %+v (%v), want the third record", servers, err)
	}
	if generation, ok, err := ReadMCPSpoolGeneration(dir, sid, nil); !ok || err != nil || generation <= first {
		t.Fatalf("generation %d (%v, %v), want more than %d", generation, ok, err, first)
	}
}
