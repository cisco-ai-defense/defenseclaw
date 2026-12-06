//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package shirudo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
)

// HostFiles on this host: a hard link is the same file, a copy is another,
// /proc is a mount root (and not a filesystem the shield anchors on), and a
// plan for a home that is a mount root is refused.
func TestHostFilesReadThisHost(t *testing.T) {
	files := HostFiles()
	dir := t.TempDir()
	agent := filepath.Join(dir, "agent")
	if err := os.WriteFile(agent, []byte("agent"), 0o700); err != nil {
		t.Fatal(err)
	}
	link, copied := filepath.Join(dir, "link"), filepath.Join(dir, "copy")
	if err := os.Link(agent, link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(copied, []byte("agent"), 0o700); err != nil {
		t.Fatal(err)
	}
	id, err := files.Identity(agent)
	if err != nil {
		if strings.Contains(err.Error(), "the shield anchors agents on") {
			t.Skipf("the test folder is on a filesystem the shield refuses: %v", err)
		}
		t.Fatal(err)
	}
	if linked, err := files.Identity(link); err != nil || linked != id {
		t.Fatalf("hard link %+v, %v; want %+v", linked, err, id)
	}
	if other, err := files.Identity(copied); err != nil || other == id {
		t.Fatalf("copy %+v, %v; want another file than %+v", other, err, id)
	}
	if err := os.Symlink(agent, filepath.Join(dir, "symlink")); err != nil {
		t.Fatal(err)
	}
	if _, err := files.Identity(filepath.Join(dir, "symlink")); err == nil {
		t.Fatal("a symbolic link was given an identity")
	}
	if _, err := files.Identity("/proc/self/status"); err == nil {
		t.Fatal("a procfs file was given an identity")
	}
	for path, want := range map[string]bool{"/proc": true, dir: false, filepath.Join(dir, "missing"): false} {
		if got, err := files.MountRoot(path); err != nil || got != want {
			t.Errorf("MountRoot(%s) = %v, %v; want %v", path, got, err, want)
		}
	}

	in := PlanInput{
		Controls: []string{awsCredID}, Catalog: catalogPlanInput(t).Catalog, FS: kernelpolicy.OSFS(), Files: files,
		Homes:    map[int]string{1001: "/proc"},
		Installs: []kernelpolicy.Install{{UID: 1001, Connector: "codex", Native: []string{agent}}},
	}
	if p, err := BuildPlan(in); err == nil || !strings.Contains(err.Error(), "home /proc is the root of its own mount") || len(p.Agents) != 0 {
		t.Fatalf("a mount-root home: %+v, %v", p, err)
	}
}

func TestUnescapeMountinfo(t *testing.T) {
	for in, want := range map[string]string{`/home/a\040b`: "/home/a b", `/x\134y`: `/x\y`, "/plain": "/plain", `/bad\9`: `/bad\9`} {
		if got := unescapeMountinfo(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}
