// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package kernel

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The digest of a host that enables no opt-in control is the pinned golden
// value, byte for byte: every enforce_ack already approved keeps approving it.
func TestDefaultSelectionDigestIsTheGolden(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "digest.golden"))
	if err != nil {
		t.Fatal(err)
	}
	golden := strings.TrimSpace(string(data))
	for _, sel := range []Selection{{}, {Controls: []string{}}, {Controls: []string{" ", ""}}} {
		full, err := FullDigestOf(sel)
		if err != nil || full != golden || DigestOf(sel) != Digest() {
			t.Fatalf("%+v: %s %v, want the golden %s", sel, full, err, golden)
		}
	}
	if !AckMatchesFor(Selection{}, Digest()) {
		t.Fatal("the default ack does not approve the default selection")
	}
}

// Any opt-in control changes the digest, so the approval of the built-in set
// never approves a host that denies more; the order and spelling of the
// names do not matter, a family and its ids are the same selection.
func TestOptInSelectionsChangeTheDigest(t *testing.T) {
	seen := map[string]string{Digest(): "default"}
	for name, controls := range map[string][]string{
		"hook config": {ControlAgentHookConfigWrite},
		"credentials": {FamilyCredentialFileRead},
		"both":        {FamilyCredentialFileRead, ControlAgentHookConfigWrite},
		"aws only":    {"kernel.credential_file_read.aws_credentials"},
	} {
		digest := DigestOf(Selection{Controls: controls})
		if !ackPattern.MatchString(digest) {
			t.Fatalf("%s: digest %q", name, digest)
		}
		if previous, dup := seen[digest]; dup {
			t.Fatalf("%s digests like %s", name, previous)
		}
		seen[digest] = name
		if AckMatchesFor(Selection{Controls: controls}, Digest()) {
			t.Fatalf("%s: the built-in ack approves it", name)
		}
	}
	ids, err := Expand([]string{FamilyCredentialFileRead})
	if err != nil {
		t.Fatal(err)
	}
	same := []Selection{
		{Controls: []string{ControlAgentHookConfigWrite, FamilyCredentialFileRead}},
		{Controls: []string{" KERNEL.CREDENTIAL_FILE_READ", ControlAgentHookConfigWrite, ControlAgentHookConfigWrite}},
		{Controls: append([]string{ControlAgentHookConfigWrite}, ids...)},
	}
	for _, sel := range same[1:] {
		if DigestOf(sel) != DigestOf(same[0]) {
			t.Fatalf("%+v digests differently from %+v", sel, same[0])
		}
	}
	if DigestOf(Selection{Controls: []string{"kernel.ssh_private_key_read"}}) != "" ||
		AckMatchesFor(Selection{Controls: []string{"bogus"}}, Digest()) {
		t.Fatal("an unknown selection has a digest")
	}
}

// The default credential set is the owner's (2026-11-30, item 11): AWS,
// gcloud, Azure, kube and docker; not ~/.npmrc, ~/.netrc or DefenseClaw's
// own state. Every opt-in control is descendants-only.
func TestOptInCatalog(t *testing.T) {
	set := MustLoad()
	ids, err := Expand([]string{FamilyCredentialFileRead})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"kernel.credential_file_read.aws_config", "kernel.credential_file_read.aws_credentials",
		"kernel.credential_file_read.azure", "kernel.credential_file_read.docker",
		"kernel.credential_file_read.gcloud", "kernel.credential_file_read.kube",
	}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("credential family = %v, want %v", ids, want)
	}
	for _, control := range set.OptIn {
		if control.Subject != SubjectDescendants || len(control.ExemptBinaries) != 0 {
			t.Fatalf("%s: subject %q exempt %v", control.ID, control.Subject, control.ExemptBinaries)
		}
		for _, p := range append(append([]string{}, control.Files...), control.Postfixes...) {
			for _, banned := range []string{".npmrc", ".netrc", ".defenseclaw", ".ssh/"} {
				if strings.Contains(p, banned) {
					t.Fatalf("%s names %s", control.ID, p)
				}
			}
		}
		if !control.Links {
			t.Fatalf("%s does not deny the name changes of its files", control.ID)
		}
		if strings.HasPrefix(control.ID, FamilyCredentialFileRead) && (control.Access != AccessOpen || len(control.Postfixes) != 0) {
			t.Fatalf("%s must be an exact-file open control", control.ID)
		}
	}
	hook, ok := set.OptInControl(ControlAgentHookConfigWrite)
	if !ok || hook.Access != AccessWrite || !hook.Links || len(hook.Postfixes) == 0 || hook.RuleID != "tamper.agent_hook_config_write" {
		t.Fatalf("hook-config control = %+v", hook)
	}
	for _, control := range set.Controls {
		if control.Subject != "" || len(control.Postfixes) != 0 {
			t.Fatalf("built-in %s carries opt-in fields", control.ID)
		}
	}
	if _, err := Expand([]string{"kernel.ssh_private_key_read"}); err == nil {
		t.Fatal("a built-in control expanded as an opt-in")
	}
}

func TestOptInValidationRefusesWideningShapes(t *testing.T) {
	base := Control{ID: ControlAgentHookConfigWrite, RuleID: "r", Subject: SubjectDescendants, Access: AccessWrite, Links: true, Files: []string{".a/b"}}
	for name, mutate := range map[string]func(*Control){
		"agent subject":   func(c *Control) { c.Subject = "" },
		"directory":       func(c *Control) { c.Dirs = []string{".config/"} },
		"exemption":       func(c *Control) { c.ExemptBinaries = []string{"/usr/bin/aws"} },
		"bare postfix":    func(c *Control) { c.Postfixes = []string{"settings.json"} },
		"one-part suffix": func(c *Control) { c.Postfixes = []string{"/settings.json"} },
		"dotdot postfix":  func(c *Control) { c.Postfixes = []string{"/a/../b"} },
		"absolute file":   func(c *Control) { c.Files = []string{"/etc/shadow"} },
		"unknown id":      func(c *Control) { c.ID = "kernel.anything" },
		"no links":        func(c *Control) { c.Links = false },
	} {
		control := base
		mutate(&control)
		if err := validateOptIn([]Control{control}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := validateOptIn([]Control{base}); err != nil {
		t.Fatal(err)
	}
}

func TestOptInControlOf(t *testing.T) {
	for file, want := range map[string]string{
		"/home/u/.aws/credentials":                "kernel.credential_file_read.aws_credentials",
		"/home/u/.kube/config":                    "kernel.credential_file_read.kube",
		"/home/u/.claude/settings.json":           ControlAgentHookConfigWrite,
		"/srv/repo/.github/copilot/settings.json": ControlAgentHookConfigWrite,
		"/home/u/.bashrc":                         "",
	} {
		control, ok := OptInControlOf(file)
		if ok != (want != "") || control.ID != want {
			t.Errorf("%s: %q %v, want %q", file, control.ID, ok, want)
		}
	}
}
