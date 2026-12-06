// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package kernelpolicy

import (
	"slices"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelbackend"
)

// The drop-in's backend: unset and auto leave Backend empty (auto), a named
// backend is carried, and a malformed value is kept as unknown with a note:
// the selection caps it, it never runs as Tetragon.
func TestIntentReadsTheKernelBackend(t *testing.T) {
	for value, want := range map[string]kernelbackend.Kind{
		"":         "",
		"auto":     "",
		"tetragon": kernelbackend.KindTetragon,
		"SHIRUDO":  kernelbackend.KindShirudo,
		"native":   kernelbackend.KindNative,
	} {
		intent := IntentFromLookup(func(name string) (string, bool) {
			return value, name == EnvKernelBackend
		})
		if intent.Backend != want || len(intent.Problems) != 0 {
			t.Errorf("%q: backend %q problems %v", value, intent.Backend, intent.Problems)
		}
	}
	intent := IntentFromLookup(func(name string) (string, bool) { return "falco", name == EnvKernelBackend })
	if intent.Backend != kernelbackend.KindUnknown || !slices.Contains(intent.Problems, WarnConfigInvalid+":"+EnvKernelBackend) {
		t.Fatalf("falco: backend %q problems %v", intent.Backend, intent.Problems)
	}
	if got := IntentFromLookup(func(string) (string, bool) { return "", false }); got.Backend != "" {
		t.Fatalf("no drop-in: backend %q", got.Backend)
	}
}

// The drop-in's opt-in controls: expanded, sorted ids; a list with one
// unknown name turns on none (the narrower side) and is noted.
func TestIntentReadsTheKernelControls(t *testing.T) {
	read := func(value string) Intent {
		return IntentFromLookup(func(name string) (string, bool) { return value, name == EnvKernelControls })
	}
	got := read("kernel.agent_hook_config_write, kernel.credential_file_read.kube")
	if !slices.Equal(got.Controls, []string{"kernel.agent_hook_config_write", "kernel.credential_file_read.kube"}) || len(got.Problems) != 0 {
		t.Fatalf("controls %v problems %v", got.Controls, got.Problems)
	}
	if got.Digest() == Digest() || got.Approves() {
		t.Fatal("opt-in controls kept the built-in digest")
	}
	got.EnforceAcks = []string{got.Digest()}
	if !got.Approves() {
		t.Fatal("the selection's own digest does not approve it")
	}
	bad := read("kernel.agent_hook_config_write,kernel.anything")
	if bad.Controls != nil || !slices.Contains(bad.Problems, WarnConfigInvalid+":"+EnvKernelControls) {
		t.Fatalf("bad list: %v %v", bad.Controls, bad.Problems)
	}
	if none := read(""); none.Controls != nil || none.Digest() != Digest() {
		t.Fatalf("empty: %v", none.Controls)
	}
}
