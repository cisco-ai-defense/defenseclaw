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
// backend is carried, and a malformed value is auto with a note, like every
// other malformed drop-in value.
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
	if intent.Backend != "" || !slices.Contains(intent.Problems, WarnConfigInvalid+":"+EnvKernelBackend) {
		t.Fatalf("falco: backend %q problems %v", intent.Backend, intent.Problems)
	}
	if got := IntentFromLookup(func(string) (string, bool) { return "", false }); got.Backend != "" {
		t.Fatalf("no drop-in: backend %q", got.Backend)
	}
}
