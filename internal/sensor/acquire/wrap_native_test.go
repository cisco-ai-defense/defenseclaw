// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package acquire

import (
	"context"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
)

// relabel is a wrapper that names another backend in the coverage.
type relabel struct{ plane.Source }

func (r relabel) Coverage() plane.Coverage {
	coverage := r.Source.Coverage()
	coverage.Backend = &plane.Backend{Kind: plane.BackendShirudo, Mode: "enforce"}
	return coverage
}

// A helper with no Tetragon session serves the native source through
// WrapNative when one is set (the Shirudo backend), and through nothing
// when none is.
func TestWrapNativeWrapsTheNativeSource(t *testing.T) {
	wrapped := 0
	helper := serveStub(t, ServerConfig{Tetragon: &TetragonConfig{Mode: "off", WrapNative: func(native plane.Source) plane.Source {
		wrapped++
		if native.Coverage().Backend == nil {
			t.Error("the wrapper gets the labelled native source")
		}
		return relabel{native}
	}}}, stubAcquirer{newStubSource(plane.Coverage{Mechanism: "cn_proc + fanotify"})})
	source := helper.PlaneSource(nil)
	if err := source.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if coverage := source.Coverage(); wrapped != 1 || coverage.Backend == nil || coverage.Backend.Kind != plane.BackendShirudo {
		t.Fatalf("wrapped %d coverage %+v", wrapped, coverage.Backend)
	}
}
