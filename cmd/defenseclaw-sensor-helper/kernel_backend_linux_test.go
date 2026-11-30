// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sensor/acquire"
	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelbackend"
)

// TestKernelBackendStatus pins what kernel_status says about the backend:
// in off nothing runs and nothing can enforce; with auto this build runs
// Tetragon with its capabilities; a capped explicit backend says why.
func TestKernelBackendStatus(t *testing.T) {
	off := kernelBackendStatus(kernelbackend.Select(context.Background(), true, kernelbackend.KindAuto, nil))
	if *off != (acquire.KernelBackend{Want: "auto"}) {
		t.Fatalf("off = %+v", *off)
	}
	auto := kernelBackendStatus(kernelbackend.Select(context.Background(), false, kernelbackend.KindAuto, nil))
	want := acquire.KernelBackend{Want: "auto", Kind: "tetragon", CanEnforce: true, RuntimePolicy: true, ReadDeny: true, Lineage: "exec_id"}
	if *auto != want {
		t.Fatalf("auto = %+v, want %+v", *auto, want)
	}
	capped := kernelBackendStatus(kernelbackend.Select(context.Background(), false, kernelbackend.KindShirudo, nil))
	if capped.Kind != "shirudo" || !capped.Capped || capped.Reason == "" {
		t.Fatalf("capped = %+v", *capped)
	}
	// Old gateways decode the reply into a struct without the field.
	data, err := json.Marshal(acquire.KernelStatus{Available: true, Backend: auto})
	if err != nil {
		t.Fatal(err)
	}
	var old struct {
		Available bool `json:"available"`
	}
	if err := json.Unmarshal(data, &old); err != nil || !old.Available {
		t.Fatalf("old decode: %v %+v", err, old)
	}
}
