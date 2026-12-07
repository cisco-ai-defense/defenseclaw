// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// SPDX-License-Identifier: Apache-2.0

package openshell_test

import (
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
)

func TestRenderedDockerImageSettingsRoundTrip(t *testing.T) {
	r := openshell.RenderedGateway{
		BindAddress: "127.0.0.1:17670", ComputeDriver: openshell.DriverDocker,
		DefaultImage:    "registry.internal/base@sha256:" + strings.Repeat("a", 64),
		SupervisorImage: "registry.internal/supervisor:0.1.6", SandboxRuntimeImage: "registry.internal/sandbox:0.1.6",
		ImagePullPolicy: "never",
	}
	body, err := r.TOML()
	if err != nil {
		t.Fatal(err)
	}
	got, err := openshell.ParseRenderedGateway(body, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.DefaultImage != r.DefaultImage || got.SupervisorImage != r.SupervisorImage ||
		got.SandboxRuntimeImage != r.SandboxRuntimeImage || got.ImagePullPolicy != "never" {
		t.Fatalf("rendered Docker images = %+v", got)
	}
}
