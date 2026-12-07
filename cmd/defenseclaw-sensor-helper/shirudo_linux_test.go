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

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sensor/acquire"
	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelbackend"
	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelbackend/shirudo"
	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
)

func shirudoFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "internal", "sensor", "kernelbackend", "shirudo", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func fixedStatus(raw []byte, err error) shirudo.Runner {
	return func(context.Context, ...string) ([]byte, error) { return raw, err }
}

func TestShirudoHelperRechecksStatusSnapshotOnEachRequest(t *testing.T) {
	calls := 0
	run := func(context.Context, ...string) ([]byte, error) {
		calls++
		return shirudoFixture(t, "status-shield.json"), nil
	}
	for i := 0; i < 2; i++ {
		var status acquire.KernelStatus
		withShirudo(context.Background(), &status, run)
		if status.Shirudo == nil || !status.Shirudo.ShieldLoaded {
			t.Fatalf("status request %d: %+v", i, status.Shirudo)
		}
	}
	if calls != 2 {
		t.Fatalf("status snapshot was cached across requests: %d reads", calls)
	}
}

func TestWithShirudoReportsTheShield(t *testing.T) {
	var status acquire.KernelStatus
	withShirudo(context.Background(), &status, fixedStatus(shirudoFixture(t, "status-shield.json"), nil))
	if s := status.Shirudo; s == nil || !s.ShieldLoaded || s.Verdict != "ok" || len(s.ShieldPayload) != 64 || len(status.Warnings) != 0 {
		t.Fatalf("shield loaded: %+v %v", status.Shirudo, status.Warnings)
	}

	status = acquire.KernelStatus{}
	withShirudo(context.Background(), &status, fixedStatus(shirudoFixture(t, "status-ok.json"), nil))
	if status.Shirudo.ShieldLoaded || !slices.Contains(status.Warnings, shirudo.ReasonShieldNotLoaded) {
		t.Fatalf("no shield: %+v %v", status.Shirudo, status.Warnings)
	}

	status = acquire.KernelStatus{}
	withShirudo(context.Background(), &status, fixedStatus(nil, errors.New("Permission denied")))
	if status.Shirudo.Error != "shirudo: status --json: Permission denied" || !slices.Contains(status.Warnings, kernelbackend.ReasonBackendUnavailable) {
		t.Fatalf("unreadable: %+v %v", status.Shirudo, status.Warnings)
	}

	status = acquire.KernelStatus{}
	tampered := `{"schema":1,"status":"tampered","reason":"live register differs from the eventlog replay","is_target":true,"lsm_attached":true}`
	withShirudo(context.Background(), &status, fixedStatus([]byte(tampered), nil))
	if !slices.Contains(status.Warnings, "shirudo_tampered") || status.Shirudo.Reason == "" {
		t.Fatalf("tampered: %+v %v", status.Shirudo, status.Warnings)
	}
}

// A named Shirudo backend that runs says so, not "native".
func TestWithBackendNamesShirudo(t *testing.T) {
	var status acquire.KernelStatus
	selected := kernelbackend.Selected{Want: kernelbackend.KindShirudo, Kind: kernelbackend.KindShirudo,
		Capabilities: kernelbackend.CapabilitiesOf(kernelbackend.KindShirudo)}
	withBackend(&status, selected, kernelpolicy.Intent{Mode: kernelpolicy.ModeEnforce})
	if !strings.HasPrefix(status.Reason, kernelbackend.ReasonBackendShirudo+":") || status.Backend.Kind != "shirudo" ||
		!status.Backend.Attest || status.Backend.Lineage != "task_bits" {
		t.Fatalf("status %+v backend %+v", status, status.Backend)
	}
	if !shirudoRuns(selected) || shirudoRuns(kernelbackend.Selected{Kind: kernelbackend.KindShirudo, Capped: true}) {
		t.Fatal("shirudoRuns")
	}
}

// kernel_status says the agent shield enforces only when it is loaded: with
// no shield, or a status that cannot be read, the reason says that instead
// and kernel_backend_shirudo is no running code.
func TestKernelStatusClaimsTheShieldOnlyWhenLoaded(t *testing.T) {
	selected := kernelbackend.Selected{Want: kernelbackend.KindShirudo, Kind: kernelbackend.KindShirudo,
		Capabilities: kernelbackend.CapabilitiesOf(kernelbackend.KindShirudo)}
	for name, c := range map[string]struct {
		run    shirudo.Runner
		reason string
		claim  bool
	}{
		"loaded":             {fixedStatus(shirudoFixture(t, "status-shield.json"), nil), kernelbackend.ReasonBackendShirudo, true},
		"not loaded":         {fixedStatus(shirudoFixture(t, "status-ok.json"), nil), shirudo.ReasonShieldNotLoaded, false},
		"unreadable":         {fixedStatus(nil, errors.New("Permission denied")), kernelbackend.ReasonBackendUnavailable, false},
		"snapshot untrusted": {shirudo.StatusFileRunner(nil), kernelbackend.ReasonBackendUnavailable, false},
	} {
		var status acquire.KernelStatus
		withBackend(&status, selected, kernelpolicy.Intent{Mode: kernelpolicy.ModeEnforce})
		withShirudo(context.Background(), &status, c.run)
		if !strings.HasPrefix(status.Reason, c.reason+":") || slices.Contains(status.Warnings, kernelbackend.ReasonBackendShirudo) != c.claim ||
			strings.Contains(status.Reason, "enforces in the kernel") != c.claim {
			t.Errorf("%s: reason %q warnings %v", name, status.Reason, status.Warnings)
		}
	}
}

func TestShirudoHelperReadsOnlyExportLinesWrittenAfterSourceStart(t *testing.T) {
	export := shirudoExport()
	if !export.SkipExisting || export.Path != shirudo.ExportPath {
		t.Fatalf("each served source must skip the export lines earlier sources reported (GAP-3867): %+v", export)
	}
}
