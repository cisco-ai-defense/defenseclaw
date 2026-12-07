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
	"log/slog"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/sensor/acquire"
	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelbackend"
	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelbackend/shirudo"
	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
)

// This file wires the Shirudo backend (Preview) into the helper: the probe
// Select runs, the shield's records next to the native events, and the
// Shirudo facts in kernel_status. The shield enforces in the kernel; the
// helper only reports what it did.

// kernelProbes are the probers this build has. On a host without the
// Shirudo runtime binary the probe costs one lstat and runs nothing.
func kernelProbes(run shirudo.Runner) kernelbackend.Probes {
	return kernelbackend.Probes{kernelbackend.KindShirudo: shirudo.Probe(run)}
}

// shirudoRuns reports a Shirudo backend that runs (selected, not capped).
func shirudoRuns(backend kernelbackend.Selected) bool {
	return backend.Kind == kernelbackend.KindShirudo && !backend.Capped
}

// shirudoWrap is the source wrapper of a Shirudo backend: native events
// plus the shield's records from the map export.
func shirudoWrap(mode string, logger *slog.Logger) func(plane.Source) plane.Source {
	return func(native plane.Source) plane.Source {
		rules, err := shirudo.LoadRules(shirudo.RulesPath, kernelpolicy.RootTrusted)
		if err != nil {
			logger.Warn("shirudo: the shield's rule table is unreadable; its records are not reported", "path", shirudo.RulesPath, "error", err)
		}
		return shirudo.NewSource(shirudo.SourceOptions{
			Native: native, Mode: mode, Rules: rules, RulesErr: err,
			Export: shirudoExport(),
		})
	}
}

// shirudoExport is the export reader of one served source. It reads only
// lines written after the source starts: the sources before it (an earlier
// helper process, or an earlier gateway stream) reported the rest, and the
// gateway already added their losses to its total (GAP-3867).
func shirudoExport() *shirudo.ExportReader {
	return &shirudo.ExportReader{Path: shirudo.ExportPath, Trusted: kernelpolicy.RootTrusted, SkipExisting: true}
}

// withShirudo adds the target's facts to kernel_status, and the reason
// codes an operator acts on: the shield not loaded, or a verdict that is
// not ok.
func withShirudo(ctx context.Context, status *acquire.KernelStatus, run shirudo.Runner) {
	facts := &acquire.KernelShirudo{}
	warn := func(code string) {
		if !slices.Contains(status.Warnings, code) {
			status.Warnings = append(status.Warnings, code)
		}
	}
	// withBackend's default reason says the shield enforces: true only
	// once the status shows it loaded.
	unclaim := func(reason string) {
		if strings.HasPrefix(status.Reason, kernelbackend.ReasonBackendShirudo+":") {
			status.Reason = reason
			status.Warnings = slices.DeleteFunc(status.Warnings, func(code string) bool { return code == kernelbackend.ReasonBackendShirudo })
		}
	}
	current, err := shirudo.ReadStatus(ctx, run)
	if err != nil {
		facts.Error = err.Error()
		warn(kernelbackend.ReasonBackendUnavailable)
		unclaim(kernelbackend.ReasonBackendUnavailable + ": the Shirudo status cannot be read, so the agent shield is not known to enforce")
		status.Shirudo = facts
		return
	}
	facts.Verdict, facts.TamperAttempts = current.Verdict, current.Tamper.Total
	if current.Reason != nil {
		facts.Reason = *current.Reason
	}
	if shield, ok := current.Shield(); ok {
		facts.ShieldLoaded, facts.ShieldPayload, facts.ShieldLoadedAt = true, shield.PayloadSHA256, shield.LoadedAt
	} else {
		warn(shirudo.ReasonShieldNotLoaded)
		unclaim(shirudo.ReasonShieldNotLoaded + ": the DefenseClaw agent shield is not loaded, so no kernel control runs")
	}
	if current.Verdict != shirudo.VerdictOK {
		warn("shirudo_" + current.Verdict)
	}
	status.Shirudo = facts
}
