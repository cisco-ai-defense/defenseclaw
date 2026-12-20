// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package enterpriseunix

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
)

var emergencyStopDropinPath = filepath.Join("/etc/systemd/system", unitSensorHelper+".d", dropinEmergencyStop)

func TestEmergencyStopKernelDropinRendersOnlyOff(t *testing.T) {
	off := &config.Config{}
	off.EmergencyStop.Layers.Kernel = config.EmergencyStopLayerOff
	want := "# Written by the DefenseClaw enterprise lifecycle. Do not edit.\n" +
		"# emergency_stop.layers.kernel: off\n" +
		"[Service]\n" +
		"Environment=" + kernelpolicy.EnvEmergencyStopKernelLayer + "=off\n"
	if got := string(emergencyStopKernelDropin(&validatedConfig{Loaded: off})); got != want {
		t.Fatalf("layers.kernel off drop-in:\n%s\nwant:\n%s", got, want)
	}
	auto := &config.Config{}
	auto.EmergencyStop.Layers.Kernel = config.EmergencyStopLayerAuto
	for name, cfg := range map[string]*validatedConfig{
		"nil config":     nil,
		"nothing loaded": {},
		"unset":          {Loaded: &config.Config{}},
		"auto":           {Loaded: auto},
	} {
		if data := emergencyStopKernelDropin(cfg); data != nil {
			t.Fatalf("%s: rendered %q; the helper's default is on", name, data)
		}
	}
}

// emergency_stop.layers.kernel: off reaches the Linux sensor helper through
// its own drop-in; turning the layer back on removes the drop-in.
func TestEmergencyStopKernelLayerOffReachesTheSensorHelper(t *testing.T) {
	h := newTestHost(t, "linux")
	base := string(DefaultConfig(h.env.Layout))
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"),
		ConfigFile: writeTempConfig(t, []byte(base+"emergency_stop:\n  layers:\n    kernel: off\n"))}))
	data := h.read(emergencyStopDropinPath)
	if !strings.Contains(data, "Environment="+kernelpolicy.EnvEmergencyStopKernelLayer+"=off\n") {
		t.Fatalf("sensor helper drop-in: %q", data)
	}
	for _, unit := range []string{unitGateway, unitGuardian} {
		if exists(h.env.P(filepath.Join("/etc/systemd/system", unit+".d", dropinEmergencyStop))) {
			t.Fatalf("%s got the sensor helper's emergency-stop drop-in", unit)
		}
	}

	requireOK(t, h.run(Options{Action: ActionEnsure, ConfigFile: writeTempConfig(t, []byte(base))}))
	if exists(h.env.P(emergencyStopDropinPath)) {
		t.Fatal("layers.kernel back on must remove the sensor helper's emergency-stop drop-in")
	}
}
