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
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelbackend"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseRecordedStatus(t *testing.T) {
	ok, err := ParseStatus(fixture(t, "status-ok.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !ok.Enforcing() || ok.Verdict != VerdictOK || ok.Why() != "" || len(ok.Conditions) != 7 {
		t.Fatalf("status-ok: %+v", ok)
	}
	if _, loaded := ok.Shield(); loaded {
		t.Fatal("status-ok has no shield loaded")
	}
	shield, err := ParseStatus(fixture(t, "status-shield.json"))
	if err != nil {
		t.Fatal(err)
	}
	l, loaded := shield.Shield()
	if !loaded || l.Name != ShieldName || len(l.PayloadSHA256) != 64 || l.Status != "success" {
		t.Fatalf("status-shield: %+v %v", l, loaded)
	}
}

func TestParseStatusRefusals(t *testing.T) {
	for name, raw := range map[string]string{
		"not json":        "Permission denied",
		"schema 2":        `{"schema":2,"status":"ok"}`,
		"unknown verdict": `{"schema":1,"status":"fine"}`,
	} {
		if _, err := ParseStatus([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	reason := "live register differs from the eventlog replay"
	s, err := ParseStatus([]byte(`{"schema":1,"status":"tampered","reason":"` + reason + `","is_target":true,"lsm_attached":true}`))
	if err != nil || s.Why() != "tampered: "+reason || !s.Enforcing() {
		t.Fatalf("tampered: %+v %v", s, err)
	}
}

func TestProbe(t *testing.T) {
	okStatus := fixture(t, "status-ok.json")
	for name, c := range map[string]struct {
		run     Runner
		present bool
		detail  string
	}{
		"enforcing target": {run: func(_ context.Context, args ...string) ([]byte, error) {
			if strings.Join(args, " ") != "status --json" {
				t.Fatalf("args %v", args)
			}
			return okStatus, nil
		}, present: true},
		"not a target": {run: func(context.Context, ...string) ([]byte, error) {
			return []byte(`{"schema":1,"status":"degraded","is_target":false,"lsm_attached":false}`), nil
		}, detail: "not a Shirudo-enforcing target"},
		"untrusted binary": {run: func(context.Context, ...string) ([]byte, error) { return nil, ErrUntrusted }, detail: "not root-owned"},
		"no binary":        {run: nil, detail: "no runtime binary"},
	} {
		t.Run(name, func(t *testing.T) {
			p := Probe(c.run)(context.Background())
			if p.Present != c.present || !strings.Contains(p.Detail, c.detail) {
				t.Fatalf("presence %+v", p)
			}
		})
	}
}

// Select picks Shirudo on auto only when the probe says enforcing; an
// explicit shirudo on a host without it is capped, never swapped.
func TestSelectWithShirudoProbe(t *testing.T) {
	enforcing := kernelbackend.Probes{kernelbackend.KindShirudo: func(context.Context) kernelbackend.Presence {
		return kernelbackend.Presence{Present: true}
	}}
	absent := kernelbackend.Probes{kernelbackend.KindShirudo: Probe(func(context.Context, ...string) ([]byte, error) {
		return nil, errors.New("exec: no such file")
	})}
	if s := kernelbackend.Select(context.Background(), false, kernelbackend.KindAuto, enforcing); s.Kind != kernelbackend.KindShirudo {
		t.Fatalf("auto on an enforcing host: %+v", s)
	}
	if s := kernelbackend.Select(context.Background(), false, kernelbackend.KindAuto, absent); s.Kind != kernelbackend.KindTetragon {
		t.Fatalf("auto without Shirudo: %+v", s)
	}
	s := kernelbackend.Select(context.Background(), false, kernelbackend.KindShirudo, absent)
	if s.Kind != kernelbackend.KindShirudo || !s.Capped || !strings.Contains(s.Reason, kernelbackend.ReasonBackendUnavailable) {
		t.Fatalf("explicit shirudo without it: %+v", s)
	}
	called := false
	off := kernelbackend.Probes{kernelbackend.KindShirudo: func(context.Context) kernelbackend.Presence {
		called = true
		return kernelbackend.Presence{}
	}}
	if s := kernelbackend.Select(context.Background(), true, kernelbackend.KindShirudo, off); s.Kind != "" || called {
		t.Fatalf("mode off probed or selected: %+v called=%v", s, called)
	}
}
