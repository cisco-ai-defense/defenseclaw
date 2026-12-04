// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sensor

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sensor/acquire"
	"github.com/defenseclaw/defenseclaw/internal/sensor/netprobe"
	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
	"github.com/defenseclaw/defenseclaw/internal/sensor/procprobe"
)

type externalFileDropFixture struct {
	acquire.Acquirer
	before, after []procprobe.Process
	connections   []netprobe.Connection
	readSockets   bool
}

func (a *externalFileDropFixture) Processes(context.Context) ([]procprobe.Process, int, error) {
	if a.readSockets {
		return a.after, 0, nil
	}
	return a.before, 0, nil
}

func (a *externalFileDropFixture) ProcessesWithOwnership(ctx context.Context) ([]procprobe.Process, int, error) {
	return a.Processes(ctx)
}

func (a *externalFileDropFixture) Connections(context.Context) ([]netprobe.Connection, int, error) {
	a.readSockets = true
	return a.connections, 0, nil
}

// The pipeline uses the production detector, passive cache and session scoring
// with deterministic process and socket snapshots. All addresses are fixtures.
func TestExternalFileDropPassivePipeline(t *testing.T) {
	for _, test := range []struct {
		name, domain         string
		secureClient         bool
		disable, noDNS, noB  bool
		replacePID, sameRoot bool
		otherOwner, conflict bool
		defaultRisk          bool
		sanctioned, expired  bool
		want                 bool
	}{
		{name: "different sessions", want: true},
		{name: "same launch", sameRoot: true},
		{name: "other account", otherOwner: true},
		{name: "reused socket PID", replacePID: true},
		{name: "ambiguous captured DNS", conflict: true},
		{name: "not a catalog entry", domain: "not-pastebin.com"},
		{name: "path-only indicator cannot become a host rule", domain: "discord.com"},
		{name: "sanctioned", sanctioned: true},
		{name: "first reach expired", expired: true},
		{name: "ordinary floor keeps isolated evidence silent", defaultRisk: true},
		{name: "off", disable: true},
		{name: "requires passive DNS", noDNS: true},
		{name: "requires plane B", noB: true},
		{name: "Secure Client", secureClient: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			uid, otherUID := 501, 502
			now := time.Now().Add(time.Second)
			born := now.Add(-time.Minute)
			processes := []procprobe.Process{
				{PID: 1734, PPID: 1, Name: "claude", StartedAt: born, EffectiveUID: &uid, NativeStartTicks: 10},
				{PID: 1735, PPID: 1, Name: "codex", StartedAt: born, EffectiveUID: &uid, NativeStartTicks: 10},
			}
			if test.otherOwner {
				processes[1].EffectiveUID = &otherUID
			}
			fixture := &externalFileDropFixture{Acquirer: acquire.NewLocal(), before: processes, after: processes}
			source := newFake(fullCoverage())
			cfg := config.AIRuntimeConfig{
				Enabled: true, EnableHostPlane: true, Planes: []string{"b", "c"},
				DNSCapture: !test.noDNS, EnableFileDropDetection: !test.disable, ChainWindowMin: 1,
			}
			if !test.defaultRisk {
				cfg.MinRiskToReport = 18
			}
			if test.noB {
				cfg.Planes = []string{"c"}
			}
			domain := test.domain
			if domain == "" {
				domain = "pastebin.com"
			}
			if test.sanctioned {
				cfg.SanctionedEndpoints = []string{domain}
			}
			service, err := New(Options{
				Config: cfg, SecureClient: test.secureClient, Acquirer: fixture,
				Platform: allPlanesAvailable(), Providers: testCatalog(),
				NewPlaneSource: func([]string) plane.Source { return source },
				Now:            func() time.Time { return now },
				Resolver:       StaticResolver{},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = service.hostPlane.close() })
			service.startHostPlane(t.Context())
			const address = "192.0.2.17"
			if service.dnsCache != nil {
				service.dnsCache.Record(address, domain)
				if test.conflict {
					service.dnsCache.Record(address, "unrelated.example")
					service.dnsCache.Record(address, domain)
				}
			}
			connection := netprobe.Connection{PID: processes[0].PID, RemoteIP: net.ParseIP(address), RemotePort: 443,
				State: netprobe.StateEstablished}
			fixture.connections = []netprobe.Connection{connection}
			first := service.Poll(t.Context())
			assertExternalFileDropSignal(t, first.Findings, false)

			if test.expired {
				now = now.Add(61 * time.Second)
			} else {
				now = now.Add(2 * time.Second)
			}
			fixture.readSockets = false
			if !test.sameRoot {
				other := connection
				other.PID = processes[1].PID
				// Re-observing the first established socket cannot hide its
				// prior reach from the second session in the same poll.
				fixture.connections = append(fixture.connections, other)
			}
			if test.replacePID {
				fixture.after = append([]procprobe.Process(nil), processes...)
				fixture.after[1].StartedAt = born.Add(time.Second)
				fixture.after[1].NativeStartTicks++
			}
			second := service.Poll(t.Context())
			assertExternalFileDropSignal(t, second.Findings, test.want)
			if (test.disable || test.noDNS || test.noB || test.secureClient) && service.externalChannels != nil {
				t.Fatal("an inactive hosted detector allocated tracking state")
			}
		})
	}
}

func assertExternalFileDropSignal(t *testing.T, findings []Finding, want bool) {
	t.Helper()
	found := false
	for _, finding := range findings {
		for _, signal := range finding.Signals {
			if signal.ID != "agent_shared_channel_use_external" {
				continue
			}
			found = true
			if finding.PID != 1735 || signal.Weight != 18 ||
				signal.Detail != "recent host DNS associated both sessions' connection addresses with the same cataloged domain" {
				t.Fatalf("unexpected hosted corroboration: pid=%d, signal=%+v", finding.PID, signal)
			}
		}
	}
	if found != want {
		t.Fatalf("hosted corroboration = %v, want %v; findings: %+v", found, want, findings)
	}
}
