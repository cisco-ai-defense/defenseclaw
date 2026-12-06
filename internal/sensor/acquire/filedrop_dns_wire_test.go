// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package acquire

import (
	"context"
	"encoding/json"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sensor/dnscapture"
)

func TestBrokeredFileDropDNSEvidenceAndOlderHelperFallback(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		name := "evidence"
		if legacy {
			name = "older helper"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second*3)
			defer cancel()
			ops := make(chan string, 2)
			now := time.Now().Add(-time.Second)
			helper := &Helper{dialer: func(context.Context) (net.Conn, error) {
				client, server := net.Pipe()
				go func() {
					defer server.Close()
					var request Request
					if err := readFrame(server, &request, time.Second); err != nil {
						ops <- err.Error()
						return
					}
					ops <- request.Op
					header := Response{Version: protocolVersion, Op: request.Op}
					if legacy && request.Op == OpDNSWithEvidence {
						header.Error = errUnsupportedOperation
						_ = writeFrame(server, header, time.Second)
						return
					}
					header.Body, _ = json.Marshal(dnsStreamFrame{Mechanism: "fixture"})
					if err := writeFrame(server, header, time.Second); err != nil {
						return
					}
					for _, frame := range []dnsStreamFrame{
						{Address: "192.0.2.1", Hostname: "surface.example", ObservedAt: now},
						{Address: "192.0.2.2", Hostname: "surface.example", ObservedAt: now,
							AmbiguousUntil: now.Add(time.Minute)},
					} {
						body, _ := json.Marshal(frame)
						if err := writeFrame(server, Response{Version: protocolVersion, Op: request.Op,
							Body: body}, time.Second); err != nil {
							return
						}
					}
				}()
				return client, nil
			}}
			cache := dnscapture.NewEvidenceCache()
			client := &brokeredCapturer{helper: helper}
			conn, _, err := client.subscribe(ctx, cache.TracksEvidence())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			client.drain(ctx, conn, cache)
			var seen []string
			for len(ops) != 0 {
				seen = append(seen, <-ops)
			}
			want := []string{OpDNSWithEvidence}
			if legacy {
				want = append(want, OpDNS)
			}
			if !slices.Equal(seen, want) {
				t.Fatalf("operations = %v, want %v", seen, want)
			}
			if name, ok := cache.Lookup("192.0.2.1"); !ok || name != "surface.example" {
				t.Fatalf("ordinary peer name = %q, %v", name, ok)
			}
			if _, ok := cache.LookupFresh("192.0.2.1", time.Now(), time.Minute); ok == legacy {
				t.Fatalf("fresh evidence = %v with legacy=%v", ok, legacy)
			}
			if _, ok := cache.LookupFresh("192.0.2.2", time.Now(), time.Minute); ok {
				t.Fatal("a conflicting brokered answer supplied hosted evidence")
			}
		})
	}
}
