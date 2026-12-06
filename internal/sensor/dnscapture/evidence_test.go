// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package dnscapture

import (
	"testing"
	"time"
)

func TestDNSFileDropEvidenceRequiresFreshUnambiguousAnswers(t *testing.T) {
	cache := NewEvidenceCache()
	now := time.Unix(1_780_000_000, 0)
	cache.now = func() time.Time { return now }
	const address = "192.0.2.10"
	const host = "surface.example"
	const freshness = 2 * time.Minute
	cache.Record(address, "Surface.Example.")
	if got, ok := cache.LookupFresh(address, now, freshness); !ok || got != host {
		t.Fatalf("fresh peer = %q, %v", got, ok)
	}
	if _, ok := cache.LookupFresh(address, now.Add(-time.Second), freshness); ok {
		t.Fatal("an answer from after the socket sample seeded evidence")
	}
	if _, ok := cache.LookupFresh(address, now.Add(freshness+time.Second), freshness); ok {
		t.Fatal("expired hosted evidence was reused")
	}
	now = now.Add(time.Second)
	cache.Record(address, "different.example")
	now = now.Add(time.Second)
	cache.Record(address, host)
	if got, ok := cache.Lookup(address); !ok || got != host {
		t.Fatalf("existing peer naming changed: %q, %v", got, ok)
	}
	if _, ok := cache.LookupFresh(address, now, freshness); ok {
		t.Fatal("the latest answer hid another hostname on its address")
	}
	if answer := cache.EvidenceEntries()[address]; answer.Hostname != host || !answer.AmbiguousUntil.After(now) {
		t.Fatalf("conflict omitted from stream projection: %+v", answer)
	}
	now = now.Add(entryTTL)
	cache.Record(address, host)
	if got, ok := cache.LookupFresh(address, now, freshness); !ok || got != host {
		t.Fatalf("expired conflict survived a fresh answer: %q, %v", got, ok)
	}
}

func TestDNSFileDropEvidenceDoesNotPromoteOrdinaryNaming(t *testing.T) {
	plain, enabled := NewCache(), NewEvidenceCache()
	address := "192.0.2.21"
	host := "surface.example"
	plain.Record(address, host)
	enabled.RecordLegacy(address, host)
	for _, cache := range []*Cache{plain, enabled} {
		if name, ok := cache.Lookup(address); !ok || name != host {
			t.Fatalf("ordinary peer name = %q, %v", name, ok)
		}
		if _, ok := cache.LookupFresh(address, time.Now(), time.Minute); ok {
			t.Fatal("ordinary peer naming supplied hosted evidence")
		}
	}
}
