// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package ocsf

import (
	"errors"
	"testing"
)

// TestParseOneLineOnEveryPlatform is the platform-neutral part of the
// parser contract; the corpus and golden tests in ocsf_test.go stay off
// Windows.
func TestParseOneLineOnEveryPlatform(t *testing.T) {
	rec, err := Parse("NET:REFUSE [MED] DENIED node(1234) -> 93.184.216.34:443/tcp [policy:bypass-detect engine:nftables]")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Class != ClassNetwork || rec.Class.UID() != 4001 || rec.Severity.ID() != 3 || !rec.Denied() || rec.Allowed() ||
		rec.Binary != "node" || rec.PID != 1234 || rec.Host != "93.184.216.34" || rec.Port != 443 || rec.Protocol != "tcp" ||
		rec.Policy != "bypass-detect" || rec.Engine != "nftables" {
		t.Fatalf("parsed record = %+v", rec)
	}
	if _, err := Parse("plain supervisor log line"); !errors.Is(err, ErrNotShorthand) {
		t.Fatalf("plain line: %v, want ErrNotShorthand", err)
	}
}
