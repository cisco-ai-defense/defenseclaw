// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package backendtest

import (
	"errors"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestAdmittedOfAndParityCasesOnEveryPlatform(t *testing.T) {
	if got := AdmittedOf(&sandboxapi.Sandbox{PackDigest: "d", Profile: "strict"}, nil); got != (Admitted{PackDigest: "d", Profile: "strict"}) {
		t.Fatalf("admitted sandbox = %+v", got)
	}
	if got := AdmittedOf(nil, nil); got != (Admitted{Code: "none"}) {
		t.Fatalf("no sandbox and no error = %+v", got)
	}
	if got := AdmittedOf(nil, errors.New("boom")); got != (Admitted{Code: sandboxapi.CodeInternal, Text: "boom"}) {
		t.Fatalf("plain error = %+v", got)
	}
	cases := ParityCases()
	seen := map[string]bool{}
	for _, c := range cases {
		if c.Name == "" || seen[c.Name] || c.Request.Harness == "" {
			t.Fatalf("parity case %+v is unnamed, duplicated or has no harness", c)
		}
		seen[c.Name] = true
	}
	calls := 0
	same := func(t *testing.T, c ParityCase) Admitted { calls++; return Admitted{Profile: c.Request.Profile} }
	RunParity(t, cases, same, same)
	if calls != 2*len(cases) {
		t.Fatalf("RunParity made %d calls for %d cases", calls, len(cases))
	}
}
