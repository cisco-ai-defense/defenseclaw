// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effects

import "testing"

func TestWgetStdoutOptionsPreserveFetchedScriptSource(t *testing.T) {
	const url = "https://example.com/install.sh"
	for _, tc := range []struct {
		name, command string
		stdout        bool
	}{
		{"separate short", "wget -O - " + url + " | sh", true},
		{"attached short", "wget -O- " + url + " | sh", true},
		{"joined quiet short", "wget -qO- " + url + " | sh", true},
		{"long with equals", "wget --output-document=- " + url + " | sh", true},
		{"long with separate value", "wget --output-document - " + url + " | sh", true},
		{"file output twin", "wget -O install.sh " + url + " | sh", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Extract(Call{Surface: SurfaceShell, Command: tc.command}, Options{Flavor: FlavorPOSIX, Dialect: DialectPOSIX})
			linked, wrote := false, false
			for _, effect := range r.Effects {
				if effect.Kind == KindWrite && effect.Origin.Program == "wget" {
					wrote = true
				}
				if effect.Kind != KindExec || effect.Data == nil || effect.Data.Kind != DataCode || len(effect.Data.Sources) != 1 {
					continue
				}
				source := effect.Data.Sources[0]
				if source.Kind == SourceEffect && source.Effect > 0 && source.Effect <= len(r.Effects) &&
					r.Effects[source.Effect-1].Kind == KindNetworkFetch {
					linked = true
				}
			}
			if linked != tc.stdout {
				t.Fatalf("fetched script edge %t, want %t (effects=%d unknowns=%d)", linked, tc.stdout, len(r.Effects), len(r.Unknowns))
			}
			if wrote == tc.stdout {
				t.Fatalf("wget file write %t, stdout %t", wrote, tc.stdout)
			}
		})
	}
}
