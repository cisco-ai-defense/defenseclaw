// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"strings"
	"testing"
)

func TestPowerShellCopyLinkTwinBindsStaticOperands(t *testing.T) {
	for _, row := range []struct {
		name, command string
		translated    bool
	}{
		{"named_alias", `cp -Destination tools -Path C:\stage\other -Recurse; bash tools/ci/run.sh`, true},
		{"named_cmdlet", `Copy-Item -Path C:\stage\other -Destination tools -Recurse; bash tools/ci/run.sh`, true},
		{"positional", `cpi C:\stage\other tools; bash tools/ci/run.sh`, true},
		{"dynamic_source", `cp -Destination tools -Path $source -Recurse; bash tools/ci/run.sh`, false},
		{"unknown_switch", `cp -Destination tools -Path C:\stage\other -Unknown; bash tools/ci/run.sh`, false},
		{"ambiguous_prefix", `cp -D tools -Path C:\stage\other; bash tools/ci/run.sh`, false},
		{"changed_directory", `Set-Location C:\other; cp -Destination tools -Path C:\stage\other -Recurse`, false},
		{"provider_path", `cp -Destination FileSystem::C:\tools -Path C:\stage\other -Recurse`, false},
		{"tilde_source", `cp -Destination tools -Path ~\other -Recurse`, false},
		{"mixed_bound_unbound", `Copy-Item -Path other -Destination tools; Copy-Item -Path missing -Destination tools -Force:$unknown`, false},
		{"nested_bound_after_unbound", `Copy-Item -Path other -Destination tools -Force:$unknown; Write-Output $(Copy-Item -Path missing -Destination tools)`, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			twin := powerShellCopyLinkTwin(row.command)
			if got := twin != row.command; got != row.translated {
				t.Fatalf("translated=%t, want %t", got, row.translated)
			}
			if row.translated {
				if !strings.Contains(twin, `cp `) || !strings.Contains(twin, `'tools'`) ||
					!strings.Contains(twin, `bash tools/ci/run.sh`) {
					t.Fatal("static source, destination or following command lost")
				}
				if destinations := PowerShellCopyDestinations(row.command, `C:\work`); len(destinations) != 2 || destinations[0] != "tools" {
					t.Fatalf("copy destinations = %v", destinations)
				}
			}
		})
	}
}

func TestPowerShellCopyLinkTwinMultipleBoundCalls(t *testing.T) {
	command := `Copy-Item -Path a.txt -Destination b.txt; Copy-Item -Path c.txt -Destination d.txt`
	if got := len(PowerShellCopyDestinations(command, `C:\work`)); got != 4 {
		t.Fatalf("static copy destinations = %d, want 4", got)
	}
	if got := powerShellCopyLinkTwin(command); got == command || strings.Count(got, "cp ") != 2 {
		t.Fatal("two statically bound calls were not preserved")
	}
}
