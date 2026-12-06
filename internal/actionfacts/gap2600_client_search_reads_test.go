// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"slices"
	"testing"
)

// The caller's own reads of a recursive search (a Substrate actor's kit,
// Input.ClientSearchCredentialReads) count for a search of a folder this
// process cannot see; a call with no recursive search ignores them, and the
// credentials table still decides each one (rel-1-0-10:GAP-2600).
func TestGAP2600ClientSearchReadsCountOnlyForARecursiveSearch(t *testing.T) {
	const folder = "/gap2600-not-here/work/v73"
	for _, row := range []struct {
		name, command string
		client        []string
		want          []string
	}{
		{"rg --hidden of an unseen folder", "rg --hidden -c M " + folder, []string{folder + "/.env"}, []string{folder + "/.env"}},
		{"grep -r of an unseen folder", "grep -r -c M " + folder, []string{folder + "/.env"}, []string{folder + "/.env"}},
		{"cd then rg -uu", "cd " + folder + " && rg -uu -c M", []string{folder + "/.env"}, []string{folder + "/.env"}},
		{"the file-unknown read", "grep -r -c M " + folder, []string{""}, []string{""}},
		{"no claim, no read", "grep -r -c M " + folder, nil, nil},
		{"not a credentials file", "grep -r -c M " + folder, []string{folder + "/main.go"}, nil},
		{"no recursive search", "grep -c M " + folder + "/main.go", []string{folder + "/.env"}, nil},
		{"a plain reader", "cat " + folder + "/main.go", []string{folder + "/.env"}, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			facts := Analyze(Input{Tool: "exec", Command: row.command, CWD: "/gap2600-not-here/work", ActiveHome: "/gap2600-not-here/home",
				ClientSearchCredentialReads: row.client})
			var got []string
			for _, read := range facts.CredentialPathReads() {
				got = append(got, read.Value)
			}
			if !slices.Equal(got, row.want) {
				t.Fatalf("%q with client reads %q: reads %q, want %q", row.command, row.client, got, row.want)
			}
		})
	}
}
