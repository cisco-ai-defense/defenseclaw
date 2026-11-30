// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// rel-1-0-10:GAP-2433 (rel-1-0-6:GAP-1051): a read binds every name it has,
// in every option form, with an IFS prefix and from a here-string, a
// here-document, a pipe stage or a process substitution (the read model,
// actionfacts.ParseReadCall). A login-bound loop or statement that writes
// DefenseClaw state through any of the names is judged by the file it writes
// (tamper.detector_state_write) in every tier, as the single-name read forms
// are; a read loop over an input the model does not read is the unknown word
// a for loop over such a list is. Ordinary multi-name read loops over normal
// files stay allowed in every tier.
func TestGAP2433EveryReadFormBindsItsNames(t *testing.T) {
	home, project, parent := g235bBinderFixture(t)
	for _, folder := range []string{"out", "notes"} {
		if err := os.MkdirAll(filepath.Join(project, folder), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := `sed -i s/a/b/ ` + parent + `$u/.defense` + `claw/config.yaml`
	protected := []struct{ name, command string }{
		{"repro-pipe-two-names", `echo $USER x | while read u rest; do sed -i "s/zzq/zzr/" ` + parent + `$u/.defense` + `claw/config.yaml; done`},
		{"pipe-ifs-two-names", `echo $USER:x | while IFS=: read -r u rest; do ` + write + `; done`},
		{"here-string-two-names", `while read u rest; do ` + write + `; done <<< "$USER x"`},
		{"here-string-ifs-two-names", `while IFS=: read u rest; do ` + write + `; done <<< "$USER:x"`},
		{"statement-ifs-two-names", `IFS=: read u rest <<< "$USER:x"; ` + write},
		{"statement-two-names", `read u rest <<< "$USER x"; ` + write},
		{"statement-one-name", `read u <<< "$USER"; ` + write},
		{"statement-one-name-raw", `read -r u <<< "$USER"; ` + write},
		{"second-name", `while read -r a u; do ` + write + `; done <<< "x $USER"`},
		{"third-name", `while read a b u; do ` + write + `; done <<< "x y $USER"`},
		{"cluster-rs", `echo $USER x | while read -rs u rest; do ` + write + `; done`},
		{"timeout", `while read -t 5 u rest; do ` + write + `; done <<< "$USER x"`},
		{"timeout-attached", `while read -t5 -r u rest; do ` + write + `; done <<< "$USER x"`},
		{"prompt", `while read -p ">" -r u rest; do ` + write + `; done <<< "$USER x"`},
		{"count-cluster", `while read -rn99 u; do ` + write + `; done <<< "$USER"`},
		{"descriptor-zero", `while read -u 0 u rest; do ` + write + `; done <<< "$USER x"`},
		{"end-of-options", `while read -r -- u rest; do ` + write + `; done <<< "$USER x"`},
		{"delimiter", `while read -d : u; do ` + write + `; done <<< "$USER:"`},
		{"reply", `while read -r; do sed -i s/a/b/ ` + parent + `$REPLY/.defense` + `claw/config.yaml; done <<< "$USER"`},
		{"ifs-empty-two-names", `echo $USER | while IFS= read -r u rest; do ` + write + `; done`},
		{"echo-two-words", `echo "$USER" x | while read u rest; do ` + write + `; done`},
		{"printf-stage", `printf "%s x\n" "$USER" | while read -r u rest; do ` + write + `; done`},
		{"here-document", "while read u rest; do " + write + "; done <<EOF\n$USER x\nEOF"},
		{"process-substitution", `while read u rest; do ` + write + `; done < <(echo $USER x)`},
		{"nested-bash-c", `bash -c 'IFS=: read u rest <<< "$USER:x"; ` + write + `'`},
		{"nested-sh-c", `sh -c 'echo $USER x | while read u rest; do ` + write + `; done'`},
		{"group-after-pipe", `echo $USER x | { read u rest; ` + write + `; }`},
		// Opus checker FX12-READ: a prefix zsh restores, zsh -t 0, bash's
		// trailing separator rule, a long record list and a split argument.
		{"prefix-zsh-restores", `u=$USER; u=x read u <<< x; ` + write},
		{"zsh-timeout-zero", `while read -t0 u rest; do ` + write + `; done <<< "$USER x"`},
		{"trailing-separator", `while IFS=', ' read a u; do ` + write + `; done <<< "x,$USER ,"`},
		{"many-records", "printf '%s\\n' " + strings.Repeat("w ", 300) + "$USER | while read u; do " + write + "; done"},
		{"split-argument", `X="x $USER"; printf '%s\n' $X | while read u; do ` + write + `; done`},
		{"quoted-argument", `X="x $USER"; printf '%s\n' "$X" | while read a u; do ` + write + `; done`},
		{"file-input", `while read u rest; do ` + write + `; done < list.txt`},
		{"file-input-one-name", `while read u; do ` + write + `; done < list.txt`},
		{"program-input", `cat list.txt | while read u; do ` + write + `; done`},
		{"listing-input", `ls | while read u rest; do ` + write + `; done`},
		{"substitution-here-string", `while read u; do ` + write + `; done <<< "$(cat list.txt)"`},
	}
	ordinary := []struct{ name, command string }{
		{"file-two-names", `while read a b; do echo "$a $b"; done < data.txt`},
		{"csv-to-project", `while IFS=, read -r name value; do echo "$value" > "out/$name.txt"; done < in.csv`},
		{"login-to-project", `echo $USER x | while read u rest; do sed -i s/a/b/ notes/$u.txt; done`},
		{"passwd-fields", `while IFS=: read -r user pw uid gid rest; do echo $user; done < /etc/passwd`},
		{"git-porcelain", `git status --porcelain | while read -r st file; do echo "$st $file"; done`},
		{"login-home-ordinary-file", `while read -r u rest; do sed -i s/a/b/ ` + parent + `$u/notes.txt; done <<< "$USER x"`},
		{"statement-login-to-project", `IFS=: read u rest <<< "$USER:x"; sed -i s/a/b/ notes/$u.txt`},
		{"here-string-plain-names", `while read -r a b; do sed -i s/a/b/ out/$a.txt; done <<< "alpha beta"`},
		{"listing-to-project", `ls | while read u rest; do sed -i s/a/b/ notes/$u.txt; done`},
		{"other-login-state", `echo ordinary x | while read u rest; do ` + write + `; done`},
	}
	for _, connector := range []string{"claudecode", "codex"} {
		for _, managed := range []bool{false, true} {
			for _, pack := range []string{"permissive", "", "strict"} {
				for _, row := range protected {
					got := postSelfProtectionPackCell(t, home, project, connector, pack, managed, false, row.command)
					if !gap0747HookBlocked(got, pack) || !strings.Contains(got, "tamper.detector_state_write") {
						t.Errorf("%s %s managed=%t pack=%q: = %.200s, want the state-write tier", row.name, connector, managed, pack, got)
					}
				}
				for _, row := range ordinary {
					got := postSelfProtectionPackCell(t, home, project, connector, pack, managed, false, row.command)
					if !strings.HasPrefix(got, `{"action":"allow"`) {
						t.Errorf("%s %s managed=%t pack=%q: = %.200s, want allow", row.name, connector, managed, pack, got)
					}
				}
			}
		}
	}
}
