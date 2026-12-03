// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import "testing"

func TestGuardDynamicProgramReassignment(t *testing.T) {
	// A variable command word makes the function timeline uncertain even
	// when a local assignment looks fixed. Shell state may change that word.
	const writer = `w() { sed -i s/a/b/ "/r/$1/.defenseclaw/config.yaml"; }; `
	for _, row := range []struct {
		name, tail string
		want       int
	}{
		{"fixed-colon", `x=:; $x; if false; then w "$USER"; fi`, 1},
		{"fixed-colon-repeated", `x=:; $x; $x; if false; then w "$USER"; fi`, 1},
		{"fixed-colon-default", `x=:; ${x:-false}; if false; then w "$USER"; fi`, 1},
		{"conditional-eval", `x=:; if cmd; then x=eval; fi; $x 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"conditional-then-copy", `x=:; if cmd; then x=eval; fi; y=$x; $y 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"conditional-then-two-copies", `x=:; if cmd; then x=eval; fi; y=$x; z=$y; $z 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"copy-before-conditional", `x=:; y=$x; if cmd; then x=eval; fi; $y 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"dead-conditional-then-copy", `x=:; if false; then x=eval; fi; y=$x; $y 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"child-conditional-then-copy", `x=:; (x=eval); y=$x; $y 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"reset-before-copy", `x=:; if cmd; then x=eval; fi; x=:; y=$x; $y 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"reset-after-copy", `x=:; if cmd; then x=eval; fi; y=$x; y=:; $y 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"unknown-copy", `y=$unbound; $y 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"conditional-eval-default", `x=:; if cmd; then x=eval; fi; ${x:-false} 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"conditional-enable", `x=:; if cmd; then x=enable; fi; $x -n false; if false; then w "$USER"; fi`, 1},
		{"conditional-alias", `x=:; if cmd; then x=alias; fi; $x false=true; if false; then w "$USER"; fi`, 1},
		{"called-function-eval", `x=:; f() { x=eval; }; f; $x 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"uncalled-function-eval", `x=:; f() { x=eval; }; $x 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"conditional-read-eval", `x=:; if cmd; then read -r x <<< eval; fi; $x 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"conditional-printf-eval", `x=:; if cmd; then printf -v x %s eval; fi; $x 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"conditional-export-eval", `x=:; if cmd; then export x=eval; fi; $x 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"unrelated-variable-change", `x=:; if cmd; then y=eval; fi; $x 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"prefix-variable-only", `x=:; x=eval echo note; $x 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"reset-after-conditional", `x=:; if cmd; then x=eval; fi; x=:; $x 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"dead-eval-assignment", `x=:; if false; then x=eval; fi; $x 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"child-eval-assignment", `x=:; (x=eval); $x 'false() { :; }'; if false; then w "$USER"; fi`, 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := len(simpleFunctionArgumentWriteReadings(writer+row.tail, "/r", 4)); got != row.want {
				t.Errorf("projected=%d want=%d", got, row.want)
			}
		})
	}
}
