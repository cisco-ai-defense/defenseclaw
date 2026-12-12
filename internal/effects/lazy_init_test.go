// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effects

import (
	"sync"
	"testing"
)

func TestLazyProgramTablesCompleteness(t *testing.T) {
	pt := posixTable()
	bt := bsdTable()
	wt := windowsTable()
	wr := wrapperTable()
	bi := posixShellBuiltins()
	if len(pt) == 0 || len(bt) == 0 || len(wt) == 0 || len(wr) == 0 || len(bi) == 0 {
		t.Fatalf("expected non-empty lazy tables: posix=%d bsd=%d win=%d wrapper=%d builtins=%d",
			len(pt), len(bt), len(wt), len(wr), len(bi))
	}
	for name, row := range bt {
		if _, ok := pt[name]; !ok {
			t.Errorf("bsdTable entry %q has no matching posixTable entry", name)
		}
		if len(row.Longs) != 0 {
			t.Errorf("bsdTable entry %q retained GNU Longs: %v", name, row.Longs)
		}
	}
}

func TestLazyProgramTablesConcurrentRace(t *testing.T) {
	const workers = 32
	var wg sync.WaitGroup
	errs := make(chan string, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if p, ok := lookupProgram("cp", FlavorPOSIX, DialectPOSIX, false); !ok || p.Pos != PosSourcesDest {
				errs <- "unexpected GNU cp row"
				return
			}
			if p, ok := lookupProgram("sed", FlavorPOSIX, DialectPOSIX, true); !ok || len(p.InPlaceFlags) == 0 {
				errs <- "unexpected BSD sed row"
				return
			}
			if p, ok := lookupProgram("set-content", FlavorWindows, DialectPowerShell, false); !ok || p.Flags["-erroraction"].Role != RoleIgnore {
				errs <- "unexpected PowerShell set-content row"
				return
			}
			if p, ok := lookupProgram("echo", FlavorPOSIX, DialectPOSIX, false); !ok || !p.InertOperands {
				errs <- "unexpected echo row"
				return
			}
			if !SummaryReader("wc") {
				errs <- "SummaryReader(wc) = false"
				return
			}
			res := Extract(Call{
				Surface: SurfaceShell,
				Command: `python3 -c "import os; os.remove(/tmp/a)" && cat <<EOF` + "\nhi\nEOF\n",
			}, Options{Flavor: FlavorPOSIX, Dialect: DialectPOSIX, Home: "/home/u", CWD: "/work"})
			if len(res.Effects) == 0 {
				errs <- "expected effects from inline python delete"
				return
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Error(msg)
	}
}
