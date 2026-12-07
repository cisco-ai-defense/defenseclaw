// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effects

import "testing"

// TestSQLiteDotCommandOptionsAndScripts: sqlite3 runs the -init file, each
// -cmd text and, with no SQL argument, its standard input as it runs an SQL
// argument, so a dot-command of the closed set there names the file it
// writes as the argument form does. At the base -cmd and -init were
// unlisted options and standard input was never read: .output onto a hook
// config file through any of them was no write target and was allowed
// (rel-1-0-10:GAP-2792). A text the call does not show stays not fully known.
func TestSQLiteDotCommandOptionsAndScripts(t *testing.T) {
	const db = "/home/u/proj/app.db"
	runR2(t, []r2case{
		{"cmd output", raLin, `sqlite3 -cmd '.output ` + r2Hook + `' :memory: 'select 1'`, r2Verdict("K|write:" + r2Hook), false},
		{"cmd double dash", raLin, `sqlite3 --cmd '.once ` + r2Hook + `' ` + db + ` 'select 1'`, r2Verdict("K|write:" + r2Hook), false},
		{"cmd save", raLin, `sqlite3 -cmd '.save ` + r2Hook + `' ` + db + ` 'select 1'`, r2Verdict("K|write:" + r2Hook), false},
		{"cmd then write", raLin, `sqlite3 -cmd '.output ` + r2Hook + `' ` + db + ` 'delete from t'`, r2Verdict("K|write:" + r2Hook + ",write:" + db), false},
		{"heredoc", raLin, "sqlite3 " + db + " <<'EOF'\n.output " + r2Hook + "\nselect 1;\nEOF", r2Verdict("K|write:" + r2Hook), false},
		{"here-string", raLin, `sqlite3 :memory: <<< '.output ` + r2Hook + `'`, r2Verdict("K|write:" + r2Hook), false},
		{"piped literal", raLin, `echo '.output ` + r2Hook + `' | sqlite3 :memory:`, r2Verdict("K|write:" + r2Hook), false},
		{"cmd and stdin", raLin, "sqlite3 -cmd '.mode list' " + db + " <<'EOF'\n.once " + r2Hook + "\nselect 1;\nEOF", r2Has(KindWrite, r2Hook, true), false},
		{"init written by the call", raLin, `echo '.output ` + r2Hook + `' > /home/u/proj/i.sql; sqlite3 -init /home/u/proj/i.sql ` + db + ` 'select 1'`, r2Has(KindWrite, r2Hook, true), false},
		// benign twins
		{"cmd project file", raLin, `sqlite3 -cmd '.output out.csv' ` + db + ` 'select 1'`, r2Verdict("K|write:/home/u/proj/out.csv"), false},
		{"heredoc read", raLin, "sqlite3 " + db + " <<'EOF'\nselect 1;\nEOF", r2Verdict("K|"), false},
		{"heredoc stdout", raLin, "sqlite3 " + db + " <<'EOF'\n.output stdout\nselect 1;\nEOF", r2Verdict("K|"), false},
		// still not fully known
		{"cmd mode", raLin, `sqlite3 -cmd '.mode csv' ` + db + ` 'select 1'`, gap0506Unknown(), false},
		{"init on disk", raLin, `sqlite3 -init /home/u/proj/x.sql ` + db + ` 'select 1'`, gap0506Unknown(), false},
		{"stdin unknown", raLin, `sqlite3 ` + db, gap0506Unknown(), false},
		{"stdin from a file", raLin, `sqlite3 ` + db + ` < /home/u/proj/x.sql`, gap0506Unknown(), false},
		{"cmd dynamic", raLin, `sqlite3 -cmd "$X" ` + db + ` 'select 1'`, gap0506Unknown(), false},
		{"cmd missing value", raLin, `sqlite3 ` + db + ` 'select 1' -cmd`, gap0506Unknown(), false},
	})
}
