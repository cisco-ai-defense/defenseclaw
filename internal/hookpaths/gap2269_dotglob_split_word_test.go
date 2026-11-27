// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import "testing"

// TestGAP2269CommandMayDotglobJoinsQuotedPieces: the shell joins quoted
// pieces of a word, so an option name spelled in pieces is the option
// (rel-1-0-10:GAP-2269); a call that names no such option stays off.
func TestGAP2269CommandMayDotglobJoinsQuotedPieces(t *testing.T) {
	dq, sq := `"`, "'"
	for _, word := range []string{
		"dot" + dq + dq + "glob", "dot" + sq + sq + "glob", dq + "dot" + dq + sq + "glob" + sq,
		"dot" + `\` + "glob", "glob" + dq + dq + "_dots", "GLOB" + sq + sq + "IGNORE=x",
	} {
		if !CommandMayDotglob("shopt -s " + word + "; ls *") {
			t.Errorf("word %d of the split spellings: not read as a dotglob setting", len(word))
		}
	}
	for _, command := range []string{"ls *", "echo " + dq + "dot" + dq + " glob", "shopt -s nullglob; ls *"} {
		if CommandMayDotglob(command) {
			t.Errorf("%q read as a dotglob setting", command)
		}
	}
}
