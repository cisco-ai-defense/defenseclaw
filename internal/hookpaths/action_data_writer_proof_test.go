// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import "testing"

func TestStaticDataWriterProofRejectsExecutableAndDynamicOperands(t *testing.T) {
	const cwd, home = "/repo", "/home/alice"
	for _, command := range []string{
		`echo "$(cat ~/.ssh/authorized_keys)" > report.txt`,
		`echo ~/.ssh/authorized_keys > "$target"`,
		`echo ~/.ssh/authorized_keys > ~/.ssh/authorized_keys`,
		`echo ~/.ssh/authorized_keys > report.txt; echo marker > ~/.ssh/authorized_keys`,
	} {
		if actionStaticDisplayOrdinaryRedirect(command, cwd, home) {
			t.Fatalf("incomplete display proof accepted an executable or dynamic operand")
		}
	}
	for _, command := range []string{
		`node -e 'require("fs").writeFileSync(process.argv[1], "~/.ssh/authorized_keys")'`,
		`node -e 'require("fs").writeFileSync("report.txt", "ok"); require("child_process").exec("echo marker > ~/.ssh/authorized_keys")'`,
		`node -e 'require("fs").writeFileSync("report.txt", "ok"); eval("echo marker > ~/.ssh/authorized_keys")'`,
	} {
		if actionStandaloneInterpreterOrdinaryWrite(command, cwd, home) {
			t.Fatal("incomplete interpreter proof accepted an executable or dynamic target")
		}
	}
}
