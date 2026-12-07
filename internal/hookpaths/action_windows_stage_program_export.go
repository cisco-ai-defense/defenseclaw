// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

// WindowsStageReadsStdinProgram reports whether the parsed arguments of one
// Windows pipeline stage run their standard input as a program. It shares the
// same interpreter and wrapper grammar as WindowsShellReadsPipedProgram.
func WindowsStageReadsStdinProgram(argv []string) bool {
	return windowsStageReadsStdinProgram(argv)
}
