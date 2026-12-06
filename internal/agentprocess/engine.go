// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package agentprocess

import (
	"os"
	"time"
)

// Engine is the executable the agent process runs and when that process
// started. A caller that reads a file installed next to the executable (a
// version manifest) uses it to tell the image the agent runs from one
// installed or rewritten since: a file changed after Started, or a path
// RunsImage says is another file, does not describe the running agent.
type Engine struct {
	// Path is Executable's path, "" when it cannot be resolved.
	Path string
	// Started is the agent process's start on the wall clock, zero when it
	// cannot be read.
	Started time.Time
	pid     int
}

// AgentEngine returns the Engine of the agent process that runs this
// process, or a zero Engine when no agent ancestor can be named.
func AgentEngine() Engine {
	lookup, done := newLookup()
	defer done()
	agent, ok := agentFrom(lookup, os.Getpid())
	if !ok {
		return Engine{}
	}
	return Engine{Path: executablePath(agent.PID), Started: wallStart(agent), pid: agent.PID}
}

// RunsImage reports whether the file at path is the image the agent process
// runs. known is false where the platform does not tell (macOS, Windows) and
// for a zero Engine; a caller then relies on change times against Started.
func (e Engine) RunsImage(path string) (same, known bool) {
	if e.pid <= 0 {
		return false, false
	}
	return runsImage(e.pid, path)
}
