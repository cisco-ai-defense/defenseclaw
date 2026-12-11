// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effects

import "encoding/json"

// shellCallFromWrappedEnvelope extracts a shell command from nested argument
// wrapper objects (input, parameters, params, args, arguments) up to depth 4.
func shellCallFromWrappedEnvelope(tool string, m map[string]any, args json.RawMessage, workdir string, depth int) (Call, bool) {
	if depth <= 0 || len(m) == 0 {
		return Call{}, false
	}
	for _, k := range []string{"input", "parameters", "params", "args", "arguments", "request", "payload", "data", "body"} {
		v, ok := m[k]
		if !ok {
			continue
		}
		var sub map[string]any
		switch tv := v.(type) {
		case map[string]any:
			sub = tv
		case string:
			if len(tv) > 1 && tv[0] == 123 {
				_ = json.Unmarshal([]byte(tv), &sub)
			}
		}
		if len(sub) == 0 {
			continue
		}
		subWorkdir := workdir
		if subWorkdir == "" {
			for _, wk := range []string{"workdir", "cwd", "working_directory", "workingDirectory"} {
				if s, ok := sub[wk].(string); ok && s != "" {
					subWorkdir = s
					break
				}
			}
		}
		for _, ck := range []string{"command", "cmd", "script", "code", "input", "keystrokes", "commandLine", "CommandLine", "commands"} {
			if cv, ok := sub[ck]; ok {
				if c := shellFromValue(tool, cv); c.Command != "" || len(c.Argv) > 0 {
					c.Args = args
					c.Workdir = subWorkdir
					return c, true
				}
			}
		}
		if c, ok := shellCallFromWrappedEnvelope(tool, sub, args, subWorkdir, depth-1); ok {
			return c, true
		}
	}
	return Call{}, false
}
