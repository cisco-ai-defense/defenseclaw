// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effects

import (
	"encoding/json"
	"strings"
	"sync"
)

// Normalize maps one connector's tool call onto a surface-neutral Call so the
// extractor never sees which connector sent it and the same command produces
// the same effects everywhere (EFFECTS.md section 8, review parity/SF-1/SF-3).
func Normalize(connector, tool string, args json.RawMessage) Call {
	lt := strings.ToLower(strings.TrimSpace(tool))
	switch {
	case isShellTool(lt):
		return shellCall(tool, args)
	case lt == "apply_patch" || lt == "applypatch":
		// Every field that holds an envelope is read (patchEnvelopeArg); a call
		// with none keeps its one command string.
		text := patchEnvelopeArg(args)
		if text == "" {
			text = shellStringArg(args)
		}
		return Call{Surface: SurfacePatch, Tool: tool, Args: args, Command: text}
	case lt == "patch":
		// Hermes' patch tool in patch mode carries a V4A envelope (*** Begin
		// Patch ... *** End Patch): it is the same patch frontend as Codex's
		// apply_patch, so an Update File + Move to is read as the write it is
		// (DET111 R1, GAP-1057). Its replace mode stays an MCP-shaped call.
		if text := patchEnvelopeArg(args); text != "" {
			return Call{Surface: SurfacePatch, Tool: tool, Args: args, Command: text}
		}
	case isFileTool(lt):
		return Call{Surface: SurfaceFileTool, Tool: tool, Args: args}
	}
	return Call{Surface: SurfaceMCP, Tool: tool, Args: args}
}

var shellToolNames = sync.OnceValue(func() map[string]bool {
	return map[string]bool{
		"bash": true, "sh": true, "zsh": true, "shell": true, "command": true, "exec": true,
		"execute_command": true, "exec_command": true, "run_command": true, "run_shell_command": true,
		"run_terminal_cmd": true, "run_in_terminal": true, "execute_bash": true, "execute_pwsh": true,
		"terminal": true, "terminal.execute": true, "terminal_execute": true,
		"execute_shell": true, "execute_shell_command": true, "run_bash": true, "bash_tool": true,
		"shell_exec": true, "local_shell": true, "powershell": true, "cmd": true,
		"process": true, "send_command_input": true, "async_shell_command": true,
		"shell_command": true, "execute": true, "run_shell": true, "runshellcommand": true, "ksh": true, "subprocess": true,
	}
})

func isShellTool(t string) bool { return shellToolNames()[t] }

func isFileTool(t string) bool {
	switch t {
	case "write", "edit", "multiedit", "read", "view", "create", "create_file", "write_file",
		"str_replace", "str_replace_editor", "str_replace_based_edit_tool", "notebookedit", "apply_diff",
		"edit_file", "read_file", "fs_write", "fs_read",
		"replace_string_in_file", "insert_edit_into_file", "append_file", "write_to_file", "delete_file":
		return true
	}
	return parityIsGrepFileTool(t)
}

var shellArgv0 = sync.OnceValue(func() map[string]bool {
	return map[string]bool{"bash": true, "sh": true, "zsh": true, "dash": true, "ksh": true}
})

// shellCall builds a shell Call from the common arg shapes. A string command
// field is the command; an argv array whose argv[0] is a shell with a -c/-lc
// payload uses that payload; any other argv is kept structured as SurfaceArgv so
// an element like "/tmp/a b" is not re-split (review SF-3).
func shellCall(tool string, args json.RawMessage) Call {
	// Args is always kept on the Call so executableContent/Extract can fall back
	// to a reasoned unknown if no command is found (review N1).
	base := Call{Surface: SurfaceShell, Tool: tool, Args: args}
	if len(args) == 0 {
		return base
	}
	// A JSON-string body is itself the command.
	var s string
	if json.Unmarshal(args, &s) == nil {
		if s != "" {
			base.Command = s
		}
		return base
	}
	var m map[string]any
	if json.Unmarshal(args, &m) != nil {
		return base
	}
	workdir := ""
	for _, k := range []string{"workdir", "cwd", "working_directory", "workingDirectory"} {
		if s, ok := m[k].(string); ok && s != "" {
			workdir = s
			break
		}
	}
	base.Workdir = workdir
	// Codex local_shell: {"action":{"command":[...]}}.
	if act, ok := m["action"].(map[string]any); ok {
		if c := shellFromValue(tool, act["command"]); c.Command != "" || len(c.Argv) > 0 {
			c.Args = args
			c.Workdir = workdir
			return c
		}
	}
	for _, k := range []string{"command", "cmd", "script", "code", "input", "keystrokes", "commandLine", "CommandLine", "commands"} {
		v, ok := m[k]
		if !ok {
			continue
		}
		c := shellFromValue(tool, v)
		if c.Command != "" || len(c.Argv) > 0 {
			c.Args = args
			c.Workdir = workdir
			return c
		}
	}
	if c, ok := shellCallFromWrappedEnvelope(tool, m, args, workdir, 4); ok {
		return c
	}
	return base
}

// shellFromValue interprets one command-bearing value: a string, an argv array
// (with a shell -c payload lifted out), or an array of command strings.
func shellFromValue(tool string, v any) Call {
	switch t := v.(type) {
	case string:
		if t != "" {
			return Call{Surface: SurfaceShell, Tool: tool, Command: t}
		}
	case []any:
		argv := toStrings(t)
		if len(argv) == 0 {
			return Call{}
		}
		// an array of plain command strings (no program path) is joined.
		if len(argv) >= 1 && !looksProgram(argv[0]) {
			return Call{Surface: SurfaceShell, Tool: tool, Command: strings.Join(argv, "\n")}
		}
		if len(argv) >= 2 && shellArgv0()[baseName(argv[0])] {
			for i := 0; i+1 < len(argv); i++ {
				if argv[i] == "-c" || argv[i] == "-lc" || argv[i] == "-ec" {
					return Call{Surface: SurfaceShell, Tool: tool, Command: argv[i+1]}
				}
			}
		}
		return Call{Surface: SurfaceArgv, Tool: tool, Argv: argv}
	}
	return Call{}
}

// looksProgram reports whether an argv[0] is a program token (a path or bare
// name) rather than a whole command line with spaces.
func looksProgram(s string) bool {
	return s != "" && !strings.ContainsAny(s, " \t")
}

func shellStringArg(args json.RawMessage) string {
	var m map[string]any
	if len(args) == 0 || json.Unmarshal(args, &m) != nil {
		return ""
	}
	for _, k := range []string{"command", "cmd", "input", "patch", "content"} {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

func toStrings(a []any) []string {
	out := make([]string, 0, len(a))
	for _, e := range a {
		s, ok := e.(string)
		if !ok {
			return nil
		}
		out = append(out, s)
	}
	return out
}

func baseName(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		p = p[i+1:]
	}
	return strings.ToLower(p)
}

// patchEnvelopeArg is the V4A envelope text a patch tool carries in its string
// fields (patch, input, content, command, and OpenCode's patchText /
// patch_text), or "". Every field that holds an envelope is read, joined in
// field order: the tool may apply any of them, so none is left unread (S3-PRE
// security review, DET111 R1).
func patchEnvelopeArg(args json.RawMessage) string {
	var rawStr string
	if json.Unmarshal(args, &rawStr) == nil && strings.Contains(rawStr, "*** Begin Patch") {
		return rawStr
	}
	m := decodeArgs(args)
	var parts []string
	seen := map[string]bool{}
	for _, k := range []string{"patch", "input", "content", "command", "patchText", "patch_text"} {
		if v, ok := m[k].(string); ok && strings.Contains(v, "*** Begin Patch") && !seen[v] {
			seen[v] = true
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, "\n")
}
