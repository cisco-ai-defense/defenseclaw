// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/copilotargs"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
)

// ScriptBodiesHeader carries the text of the script files a tool call runs
// (python3 job.py, node app.js) from a standalone managed hook to its
// gateway. The gateway there is a service account that cannot read the
// user's home; the hook runs as the user and can.
//
// The value is a claim of an unprivileged process. It may only add findings:
// no reader may clear, lower or skip a finding because of it. It holds the
// user's code, so neither side logs it, its paths or a decode failure of it,
// and nothing stores it.
const ScriptBodiesHeader = "X-DefenseClaw-Script-Bodies"

const (
	// MaxScriptBodyFiles is how many script files one call forwards.
	MaxScriptBodyFiles = 2
	// MaxScriptBodyBytes bounds one script, the size the gateway parses.
	MaxScriptBodyBytes = 64 << 10
	// MaxScriptBodiesRawBytes bounds the scripts of one call together.
	MaxScriptBodiesRawBytes = 96 << 10
	// MaxScriptBodiesHeaderBytes bounds the encoded header value.
	MaxScriptBodiesHeaderBytes = 140 << 10

	// maxScriptBodyCalls bounds the parallel calls of one Copilot envelope
	// that are read for scripts.
	maxScriptBodyCalls = 16
)

// scriptBodyPrograms are the languages the gateway's code reader parses
// (effects.CodeSource.Program).
var scriptBodyPrograms = map[string]bool{
	"python": true, "javascript": true, "typescript": true, "tsx": true,
	"ruby": true, "perl": true, "powershell": true,
	"php": true, "lua": true, "r": true, "awk": true,
}

// ResolveConnectorScriptBodies reads, as the user this hook runs as, the
// script files the shell command of a hook body hands to an interpreter. The
// result maps each file's cleaned absolute path to its text, nil when there
// is none to send. connector, surface and event are those of
// ResolveConnectorWatch, and the command, folder and home are read from the
// body as it reads them.
//
// A file is left out, never an error: one on another host (ssh), one the call
// itself writes (the gateway has that text), a link, anything but a regular
// file, a file that is too large or is no text, and every file past the caps.
func ResolveConnectorScriptBodies(connector, surface, event string, payload []byte) map[string]string {
	if len(payload) > MaxPayloadBytes {
		return nil
	}
	var envelope map[string]json.RawMessage
	if json.Unmarshal(payload, &envelope) != nil {
		return nil
	}
	calls := scriptBodyCalls(connector, surface, event, envelope, payload)
	if len(calls) == 0 {
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	defer HookCall()()
	reader := scriptBodyReader{tried: map[string]bool{}}
	for _, call := range calls {
		for _, operand := range call.operands(connector, home, envelope) {
			if reader.full() {
				return reader.bodies
			}
			reader.add(operand)
		}
	}
	reader.addImports()
	return reader.bodies
}

// scriptBodyCall is one tool call of a hook body, under the tool name the
// gateway judges it as.
type scriptBodyCall struct {
	tool string
	args json.RawMessage
	cwd  string // the folder the body names; "" or relative: this process's
}

// scriptBodyCalls lists the tool calls of a hook body as resolveConnector
// reads them. A body that spells its tool or arguments twice with different
// values names no call: which one runs is not known.
func scriptBodyCalls(connector, surface, event string, envelope map[string]json.RawMessage, payload []byte) []scriptBodyCall {
	var cwd string
	_ = json.Unmarshal(envelope["cwd"], &cwd)
	named := func(raw json.RawMessage) string {
		var tool string
		_ = json.Unmarshal(raw, &tool)
		return strings.TrimSpace(tool)
	}
	if strings.EqualFold(strings.TrimSpace(connector), "copilot") {
		if rawCalls, present := envelope["toolCalls"]; present && surface == "" && event == "preToolUse" {
			var list []any
			if json.Unmarshal(rawCalls, &list) != nil {
				return nil
			}
			var calls []scriptBodyCall
			for _, entry := range list[:min(len(list), maxScriptBodyCalls)] {
				if name, value, ok := copilotargs.NativeSingleCall([]any{entry}); ok {
					calls = append(calls, scriptBodyCall{copilotargs.LocalActionTool(name), copilotargs.CLIToolArgs(name, value), cwd})
				}
			}
			return calls
		}
		tool, args, toolConflict, argsConflict := copilotCall(envelope, surface, event)
		if toolConflict || argsConflict {
			return nil
		}
		return []scriptBodyCall{{copilotargs.LocalActionTool(named(tool)), args, cwd}}
	}
	if name, args, callCWD, present, ok := antigravityCall(connector, envelope, payload); present {
		if !ok {
			return nil
		}
		return []scriptBodyCall{{ConnectorActionTool(connector, name), args, callCWD}}
	}
	tool, _, toolConflict := firstAlias(envelope, []string{"tool_name", "toolName"})
	args, _, argsConflict := firstAlias(envelope,
		[]string{"tool_input", "toolInput", "tool_args", "toolArgs", "args", "arguments"})
	if toolConflict || argsConflict {
		return nil
	}
	return []scriptBodyCall{{ConnectorActionTool(connector, named(tool)), args, cwd}}
}

// operands are the script files the call's shell command runs.
func (call scriptBodyCall) operands(connector, home string, envelope map[string]json.RawMessage) []effects.ScriptOperand {
	if len(call.args) == 0 || isApplyPatchToolName(call.tool) {
		return nil
	}
	var toolArgs map[string]json.RawMessage
	_ = json.Unmarshal(call.args, &toolArgs)
	commands := clientShellCommands(call.tool, toolArgs, call.args)
	if len(commands) == 0 {
		return nil
	}
	cwd := call.cwd
	if !filepath.IsAbs(cwd) {
		var err error
		if cwd, err = os.Getwd(); err != nil {
			return nil
		}
	}
	cwd = PlaceDirectory("", cwd)
	operands := scriptOperandsOf(connector, call.tool, commands, cwd, home)
	if len(operands) == 0 {
		return nil
	}
	// Codex runs the call in its workdir, which for most calls is only in the
	// session rollout. That read is made only for a call that runs a script.
	workdir, present, ok := codexCallWorkdir(connector, call.tool, toolArgs, envelope, home)
	if !ok {
		return nil
	}
	if present {
		if placed := CleanedDirectory(cwd, workdir); placed != cwd {
			return scriptOperandsOf(connector, call.tool, commands, placed, home)
		}
	}
	return operands
}

// scriptOperandsOf extracts the script operands of commands with the options
// the gateway reads the same call with, so both sides name a file by the same
// path. No CodeReader is set: the grammars are not linked into the hook.
func scriptOperandsOf(connector, tool string, commands []string, cwd, home string) []effects.ScriptOperand {
	windows := runtime.GOOS == "windows"
	options := effects.Options{
		Flavor: effects.FlavorPOSIX, Dialect: effects.DialectNone, Home: home, CWD: cwd,
		CaseInsensitive: windows || runtime.GOOS == "darwin",
		BSDUserland:     runtime.GOOS == "darwin",
		CodeASTPass:     true,
		Env:             map[string]string{"HOME": home},
	}
	if windows {
		options.Flavor = effects.FlavorWindows
		options.Env["USERPROFILE"] = home
		if len(cwd) >= 2 && cwd[1] == ':' {
			options.Drive = strings.ToUpper(cwd[:1])
		}
	}
	switch {
	case clientPowerShellTool(tool):
		options.Dialect = effects.DialectPowerShell
	case hookShellDialect(connector, tool) == actionfacts.DialectPOSIX:
		options.Dialect = effects.DialectPOSIX
	}
	var operands []effects.ScriptOperand
	for _, command := range commands {
		// The gateway does not read such a command either.
		if actionfacts.CommandTextOverLimit(command) || shellparse.PastReadingBounds(command) {
			continue
		}
		if strings.Contains(command, "~") {
			if twin, _, ok := actionfacts.ActiveUserTildeTwin(command, home, clientLogin()); ok {
				command = twin
			}
		}
		result := effects.Extract(effects.Call{Surface: effects.SurfaceShell, Tool: tool, Command: command}, options)
		operands = append(operands, result.ScriptOperands...)
	}
	return operands
}

type scriptBodyRoot struct {
	program, path, body string
}

// scriptBodyReader collects script texts within the caps of one call.
type scriptBodyReader struct {
	bodies map[string]string
	tried  map[string]bool
	roots  []scriptBodyRoot
	raw    int
}

func (r *scriptBodyReader) full() bool {
	return len(r.bodies) >= MaxScriptBodyFiles || r.raw >= MaxScriptBodiesRawBytes
}

func (r *scriptBodyReader) add(operand effects.ScriptOperand) {
	if operand.Foreign || operand.InSameCall || operand.Path == "" || !scriptBodyPrograms[operand.Program] {
		return
	}
	path := filepath.Clean(operand.Path)
	if body, ok := r.addPath(path); ok {
		r.roots = append(r.roots, scriptBodyRoot{program: operand.Program, path: path, body: body})
	}
}

// addImports reads at most one bounded 1-hop local relative import per loaded
// root script within the remaining file, raw-byte and header budgets.
func (r *scriptBodyReader) addImports() {
	for _, root := range r.roots {
		if r.full() {
			return
		}
		rootDir, err := pathEvalSymlinks(filepath.Dir(root.path))
		if err != nil {
			continue
		}
		for _, cand := range effects.ExtractRelativeImports(root.program, root.path, root.body) {
			if r.full() {
				return
			}
			cleanCand := filepath.Clean(cand)
			if !scriptImportWithinDir(rootDir, cleanCand) {
				continue
			}
			if _, ok := r.addPath(cleanCand); ok {
				break
			}
		}
	}
}

func (r *scriptBodyReader) addPath(path string) (string, bool) {
	if !filepath.IsAbs(path) || r.tried[path] || r.full() {
		return "", false
	}
	r.tried[path] = true
	body, ok := readScriptBody(path, min(MaxScriptBodyBytes, MaxScriptBodiesRawBytes-r.raw))
	if !ok {
		return "", false
	}
	if r.bodies == nil {
		r.bodies = make(map[string]string, MaxScriptBodyFiles)
	}
	r.bodies[path] = body
	if _, fits := EncodeScriptBodies(r.bodies); !fits {
		// JSON escapes can push a script past the header bound. Drop it, not
		// the script already held.
		delete(r.bodies, path)
		if len(r.bodies) == 0 {
			r.bodies = nil
		}
		return "", false
	}
	r.raw += len(body)
	return body, true
}

func scriptImportWithinDir(resolvedRootDir, candPath string) bool {
	candDir, err := pathEvalSymlinks(filepath.Dir(candPath))
	if err != nil {
		return false
	}
	if candDir == resolvedRootDir {
		return true
	}
	prefix := resolvedRootDir
	if !strings.HasSuffix(prefix, string(os.PathSeparator)) {
		prefix += string(os.PathSeparator)
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(candDir, resolvedRootDir) ||
			(len(candDir) > len(prefix) && strings.EqualFold(candDir[:len(prefix)], prefix))
	}
	return strings.HasPrefix(candDir, prefix)
}

// readScriptBody reads a script of at most limit bytes. ReadRegularFileBounded
// refuses a link, a FIFO, a device and a file replaced while it is read, and
// never waits on a network share. The folder is resolved first: it refuses a
// linked folder too, and /tmp is a link on macOS. Neither a shebang nor an
// execute bit is needed, as the interpreter needs none.
func readScriptBody(path string, limit int) (string, bool) {
	dir, err := pathEvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", false
	}
	data, err := ReadRegularFileBounded(filepath.Join(dir, filepath.Base(path)), int64(limit))
	if err != nil || len(data) == 0 || bytes.IndexByte(data, 0) >= 0 {
		return "", false
	}
	// JSON would widen each byte of another encoding to three; one "?" for a
	// run of them never grows the text.
	return strings.ToValidUTF8(string(data), "?"), true
}

// EncodeScriptBodies is the header value of bodies: unpadded base64url of a
// compact JSON object. It reports false for no bodies and for bodies that
// DecodeScriptBodies would refuse.
func EncodeScriptBodies(bodies map[string]string) (string, bool) {
	if !validScriptBodies(bodies) {
		return "", false
	}
	var text bytes.Buffer
	encoder := json.NewEncoder(&text)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(bodies) != nil {
		return "", false
	}
	raw := bytes.TrimSuffix(text.Bytes(), []byte("\n"))
	if base64.RawURLEncoding.EncodedLen(len(raw)) > MaxScriptBodiesHeaderBytes {
		return "", false
	}
	return base64.RawURLEncoding.EncodeToString(raw), true
}

// DecodeScriptBodies reads a header value, nil for an empty, malformed or
// oversized one. The refusal is silent on purpose: the header only ever adds
// findings, so a bad one is the same as none.
func DecodeScriptBodies(header string) map[string]string {
	if header == "" || len(header) > MaxScriptBodiesHeaderBytes {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		return nil
	}
	var bodies map[string]string
	if json.Unmarshal(raw, &bodies) != nil || !validScriptBodies(bodies) {
		return nil
	}
	return bodies
}

func validScriptBodies(bodies map[string]string) bool {
	if len(bodies) == 0 || len(bodies) > MaxScriptBodyFiles {
		return false
	}
	total := 0
	for path, body := range bodies {
		if path == "" || len(path) > MaxWriteTargetPathBytes || strings.IndexByte(path, 0) >= 0 || !utf8.ValidString(path) ||
			len(body) > MaxScriptBodyBytes || strings.IndexByte(body, 0) >= 0 || !utf8.ValidString(body) {
			return false
		}
		total += len(body)
	}
	return total <= MaxScriptBodiesRawBytes
}
