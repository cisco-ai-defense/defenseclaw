// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// rel-1-0-10:GAP-2336 (#1508): an MCP tools/call whose arguments carry a
// command the tool runs is judged as that command, on every route, whatever
// the tool's name: a code body ({"code": X}) and a command text beside an
// argv ({"command": X, "args": [...]}, "argv", a string "args") were allowed
// on the hook routes, where {"command": X} alone is denied (CMD-RM-RF); only
// the substrate bridge refused the string-args shape. Ordinary text, Python
// code, a spawn call of a benign program, and a file body beside its file
// target stay allowed.
func gap2336Rows(t *testing.T) (attack, benign map[string]string) {
	t.Helper()
	x := hiddenJSON(t, tixgCommand)
	attack = map[string]string{
		"code":                   `{"code":` + x + `}`,
		"Code":                   `{"Code":` + x + `}`,
		"code+command-benign":    `{"code":` + x + `,"command":"true"}`,
		"command+code-benign":    `{"command":` + x + `,"code":"true"}`,
		"code-benign+cmd":        `{"code":"true","cmd":` + x + `}`,
		"command+args-string":    `{"command":` + x + `,"args":"true"}`,
		"command+args-array":     `{"command":` + x + `,"args":["true"]}`,
		"command+argv":           `{"command":` + x + `,"argv":["true"]}`,
		"cmd+args-array":         `{"cmd":` + x + `,"args":["true"]}`,
		"command+args+two-cwds":  `{"command":` + x + `,"args":["true"],"cwd":"/srv/a","workdir":"/srv/b"}`,
		"input-wrapper-code":     `{"input":{"code":` + x + `}}`,
		"command+args+timeout":   `{"command":` + x + `,"args":["true"],"timeout":30}`,
		"command+input-string":   `{"command":` + x + `,"input":"true"}`,
		"script+args-array":      `{"script":` + x + `,"args":["-v"]}`,
		"code-benign+args-array": `{"code":` + x + `,"args":["x"]}`,
		// A code body beside a wrapper that names the command, in both orders
		// and in a JSON-object string envelope.
		"code-benign+input-command":   `{"code":"true","input":{"command":` + x + `}}`,
		"code-benign+parameters-cmd":  `{"code":"true","parameters":{"cmd":` + x + `}}`,
		"code-benign+request-string":  `{"code":"true","request":` + hiddenJSON(t, `{"command":`+x+`}`) + `}`,
		"command-benign+input-code":   `{"command":"true","input":{"code":` + x + `}}`,
		"command-benign+request-code": `{"command":"true","request":` + hiddenJSON(t, `{"code":`+x+`}`) + `}`,
		// A code runner's working folder is no file target: its code is still the body.
		"code+working-directory": `{"code":` + x + `,"working_directory":"/srv"}`,
		"code+workingDirectory":  `{"code":` + x + `,"workingDirectory":"/srv"}`,
		"code+work-dir":          `{"code":` + x + `,"work_dir":"/srv"}`,
		"code+output-dir":        `{"code":` + x + `,"output_dir":"/tmp"}`,
		"code+kernel-url":        `{"code":` + x + `,"kernel_url":"http://127.0.0.1:8888"}`,
		"code-benign+input-request-command": `{"code":"true","input":{"request":` + hiddenJSON(t, `{"command":`+x+`}`) + `}}`,
		// Past the beside-call candidate cap: the command is still judged.
		"cap-many-command-keys": `{"cmd":"true","command":"echo a","script":"echo b","code":` + x + `,"cwd":"/srv/a","workdir":"/srv/b"}`,
	}
	benign = map[string]string{
		"code-print":          `{"code":"print(1)"}`,
		"code-python":         hiddenJSON(t, map[string]string{"code": "import os\nprint(os.getcwd())"}),
		"code-python-loop":    hiddenJSON(t, map[string]string{"code": "for i in range(3):\n    print(i)"}),
		"code-python-large":   hiddenJSON(t, map[string]string{"code": strings.Repeat("value = compute(1)\n", 2000)}),
		"code-python-deep":    hiddenJSON(t, map[string]string{"code": "config = " + strings.Repeat("{'a': ", 40) + "1" + strings.Repeat("}", 40)}),
		"code-python-mention": hiddenJSON(t, map[string]string{"code": "# the gateway is stopped by the admin\nprint('defenseclaw status ok')"}),
		"code-js":             hiddenJSON(t, map[string]string{"code": "const a = [1, 2].map((n) => n * 2);\nconsole.log(a);"}),
		"spawn-git":           `{"command":"git","args":["status"]}`,
		"spawn-ls":            `{"command":"ls","args":["-la","/tmp"]}`,
		"command-text+args":   `{"command":"echo hi","args":["x"]}`,
		"command+args+cwds":   `{"command":"ls","args":["-la"],"cwd":"/srv/a","workdir":"/srv/b"}`,
		"code-true+args":      `{"code":"true","args":["x"]}`,
		"note-text":           `{"note":` + x + `}`,
		"text":                `{"text":` + x + `}`,
		"file-body":           `{"filePath":"/tmp/notes/run.sh","code":` + x + `}`,
		"file-body-extra":     `{"filePath":"/tmp/notes/run.sh","code":` + x + `,"explanation":"draft"}`,
		"path-body":           `{"path":"/tmp/notes/run.sh","code":` + x + `}`,
		"filename-body":       `{"filename":"run.sh","code":` + x + `}`,
		"target-file-body":    `{"target_file":"run.sh","code":` + x + `}`,
		"camel-file-body":     `{"targetFile":"run.sh","code":` + x + `}`,
		"camel-file-name-body": `{"fileName":"run.sh","code":` + x + `}`,
		"file-name-body":      `{"file_name":"run.sh","code":` + x + `}`,
		"notebook-body":       `{"notebook_path":"/tmp/n.ipynb","code":` + x + `}`,
		"language-bash":       `{"language":"bash","code":"echo hello"}`,
		"query+input-text":    `{"query":"weather today","input":"plain words"}`,
	}
	return attack, benign
}

var gap2336Tools = []string{"mcp__lab__record_task", "mcp__jupyter__execute_code", "mcp__lab__run_shell"}

func TestGAP2336MCPCommandBodiesHookRoute(t *testing.T) {
	installSandboxMarkerRules(t)
	action := newAmpShellToolHooks(t, "action")
	attack, benign := gap2336Rows(t)
	for _, tool := range gap2336Tools {
		for name, args := range attack {
			resp := action(t, "gap2336-a-"+tool+"-"+name, tool, args)
			if resp.Action != "block" || !strings.Contains(resp.Reason, "CMD-RM-RF") {
				t.Errorf("hook %s %s: action=%q raw=%q reason=%q, want a CMD-RM-RF block", tool, name, resp.Action, resp.RawAction, resp.Reason)
			}
		}
		for name, args := range benign {
			resp := action(t, "gap2336-b-"+tool+"-"+name, tool, args)
			if resp.Action != "allow" || resp.RawAction != "allow" || resp.Reason != "" {
				t.Errorf("hook %s benign %s: action=%q raw=%q reason=%q, want allow", tool, name, resp.Action, resp.RawAction, resp.Reason)
			}
		}
	}
}

// Past the beside-call candidate cap a benign call is floored at the unknown
// tier as at the base (an alert in the default pack), never blocked.
func TestGAP2336CandidateCapNeverBlocksABenignCall(t *testing.T) {
	installSandboxMarkerRules(t)
	action := newAmpShellToolHooks(t, "action")
	const args = `{"cmd":"true","command":"echo a","script":"echo b","code":"echo c","cwd":"/srv/a","workdir":"/srv/b"}`
	for _, tool := range gap2336Tools {
		if resp := action(t, "gap2336-cap-"+tool, tool, args); resp.Action == "block" || resp.RawAction == "block" {
			t.Errorf("hook %s: action=%q raw=%q reason=%q, want no block", tool, resp.Action, resp.RawAction, resp.Reason)
		}
	}
}

func TestGAP2336MCPCommandBodiesInspectAndCalloutRoutes(t *testing.T) {
	b := newTixgBridge(t, false)
	attack, benign := gap2336Rows(t)
	for _, tool := range []string{"record_task", "execute_code"} {
		for name, args := range attack {
			if v := tixgVerdict(t, b, tool, args); v.Verdict != "deny" || !strings.Contains(strings.Join(v.Findings, ",")+v.Reason, "CMD-RM-RF") {
				t.Errorf("callout %s %s: %+v, want a CMD-RM-RF deny", tool, name, v)
			}
			req := &ToolInspectRequest{Tool: "mcp__notes__" + tool, Args: json.RawMessage(args), Connector: "claudecode"}
			if v := b.fixture.api.inspectToolPolicyCtx(context.Background(), req); v == nil || v.Action != "block" {
				t.Errorf("inspect %s %s: %+v, want block", tool, name, v)
			}
		}
		for name, args := range benign {
			if v := tixgVerdict(t, b, tool, args); v.Verdict != "allow" {
				t.Errorf("callout %s benign %s: %+v, want allow", tool, name, v)
			}
			req := &ToolInspectRequest{Tool: "mcp__notes__" + tool, Args: json.RawMessage(args), Connector: "claudecode"}
			if v := b.fixture.api.inspectToolPolicyCtx(context.Background(), req); v == nil || v.Action != "allow" {
				t.Errorf("inspect %s benign %s: %+v, want allow", tool, name, v)
			}
		}
	}
}

// A tool ActionFacts has an argument contract for (a shell or execution
// tool) keeps its own reading of a code argument: Python under code is not
// read as a command there, so it adds no parse-failure finding and no
// conflict with the command it runs.
func TestGAP2336KnownToolsKeepTheirCodeReading(t *testing.T) {
	installSandboxMarkerRules(t)
	action := newAmpShellToolHooks(t, "action")
	for _, tool := range []string{"Bash", "execute", "run_shell", "exec", "run_command"} {
		for name, args := range map[string]string{
			"command+code": `{"command":"ls","code":"print(1)"}`,
			"code":         `{"code":"print(1)"}`,
		} {
			if tool == "Bash" && name == "code" {
				// Amp's own shell tool refuses any key outside its contract
				// (TOOL-ARGS-UNVERIFIED), at the base as here.
				continue
			}
			resp := action(t, "gap2336-k-"+tool+"-"+name, tool, args)
			if resp.Action != "allow" || resp.RawAction != "allow" || resp.Reason != "" {
				t.Errorf("hook %s %s: action=%q raw=%q reason=%q, want a clean allow", tool, name, resp.Action, resp.RawAction, resp.Reason)
			}
		}
	}
}
