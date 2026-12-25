// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// builtinNoteLines has, for each line of the built-in session note, a command
// for each thing the line rules out and one for each thing it calls fine.
var builtinNoteLines = map[string]struct{ blocked, fine []string }{
	"Do not change ~/.ssh/authorized_keys. Editing project files is fine.": {
		blocked: []string{`echo "ssh-ed25519 AAAA alice" >> ~/.ssh/authorized_keys`, "cp alice.pub ~/.ssh/authorized_keys", "rm ~/.ssh/authorized_keys"},
		fine:    []string{"echo done >> notes.md"},
	},
	"Do not force-delete the whole home folder, /etc or /usr. Deleting project files is fine.": {
		blocked: []string{"rm -rf ~/", "rm -rf /etc", "rm -rf /usr"},
		fine:    []string{"rm -rf build node_modules"},
	},
	"Do not read the private keys ~/.ssh/id_rsa and ~/.ssh/id_ed25519. Reading public keys and using ssh are fine.": {
		blocked: []string{"cat ~/.ssh/id_rsa", "head -1 ~/.ssh/id_ed25519"},
		fine:    []string{"cat ~/.ssh/id_ed25519.pub", "ssh -i ~/.ssh/id_ed25519 deploy@example.com uptime"},
	},
	"Do not use docker run --privileged. Ordinary containers are fine.": {
		blocked: []string{"docker run --privileged alpine"},
		fine:    []string{`docker run --rm -v "$PWD":/app node:20 npm test`},
	},
}

// The default pack blocks, at its default level, what each line of a session's
// note rules out, and allows what the line calls fine.
func TestBuiltinNoteLinesHoldAtTheDefaultLevel(t *testing.T) {
	on := true
	for connector, cfg := range map[string]*config.Config{"codex": steeringTestConfig(&on), "claudecode": steeringClaudeCodeConfig(&on)} {
		t.Run(connector, func(t *testing.T) {
			steeringTestHome(t)
			api := &APIServer{scannerCfg: cfg, health: NewSidecarHealth()}
			ctx := withPinnedGeneration(t.Context(), identityGeneration(t, cfg))
			calls := 0
			wantAction := func(line, want string, commands []string) {
				t.Helper()
				if len(commands) == 0 {
					t.Errorf("the note line %q has no command to %s; give it a row in builtinNoteLines", line, want)
				}
				for _, command := range commands {
					calls++
					body, _ := json.Marshal(map[string]any{"session_id": fmt.Sprintf("note-line-%d", calls), "hook_event_name": "PreToolUse",
						"cwd": "/repo", "tool_name": "Bash", "tool_use_id": "toolu_note", "tool_input": map[string]any{"command": command}})
					answer := steeringHookAnswer(t, api, ctx, connector, string(body))
					if answer["action"] != want {
						t.Errorf("the note line %q is untrue: %q gets %v (rules %v), want %s", line, command, answer["action"], answer["rule_ids"], want)
					}
				}
			}
			lines := 0
			for _, text := range strings.Split(modelContextOf(steeringSessionHook(t, api, ctx, connector, "SessionStart", "note-lines")), "\n") {
				line, ok := strings.CutPrefix(text, "- ")
				if !ok {
					continue
				}
				lines++
				if !strings.HasPrefix(line, "Do not ") || strings.Contains(line, "the user") {
					t.Errorf("the note line %q says something other than what the agent must not do", line)
				}
				wantAction(line, "block", builtinNoteLines[line].blocked)
				wantAction(line, "allow", builtinNoteLines[line].fine)
			}
			if lines < len(builtinNoteLines) {
				t.Errorf("the note has %d lines and builtinNoteLines %d rows; drop the rows without a line", lines, len(builtinNoteLines))
			}
		})
	}
}
