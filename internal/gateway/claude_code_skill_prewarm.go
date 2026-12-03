// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/claudecodepath"
)

// prewarmClaudeCodeHomeSkillWalk starts the nested .claude/skills walk of
// this account's home folder when Claude Code is a configured connector. A
// session started in the home folder then gets its whole first watch list:
// the walk of a home folder outlives a hook's wait, and without it the first
// SessionStart answer lists only what that wait found until a later
// CwdChanged or FileChanged answer (GAP-2099). Not on a managed gateway,
// whose callers' homes are not the service account's.
func (s *Sidecar) prewarmClaudeCodeHomeSkillWalk() {
	cfg := s.currentConfig()
	if cfg == nil || cfg.StandaloneEnterprise() || ManagedEnterpriseActive() {
		return
	}
	if !slices.ContainsFunc(cfg.ActiveConnectors(), func(name string) bool {
		return strings.EqualFold(strings.TrimSpace(name), "claudecode")
	}) {
		return
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return
	}
	prewarmHookProjectSkillDirs(home)
}

// prewarmHookProjectSkillDirs starts the walk; tests replace it.
var prewarmHookProjectSkillDirs = claudecodepath.PrewarmHookProjectSkillDirs
