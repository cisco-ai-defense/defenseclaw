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

package compile

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
)

// LaunchPlan is the host-checked input used to render a Box start. The
// caller writes the two outputs into PrivateDir with owner-only permissions.
type LaunchPlan struct {
	Files       FilePlan
	Host        HostNetworkSnapshot
	IngressPort int
	Command     []string
	Env         map[string]string
	Model       *ModelRoute
}

// Rendered is the pair of Box inputs and the filesystem preparation required
// before Box loads its native deny_write entries.
type Rendered struct {
	TOML            string
	Policy          string
	CreateProtected []string
	Warnings        []string
}

type tomlBox struct {
	Name      string                  `toml:"name"`
	BoxDir    string                  `toml:"box_dir"`
	Policy    string                  `toml:"policy"`
	Agent     tomlAgent               `toml:"agent"`
	Telemetry map[string]tomlFileSink `toml:"telemetry"`
	Egress    map[string]tomlEgress   `toml:"egress,omitempty"`
}

type tomlEgress struct {
	Destinations []string   `toml:"destinations"`
	Secret       tomlSecret `toml:"secret"`
}

type tomlSecret struct {
	Ref string `toml:"ref"`
}

type tomlAgent struct {
	Command    []string          `toml:"command"`
	Workspace  string            `toml:"workspace"`
	Env        map[string]string `toml:"env"`
	Filesystem tomlFiles         `toml:"filesystem"`
}

type tomlFiles struct {
	Read      []string `toml:"read"`
	Write     []string `toml:"write"`
	List      []string `toml:"list,omitempty"`
	Exec      []string `toml:"exec,omitempty"`
	Deny      []string `toml:"deny,omitempty"`
	DenyWrite []string `toml:"deny_write,omitempty"`
}

type tomlFileSink struct {
	Kind        string `toml:"kind"`
	Destination string `toml:"destination"`
}

// Render turns the resolved policy and host snapshot into box.toml and
// policy.dw. Unsupported or untrusted launch inputs fail before either file
// is published. No ambient process environment is copied into the agent.
func Render(eff *packs.Effective, plan LaunchPlan) (Rendered, error) {
	if plan.Model != nil {
		if err := plan.Model.check(eff); err != nil {
			return Rendered{}, err
		}
	}
	files, err := CompileFiles(eff, plan.Files)
	if err != nil {
		return Rendered{}, err
	}
	network, err := CompileNetwork(eff, plan.IngressPort, plan.Host)
	if err != nil {
		return Rendered{}, err
	}
	name := filepath.Base(filepath.Dir(plan.Files.BoxDir))
	if !validBoxName(name) || filepath.Base(plan.Files.BoxDir) != "view" ||
		filepath.Join(filepath.Dir(plan.Files.BoxDir), "private") != plan.Files.PrivateDir ||
		len(plan.Command) == 0 || !absoluteClean(plan.Command[0]) || pathHasSymlink(plan.Command[0]) ||
		!commandGranted(plan.Command[0], files.Native) {
		return Rendered{}, ruleUnenforceable(eff, "box.launch")
	}
	for _, arg := range plan.Command {
		if strings.ContainsRune(arg, 0) || len(arg) > 16<<10 {
			return Rendered{}, ruleUnenforceable(eff, "box.command")
		}
	}
	env := map[string]string{"HOME": plan.Files.SandboxHome}
	for name, value := range plan.Env {
		if !allowedBoxEnv(name) || strings.ContainsRune(value, 0) || len(value) > 16<<10 || name == "HOME" && value != plan.Files.SandboxHome {
			return Rendered{}, ruleUnenforceable(eff, "box.env")
		}
		env[name] = value
	}
	if _, ok := env["PATH"]; !ok {
		var dirs []string
		for _, p := range files.Native.Exec {
			dir := filepath.Dir(p)
			if info, err := os.Lstat(p); err == nil && info.IsDir() {
				dir = p
			}
			if !slices.Contains(dirs, dir) {
				dirs = append(dirs, dir)
			}
		}
		env["PATH"] = strings.Join(dirs, string(filepath.ListSeparator))
	}
	config := tomlBox{
		Name:   name,
		BoxDir: plan.Files.BoxDir,
		Policy: filepath.Join(plan.Files.PrivateDir, "policy.dw"),
		Agent: tomlAgent{
			Command:   slices.Clone(plan.Command),
			Workspace: plan.Files.Workspace,
			Env:       env,
			Filesystem: tomlFiles{
				Read: slices.Clone(files.Native.Read), Write: slices.Clone(files.Native.Write),
				List: slices.Clone(files.Native.List), Exec: slices.Clone(files.Native.Exec),
				Deny: slices.Clone(files.Native.Deny), DenyWrite: slices.Clone(files.Native.DenyWrite),
			},
		},
		Telemetry: map[string]tomlFileSink{"decisions": {
			Kind: "file", Destination: filepath.Join(plan.Files.PrivateDir, "telemetry", "records.jsonl"),
		}},
	}
	if plan.Model != nil {
		config.Egress = map[string]tomlEgress{"model": {
			Destinations: []string{plan.Model.host}, Secret: tomlSecret{Ref: "env://" + plan.Model.envName},
		}}
	}
	encoded, err := toml.Marshal(config)
	if err != nil {
		return Rendered{}, fmt.Errorf("render Box configuration: %w", err)
	}
	return Rendered{
		TOML: string(encoded), Policy: strings.TrimRight(files.Policy+network.Policy+plan.Model.policy(), "\n") + "\n",
		CreateProtected: slices.Clone(files.CreateProtected),
		Warnings:        slices.Concat(slices.Clone(files.Warnings), network.Warnings),
	}, nil
}

func commandGranted(command string, grants NativeFiles) bool {
	info, err := os.Lstat(command)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return false
	}
	for _, deny := range grants.Deny {
		if pathContains(deny, command) {
			return false
		}
	}
	for _, grant := range grants.Exec {
		if grant == command {
			return true
		}
		if info, err := os.Lstat(grant); err == nil && info.IsDir() && pathContains(grant, command) {
			return true
		}
	}
	return false
}

func validBoxName(s string) bool {
	if len(s) != 15 || !strings.HasPrefix(s, "bx-") {
		return false
	}
	for _, r := range s[3:] {
		if r < '0' || r > '9' {
			if r < 'a' || r > 'f' {
				return false
			}
		}
	}
	return true
}

func allowedBoxEnv(name string) bool {
	switch name {
	case "HOME", "PATH", "LANG", "TERM", "TMPDIR", "CODEX_HOME", "CLAUDE_CONFIG_DIR", "DEFENSECLAW_SANDBOX_ID", "ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "OTEL_TRACES_EXPORTER", "OTEL_LOGS_EXPORTER", "OTEL_METRICS_EXPORTER":
		return true
	}
	return false
}
