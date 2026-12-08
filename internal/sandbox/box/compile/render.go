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
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
	profiles "github.com/defenseclaw/defenseclaw/internal/sandbox/profileid"
)

// LaunchPlan is the host-checked input used to render a Box start. The
// caller writes the two outputs into PrivateDir with owner-only permissions.
type LaunchPlan struct {
	Files       FilePlan
	Host        HostNetworkSnapshot
	IngressPort int
	Command     []string
	// InitialCommandOnly keeps the pinned harness outside nested exec grants.
	// Box implicitly executes [agent].command once; the workload cannot
	// launch another copy from a tool or another configuration source.
	InitialCommandOnly bool
	Env                map[string]string
	Model              *ModelRoute
	Ingress            *IngressBinding
}

// IngressBinding names the per-start hook credential without carrying its
// value. The caller puts the real bearer in the private Box secret session;
// the rendered route gives the agent only a destination-scoped placeholder.
type IngressBinding struct {
	SandboxID string
}

// ModelRoute contains only public routing facts. The key stays in the
// runtime's per-start credential plan and is fetched by Box's host helper.
type ModelRoute struct {
	ProfileID        string
	HelperExecutable string
	MainAPIPort      int
}

// ModelDestination is the one provider endpoint the Box model route can
// enforce. Admission compares this with the harness profile's endpoint set
// before a launch; a later profile expansion must fail closed here.
func ModelDestination(profileID string) (string, bool) {
	switch profileID {
	case profiles.AnthropicID:
		return "api.anthropic.com", true
	case profiles.OpenAIID:
		return "api.openai.com", true
	default:
		return "", false
	}
}

// Rendered is the pair of Box inputs and the filesystem preparation required
// before Box loads its native deny_write entries.
type Rendered struct {
	TOML            string
	Policy          string
	CreateProtected []string
	Warnings        []string
	// ManagedFiles are staged outside the agent's grants and mounted at their
	// system paths only in this Box process's private mount namespace.
	ManagedFiles []ManagedFile
}

type ManagedFile struct {
	Path string
	Data []byte
}

type tomlBox struct {
	Name         string                      `toml:"name"`
	BoxDir       string                      `toml:"box_dir"`
	Policy       string                      `toml:"policy"`
	Agent        tomlAgent                   `toml:"agent"`
	Telemetry    map[string]tomlFileSink     `toml:"telemetry"`
	Experimental *tomlExperimental           `toml:"experimental-features,omitempty"`
	SecretSource map[string]tomlSecretSource `toml:"secret-source,omitempty"`
	Egress       map[string]tomlEgress       `toml:"egress,omitempty"`
}

type tomlExperimental struct {
	SecretSources bool `toml:"secret-sources"`
}

type tomlSecretSource struct {
	Protocol string   `toml:"protocol"`
	Command  []string `toml:"command"`
	Reads    []string `toml:"reads"`
	Deny     []string `toml:"deny"`
}

type tomlEgress struct {
	Destinations []string         `toml:"destinations"`
	Secret       tomlEgressSecret `toml:"secret"`
}

type tomlEgressSecret struct {
	Ref       string `toml:"ref"`
	Env       string `toml:"env"`
	Placement string `toml:"placement,omitempty"`
	Header    string `toml:"header,omitempty"`
	Prefix    string `toml:"prefix,omitempty"`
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
	files, err := CompileFiles(eff, plan.Files)
	if err != nil {
		return Rendered{}, err
	}
	destination, keyName, placement, header := "", "", "", ""
	if plan.Model != nil {
		var supported bool
		destination, supported = ModelDestination(plan.Model.ProfileID)
		if !supported {
			return Rendered{}, ruleUnenforceable(eff, "credentials.profile."+plan.Model.ProfileID)
		}
		switch plan.Model.ProfileID {
		case profiles.AnthropicID:
			keyName, placement, header = "ANTHROPIC_API_KEY", "header", "x-api-key"
		case profiles.OpenAIID:
			keyName = "OPENAI_API_KEY"
		default:
			return Rendered{}, ruleUnenforceable(eff, "credentials.profile."+plan.Model.ProfileID)
		}
	}
	network, err := compileNetwork(eff, plan.IngressPort, plan.Host, destination)
	if err != nil {
		return Rendered{}, err
	}
	name := filepath.Base(filepath.Dir(plan.Files.BoxDir))
	if !validBoxName(name) || filepath.Base(plan.Files.BoxDir) != "view" ||
		filepath.Join(filepath.Dir(plan.Files.BoxDir), "private") != plan.Files.PrivateDir ||
		len(plan.Command) == 0 || !absoluteClean(plan.Command[0]) || pathHasSymlink(plan.Command[0]) ||
		(plan.InitialCommandOnly && !initialCommandIsolated(plan) ||
			!plan.InitialCommandOnly && !commandGranted(plan.Command[0], files.Native)) {
		return Rendered{}, ruleUnenforceable(eff, "box.launch")
	}
	for _, arg := range plan.Command {
		if strings.ContainsRune(arg, 0) || len(arg) > 16<<10 {
			return Rendered{}, ruleUnenforceable(eff, "box.command")
		}
	}
	env := map[string]string{"HOME": plan.Files.SandboxHome}
	if plan.Ingress != nil {
		if plan.Ingress.SandboxID != name || plan.Model == nil || plan.Model.MainAPIPort == plan.IngressPort {
			return Rendered{}, ruleUnenforceable(eff, "box.ingress_binding")
		}
		if _, supplied := plan.Env["DEFENSECLAW_SANDBOX_ID"]; supplied {
			return Rendered{}, ruleUnenforceable(eff, "box.ingress_binding")
		}
		if _, supplied := plan.Env["DEFENSECLAW_SANDBOX_TOKEN"]; supplied {
			return Rendered{}, ruleUnenforceable(eff, "box.ingress_binding")
		}
		env["DEFENSECLAW_SANDBOX_ID"] = plan.Ingress.SandboxID
	}
	for name, value := range plan.Env {
		if !allowedBoxEnv(name, value, plan.Files.SandboxHome) || strings.ContainsRune(value, 0) || len(value) > 16<<10 || name == "HOME" && value != plan.Files.SandboxHome {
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
		model := plan.Model
		program := model.HelperExecutable
		info, err := os.Lstat(program)
		if !absoluteClean(program) || pathHasSymlink(program) || err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 ||
			model.MainAPIPort < 1 || model.MainAPIPort > 65535 || pathsOverlap(program, plan.Files.PrivateDir) ||
			pathsOverlap(program, plan.Files.BoxDir) || pathsOverlap(program, plan.Files.Workspace) {
			return Rendered{}, ruleUnenforceable(eff, "credentials.helper")
		}
		for _, grants := range [][]string{files.Native.Read, files.Native.Write, files.Native.List, files.Native.Exec} {
			for _, grant := range grants {
				if pathContains(grant, program) {
					return Rendered{}, ruleUnenforceable(eff, "credentials.helper")
				}
			}
		}
		config.Experimental = &tomlExperimental{SecretSources: true}
		config.SecretSource = map[string]tomlSecretSource{"defenseclaw": {
			Protocol: "box.secret-source.v1",
			Command: []string{program, "sandbox", "secret", "--credential-file", filepath.Join(plan.Files.PrivateDir, "helper.cred"),
				"--id", name, "--port", strconv.Itoa(model.MainAPIPort), "--name", "{ref}"},
			Reads: []string{filepath.Join(plan.Files.PrivateDir, "helper.cred")},
			Deny:  []string{plan.Files.PrivateDir},
		}}
		config.Egress = map[string]tomlEgress{"model": {
			Destinations: []string{destination},
			Secret:       tomlEgressSecret{Ref: "defenseclaw://" + keyName, Env: keyName, Placement: placement, Header: header},
		}}
		if plan.Ingress != nil {
			config.Egress["ingress"] = tomlEgress{
				Destinations: []string{fmt.Sprintf("host.box.internal:%d", plan.IngressPort)},
				Secret: tomlEgressSecret{Ref: "defenseclaw://DEFENSECLAW_SANDBOX_TOKEN",
					Env: "DEFENSECLAW_SANDBOX_TOKEN", Placement: "header", Header: "Authorization", Prefix: "Bearer "},
			}
		}
		modelHost := strconv.Quote(destination)
		modelPort := `context.input.port == 443`
		modelWhen := `context.input.host == ` + modelHost + ` && ` + modelPort
		network.Policy += `@id("model_destination")
permit (principal, action == Box::Action::"net:connect", resource)
when { ` + modelWhen + ` };

@id("model_request")
permit (principal, action == Box::Action::"http:request", resource)
when { ` + modelWhen + ` };

`
	}
	encoded, err := toml.Marshal(config)
	if err != nil {
		return Rendered{}, fmt.Errorf("render Box configuration: %w", err)
	}
	return Rendered{
		TOML: string(encoded), Policy: strings.TrimRight(files.Policy+network.Policy, "\n") + "\n",
		CreateProtected: slices.Clone(files.CreateProtected),
		Warnings:        slices.Concat(slices.Clone(files.Warnings), network.Warnings),
	}, nil
}

func initialCommandIsolated(plan LaunchPlan) bool {
	if !plan.InitialCommandOnly || len(plan.Command) == 0 {
		return false
	}
	program := plan.Command[0]
	info, err := os.Lstat(program)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 || info.Mode().Perm()&0o022 != 0 ||
		pathsOverlap(program, plan.Files.Workspace) || pathsOverlap(program, plan.Files.SandboxHome) ||
		pathsOverlap(program, plan.Files.HookFailures) || pathsOverlap(program, plan.Files.BoxDir) ||
		pathsOverlap(program, plan.Files.PrivateDir) || slices.Contains(plan.Files.DeniedExecutables, program) {
		return false
	}
	for _, grant := range plan.Files.Executables {
		if pathContains(grant, program) {
			return false
		}
	}
	return true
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

func allowedBoxEnv(name, value, home string) bool {
	switch name {
	case "CLAUDE_CONFIG_DIR":
		return value == filepath.Join(home, ".claude")
	case "CODEX_HOME":
		return value == filepath.Join(home, ".codex")
	case "DISABLE_AUTOUPDATER", "DISABLE_UPDATES", "DISABLE_INSTALLATION_CHECKS",
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL",
		"CLAUDE_CODE_RESTRICT_PERSONAL_CONFIG":
		return value == "1"
	case "HOME", "PATH", "LANG", "TERM", "TMPDIR", "DEFENSECLAW_SANDBOX_ID", "ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "OTEL_TRACES_EXPORTER", "OTEL_LOGS_EXPORTER", "OTEL_METRICS_EXPORTER":
		return true
	}
	return false
}
