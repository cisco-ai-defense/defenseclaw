// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package enterpriseunix

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/enterprisepolicy"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
	launchdstandalone "github.com/defenseclaw/defenseclaw/packaging/launchd-standalone"
	systemdunits "github.com/defenseclaw/defenseclaw/packaging/systemd"
	policyassets "github.com/defenseclaw/defenseclaw/policies"
)

// Drop-in names the lifecycle owns. Administrators may add their own
// drop-ins with other names; the lifecycle never touches those.
const (
	dropinCredentials = "60-defenseclaw-credentials.conf"
	dropinNetwork     = "70-defenseclaw-network.conf"
	dropinPaths       = "50-defenseclaw-paths.conf"
	dropinAgents      = "40-defenseclaw-agent-prefixes.conf"
	// dropinTetragon carries enterprise.tetragon to the sensor helper.
	dropinTetragon = "30-defenseclaw-tetragon.conf"
	// dropinEmergencyStop turns the sensor helper's Emergency Stop kernel
	// layer off (emergency_stop.layers.kernel: off).
	dropinEmergencyStop = "35-defenseclaw-emergency-stop.conf"
)

// renderInputs are the host-specific values rendering needs.
type renderInputs struct {
	Account            Account
	Channel            string
	Version            string
	InstalledAt        string
	Config             *validatedConfig
	ShirudoStatus      bool
	EmergencyStopInbox bool
	Secrets            []string // credential names present in the secrets dir
	LoadCredential     bool
	// MachinePolicy are the connectors the descriptor records as protected
	// by vendor machine policy.
	MachinePolicy         []string
	PolicyViewDigests     map[string]string
	PolicyViewUserSources map[string]map[string]string
}

// renderFiles returns every non-binary file the deployment consists of.
func (e *Env) renderFiles(in renderInputs) ([]desiredFile, error) {
	var files []desiredFile
	add := func(path string, data []byte, mode os.FileMode, owner fileOwner, kind string) {
		files = append(files, desiredFile{Path: path, Data: data, SHA: sha256Bytes(data), Mode: mode, Owner: owner, Kind: kind})
	}
	root := rootOwner()

	descriptor, err := e.renderDescriptor(in)
	if err != nil {
		return nil, err
	}
	add(e.Layout.DescriptorPath, descriptor, 0o644, root, "descriptor")

	// The vendor default policies and rule packs, read-only for every
	// service; the gateway fails to start without a rule pack.
	vendorPolicies, err := policyassets.Files()
	if err != nil {
		return nil, fmt.Errorf("embedded vendor policies: %w", err)
	}
	for _, policy := range vendorPolicies {
		add(filepath.Join(e.Layout.VendorPolicyDir, filepath.FromSlash(policy.Path)), policy.Data, 0o644, root, "vendor-policy")
	}
	// The managed OpenCode plugin, readable by every user. OpenCode's
	// managed config names it once it is installed (machine policy route).
	add(enterprisepolicy.OpenCodeManagedPluginPath(e.Layout), enterprisepolicy.OpenCodeManagedPlugin(), 0o644, root, "opencode-plugin")

	switch e.GOOS {
	case "linux":
		if in.Channel != ChannelPackage {
			for _, unit := range e.Services.Units() {
				if (unit.Name == unitShirudoStatus || unit.Name == unitShirudoTimer) && !in.ShirudoStatus {
					continue
				}
				if isOptionalEmergencyStopUnit(unit.Name) && !in.EmergencyStopInbox {
					continue
				}
				data, err := systemdunits.ReadFile(unit.Name)
				if err != nil {
					return nil, fmt.Errorf("embedded unit %s: %w", unit.Name, err)
				}
				add(e.Services.DefinitionPath(unit, in.Channel), data, 0o644, root, "unit")
			}
			tmpfiles, err := systemdunits.ReadFile(systemdunits.TmpfilesName)
			if err != nil {
				return nil, err
			}
			add(tmpfilesInstallPath(in.Channel), tmpfiles, 0o644, root, "tmpfiles")
			sysusers, err := systemdunits.ReadFile(systemdunits.SysusersName)
			if err != nil {
				return nil, err
			}
			add(sysusersInstallPath(in.Channel), sysusers, 0o644, root, "sysusers")
		}
		if in.Channel == ChannelPackage && in.ShirudoStatus {
			for _, name := range []string{unitShirudoStatus, unitShirudoTimer} {
				unit := Unit{Name: name}
				data, err := systemdunits.ReadFile(name)
				if err != nil {
					return nil, fmt.Errorf("embedded unit %s: %w", name, err)
				}
				add(e.Services.DefinitionPath(unit, in.Channel), data, 0o644, root, "unit")
			}
		}
		if in.Channel == ChannelPackage && in.EmergencyStopInbox {
			for _, name := range []string{unitEmergencyStopPath, unitEmergencyStopService} {
				unit := Unit{Name: name}
				data, err := systemdunits.ReadFile(name)
				if err != nil {
					return nil, fmt.Errorf("embedded unit %s: %w", name, err)
				}
				add(e.Services.DefinitionPath(unit, in.Channel), data, 0o644, root, "unit")
			}
		}
		for _, dropin := range e.renderDropins(in) {
			add(dropin.Path, dropin.Data, 0o644, root, "dropin")
		}
	case "darwin":
		for _, unit := range e.Services.Units() {
			if isOptionalEmergencyStopUnit(unit.Name) && !in.EmergencyStopInbox {
				continue
			}
			data, err := launchdstandalone.ReadPlist(unit.Name)
			if err != nil {
				return nil, fmt.Errorf("embedded plist %s: %w", unit.Name, err)
			}
			if unit.Name == labelGateway {
				data, err = injectPlistEnvironment(data, proxyEnvironment(in.Config))
				if err != nil {
					return nil, err
				}
			}
			if unit.Name == labelGuardian || unit.Name == labelEnumerator {
				data, err = injectPlistEnvironment(data, agentPrefixEnvironment(in.Config))
				if err != nil {
					return nil, err
				}
			}
			add(e.Services.DefinitionPath(unit, in.Channel), data, 0o644, root, "plist")
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, nil
}

type renderedDropin struct {
	Path string
	Data []byte
}

// renderDropins renders the host-specific systemd drop-ins.
func (e *Env) renderDropins(in renderInputs) []renderedDropin {
	var out []renderedDropin
	dropinPath := func(unit, name string) string {
		return filepath.Join("/etc/systemd/system", unit+".d", name)
	}
	if in.LoadCredential && len(in.Secrets) > 0 {
		var b strings.Builder
		b.WriteString("# Written by the DefenseClaw enterprise lifecycle. Do not edit.\n[Service]\n")
		for _, name := range in.Secrets {
			if !managed.GatewayReadsCredential(name) {
				continue // root reads it from the secrets folder
			}
			fmt.Fprintf(&b, "LoadCredential=%s:%s\n", name, filepath.Join(e.Layout.SecretsDir, name))
		}
		fmt.Fprintf(&b, "InaccessiblePaths=-%s\n", e.Layout.SecretsDir)
		out = append(out, renderedDropin{Path: dropinPath(unitGateway, dropinCredentials), Data: []byte(b.String())})
	}
	if env := proxyEnvironment(in.Config); len(env) > 0 {
		var b strings.Builder
		b.WriteString("# Written by the DefenseClaw enterprise lifecycle. Do not edit.\n[Service]\n")
		for _, key := range sortedKeys(env) {
			fmt.Fprintf(&b, "Environment=%s\n", systemdQuote(key+"="+env[key]))
		}
		out = append(out, renderedDropin{Path: dropinPath(unitGateway, dropinNetwork), Data: []byte(b.String())})
	}
	if env := agentPrefixEnvironment(in.Config); len(env) > 0 {
		var b strings.Builder
		b.WriteString("# Written by the DefenseClaw enterprise lifecycle. Do not edit.\n# Administrator install prefixes where agent CLIs are discovered.\n[Service]\n")
		for _, key := range sortedKeys(env) {
			fmt.Fprintf(&b, "Environment=%s\n", systemdQuote(key+"="+env[key]))
		}
		data := []byte(b.String())
		// The sensor helper resolves the same installs to anchor its kernel
		// controls (an agent under an administrator prefix is otherwise
		// observe-only there).
		for _, unit := range []string{unitGuardian, unitGuardianOneshot, unitEnumerator, unitSensorHelper} {
			out = append(out, renderedDropin{Path: dropinPath(unit, dropinAgents), Data: data})
		}
	}
	paths := e.guardianWritablePaths(in.Config)
	if len(paths) > 0 {
		var b strings.Builder
		b.WriteString("# Written by the DefenseClaw enterprise lifecycle. Do not edit.\n# Enrollment home roots and enabled vendor machine-policy directories.\n[Service]\n")
		for _, path := range paths {
			fmt.Fprintf(&b, "ReadWritePaths=-%s\n", systemdQuote(path))
		}
		data := []byte(b.String())
		out = append(out,
			renderedDropin{Path: dropinPath(unitGuardian, dropinPaths), Data: data},
			renderedDropin{Path: dropinPath(unitGuardianOneshot, dropinPaths), Data: data},
		)
	}
	// enterprise.tetragon reaches the sensor helper only through this
	// drop-in; the helper never reads config.yaml. None is rendered while the
	// helper's defaults (consume) already say the same (tetragonIntent.dropin).
	if in.Config != nil {
		if data := in.Config.Tetragon.dropin(); data != nil {
			out = append(out, renderedDropin{Path: dropinPath(unitSensorHelper, dropinTetragon), Data: data})
		}
	}
	// emergency_stop.layers.kernel reaches the helper the same way. Only off
	// renders a drop-in (the helper's default is on); turning the layer back
	// on removes it, and the restarted helper loads the store again.
	if data := emergencyStopKernelDropin(in.Config); data != nil {
		out = append(out, renderedDropin{Path: dropinPath(unitSensorHelper, dropinEmergencyStop), Data: data})
	}
	return out
}

// emergencyStopKernelDropin renders 35-defenseclaw-emergency-stop.conf when
// emergency_stop.layers.kernel is off, else nil. The helper then loads no
// emergency policy and retires one an earlier run loaded.
func emergencyStopKernelDropin(cfg *validatedConfig) []byte {
	if cfg == nil || cfg.Loaded == nil || cfg.Loaded.EmergencyStop.EffectiveKernelLayer() != config.EmergencyStopLayerOff {
		return nil
	}
	var b strings.Builder
	b.WriteString("# Written by the DefenseClaw enterprise lifecycle. Do not edit.\n# emergency_stop.layers.kernel: off\n[Service]\n")
	fmt.Fprintf(&b, "Environment=%s\n", systemdQuote(kernelpolicy.EnvEmergencyStopKernelLayer+"="+config.EmergencyStopLayerOff))
	return []byte(b.String())
}

// guardianWritablePaths are the extra paths the guardian sandbox must allow.
func (e *Env) guardianWritablePaths(cfg *validatedConfig) []string {
	if cfg == nil {
		return nil
	}
	set := map[string]bool{}
	for _, root := range cfg.HomeRoots {
		set[filepath.Clean(root)] = true
	}
	for _, connector := range cfg.machinePolicyEnabled(e.GOOS) {
		dirs := machinePolicyDirs(e.GOOS, connector)
		if len(dirs) > 0 {
			set[dirs[0]] = true
		}
	}
	return sortedKeys(set)
}

// agentPrefixEnvironment passes enrollment.agent_prefixes to the agent
// discovery in the enumerator and guardian, and on Linux to the sensor
// helper's kernel-control anchors.
func agentPrefixEnvironment(cfg *validatedConfig) map[string]string {
	env := map[string]string{}
	if cfg != nil && len(cfg.AgentPrefixes) > 0 {
		env[enterprisehooks.TrustedBinPrefixesEnv] = strings.Join(cfg.AgentPrefixes, ":")
	}
	return env
}

func proxyEnvironment(cfg *validatedConfig) map[string]string {
	env := map[string]string{}
	if cfg == nil {
		return env
	}
	if cfg.HTTPSProxy != "" {
		env["HTTPS_PROXY"] = cfg.HTTPSProxy
		env["https_proxy"] = cfg.HTTPSProxy
	}
	if cfg.NoProxy != "" {
		env["NO_PROXY"] = cfg.NoProxy
		env["no_proxy"] = cfg.NoProxy
	}
	return env
}

func (e *Env) renderDescriptor(in renderInputs) ([]byte, error) {
	digests := in.PolicyViewDigests
	userSources := in.PolicyViewUserSources
	if digests == nil {
		// An unchanged plan keeps the last committed pins. A publish updates
		// them only after the vendor policy is actually on disk.
		path := e.P(e.Layout.DescriptorPath)
		if e.Trust(path, TrustAdminFile) == nil {
			if data, err := readBounded(path, 64<<10); err == nil {
				if previous, err := managed.ParseRuntimeDescriptor(data); err == nil {
					digests = previous.PolicyViewDigests
					userSources = previous.PolicyViewUserSources
				}
			}
		}
	}
	d := &managed.RuntimeDescriptor{
		SchemaVersion:           managed.RuntimeDescriptorSchemaVersion,
		Profile:                 managed.ProfileStandalone,
		ProductVersion:          in.Version,
		ServiceUser:             in.Account.Name,
		ServiceUID:              in.Account.UID,
		ServiceGID:              in.Account.GID,
		APIAddr:                 e.Layout.APIAddr,
		HookSocket:              e.Layout.HookSocketPath,
		MachinePolicyConnectors: append([]string{}, in.MachinePolicy...),
		PolicyViewDigests:       make(map[string]string),
		PolicyViewUserSources:   make(map[string]map[string]string),
		DisableSelfUpdate:       true,
		InstalledAt:             in.InstalledAt,
	}
	sort.Strings(d.MachinePolicyConnectors)
	for _, name := range d.MachinePolicyConnectors {
		if digest := digests[name]; digest != "" {
			d.PolicyViewDigests[name] = digest
		}
		if len(userSources[name]) != 0 {
			d.PolicyViewUserSources[name] = userSources[name]
		}
	}
	if in.Config != nil {
		d.DisableSelfUpdate = in.Config.SelfUpdateDisabled
		d.OpenHookConnectors = openHookConnectors(in.Config, d.MachinePolicyConnectors)
		d.CodeASTScriptBodiesDisabled = in.Config.Loaded != nil &&
			in.Config.Loaded.EffectiveCodeASTMode("") == config.CascadeLaneOff
	}
	return managed.MarshalRuntimeDescriptor(d)
}

// openHookConnectors is each configured, machine-policy or per-connector
// guardrail entry whose hook fail mode the administrator's config resolves
// open (config.Config.EffectiveHookFailModeForConnector), sorted; nil when
// none is. The `--enterprise-managed` hook runtime reads it from the
// descriptor. A connector the administrator set open under
// guardrail.connectors counts even when it is not in the enrolled list (a
// per-user registered Hermes, GAP-0362): its explicit open wins.
func openHookConnectors(cfg *validatedConfig, machinePolicy []string) []string {
	if cfg == nil || cfg.Loaded == nil {
		return nil
	}
	names := append(append([]string{}, cfg.Connectors...), machinePolicy...)
	for name := range cfg.Loaded.Guardrail.Connectors {
		names = append(names, name)
	}
	set := map[string]bool{}
	for _, name := range names {
		name = strings.ToLower(strings.TrimSpace(name))
		if name != "" && cfg.Loaded.EffectiveHookFailModeForConnector(name) == "open" {
			set[name] = true
		}
	}
	if len(set) == 0 {
		return nil
	}
	return sortedKeys(set)
}

// injectPlistEnvironment adds variables to a plist's EnvironmentVariables
// dictionary. The embedded plists are fixed documents, so a textual
// insertion after the dictionary's opening tag is exact; the result is
// checked to still be well-formed XML.
func injectPlistEnvironment(data []byte, env map[string]string) ([]byte, error) {
	if len(env) == 0 {
		return data, nil
	}
	marker := []byte("<key>EnvironmentVariables</key>")
	index := bytes.Index(data, marker)
	if index < 0 {
		return nil, fmt.Errorf("plist has no EnvironmentVariables dictionary")
	}
	open := bytes.Index(data[index:], []byte("<dict>"))
	if open < 0 {
		return nil, fmt.Errorf("plist EnvironmentVariables is not a dictionary")
	}
	insertAt := index + open + len("<dict>")
	var b bytes.Buffer
	for _, key := range sortedKeys(env) {
		b.WriteString("\n\t\t<key>")
		_ = xml.EscapeText(&b, []byte(key))
		b.WriteString("</key>\n\t\t<string>")
		_ = xml.EscapeText(&b, []byte(env[key]))
		b.WriteString("</string>")
	}
	out := append(append(append([]byte{}, data[:insertAt]...), b.Bytes()...), data[insertAt:]...)
	decoder := xml.NewDecoder(bytes.NewReader(out))
	decoder.Strict = true
	for {
		if _, err := decoder.Token(); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("rendered plist is not well-formed: %w", err)
		}
	}
	return out, nil
}

// systemdQuote quotes a value for a systemd directive when it contains
// whitespace, quotes or specifiers.
func systemdQuote(value string) string {
	if !strings.ContainsAny(value, " \t\"'\\%") {
		return value
	}
	replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`)
	return `"` + replacer.Replace(value) + `"`
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
