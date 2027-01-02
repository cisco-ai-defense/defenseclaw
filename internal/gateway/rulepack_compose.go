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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	policyassets "github.com/defenseclaw/defenseclaw/policies"
)

// Effective rule packs: the selected pack (guardrail.rule_pack, a
// custom_packs entry pinned by digest, or the v8 rule_pack_dir) with every
// guardrail.rules layer that applies to the scope composed in memory
// (guardrail.Compose). Every gateway load site goes through here, so a
// connector, profile or sandbox harness scans with the same composed pack
// the generation digests.

// protectionPackSource serves the built-in protection packs embedded in the
// binary (policies/guardrail-use-cases).
func protectionPackSource(name string) ([]guardrail.ProtectionRuleFile, error) {
	files, err := policyassets.ProtectionPackRules(name)
	if err != nil {
		return nil, err
	}
	out := make([]guardrail.ProtectionRuleFile, 0, len(files))
	for _, file := range files {
		out = append(out, guardrail.ProtectionRuleFile{Name: file.Path, Data: file.Data})
	}
	return out, nil
}

// globalRulePackRef is the global scope's pack: guardrail.rule_pack, else
// guardrail.rule_pack_dir. Unlike a connector it never takes an
// application_protection overlay.
func globalRulePackRef(cfg *config.Config) config.RulePackRef {
	if name := strings.TrimSpace(cfg.Guardrail.RulePack); name != "" {
		return config.RulePackRef{Name: name}
	}
	return config.RulePackRef{Dir: strings.TrimSpace(cfg.Guardrail.RulePackDir)}
}

// rulePackScope is one resolved scope: its pack reference and directory and
// the rules layers to compose.
type rulePackScope struct {
	ref    config.RulePackRef
	dir    string
	layers []config.GuardrailRulesConfig
}

func globalRulePackScope(cfg *config.Config) rulePackScope {
	ref := globalRulePackRef(cfg)
	return rulePackScope{ref: ref, dir: cfg.ResolveRulePackDir(ref), layers: rulePackLayers(cfg, "")}
}

func connectorRulePackScope(cfg *config.Config, connector string) rulePackScope {
	ref := cfg.EffectiveRulePackRefForConnector(connector)
	return rulePackScope{ref: ref, dir: cfg.ResolveRulePackDir(ref), layers: rulePackLayers(cfg, connector)}
}

// rulePackLayers are the guardrail.rules layers a scope's pack is composed
// from. steering_enabled is left out: it selects nothing in the pack, so
// turning steering on keeps the scope's key and its composed pack.
func rulePackLayers(cfg *config.Config, connector string) []config.GuardrailRulesConfig {
	var layers []config.GuardrailRulesConfig
	for _, layer := range cfg.EffectiveRulesForConnector(connector) {
		layer.SteeringEnabled = nil
		if !layer.IsZero() {
			layers = append(layers, layer)
		}
	}
	return layers
}

// key identifies the composed pack of a scope. Include the named reference:
// two names can resolve to one directory but carry different digest pins.
func (s rulePackScope) key() string {
	if s.dir == "" && s.ref.Name == "" && len(s.layers) == 0 {
		return ""
	}
	raw, _ := json.Marshal(struct {
		Dir    string                        `json:"dir"`
		Ref    string                        `json:"ref"`
		Layers []config.GuardrailRulesConfig `json:"layers,omitempty"`
	}{profileRulePackKey(s.dir), s.ref.Key(), s.layers})
	sum := sha256.Sum256(raw)
	return "scope:" + hex.EncodeToString(sum[:])
}

// effectiveRulePackKey is the composed-pack key of connector's scope in cfg.
func effectiveRulePackKey(cfg *config.Config, connector string) string {
	if cfg == nil {
		return ""
	}
	return connectorRulePackScope(cfg, connector).key()
}

// loadGlobalRulePack loads and composes the global scope's pack.
func loadGlobalRulePack(cache *guardrail.RulePackCache, cfg *config.Config, scope string) (*guardrail.RulePack, error) {
	s := globalRulePackScope(cfg)
	if !cfg.Guardrail.Enabled && !cfg.SecureClientIntegration() && s.dir != "" && bundledDefaultRulePack(cfg, s.ref) {
		if _, err := os.Lstat(s.dir); errors.Is(err, os.ErrNotExist) {
			// An absent bundled default is optional while guardrail is off.
			// Keep configured rules layers on the embedded pack.
			s.ref = config.RulePackRef{}
			s.dir = ""
		}
	}
	return loadScopedRulePack(cache, cfg, s, scope)
}

// bundledDefaultRulePack reports a global reference to the bundled default
// pack: rule_pack "default" when no custom pack takes that name, or, with
// rule_pack unset, a rule_pack_dir at the default pack's own place under
// policy_dir or data_dir, which is what the config defaults to when the key
// is absent (cowork-1-0-8 GAP-0014). Any other directory is the operator's
// pack, whose absence stays a load error.
func bundledDefaultRulePack(cfg *config.Config, ref config.RulePackRef) bool {
	if ref.Name != "" {
		return cfg.BuiltinRulePackFor(ref.Name) == "default"
	}
	dir := filepath.Clean(strings.TrimSpace(ref.Dir))
	for _, root := range []string{
		strings.TrimSpace(cfg.PolicyDir),
		filepath.Join(strings.TrimSpace(cfg.DataDir), "policies"),
	} {
		if root != "" && root != "policies" && dir == filepath.Join(root, "guardrail", "default") {
			return true
		}
	}
	return false
}

// loadConnectorRulePack loads and composes connector's pack.
func loadConnectorRulePack(cache *guardrail.RulePackCache, cfg *config.Config, connector, scope string) (*guardrail.RulePack, error) {
	return loadScopedRulePack(cache, cfg, connectorRulePackScope(cfg, connector), scope)
}

// rulePackValidateCommand is the `rulepack validate` an operator runs to print
// a pack's pin. On a standalone managed install the gateway is not on the PATH,
// so it is named by its path (cowork-1-0-8 GAP-0081; Windows by the managed
// renderer, GAP-0076); a per-user install has it on the PATH. Every other
// profile, Secure Client included, keeps the text of release 1.0.5 (review
// round 4, S1).
func rulePackValidateCommand(cfg *config.Config, goos string) string {
	if cfg.EnterpriseProfile() != managed.ProfileStandalone {
		return "defenseclaw-gateway rulepack validate --dir <pack dir>"
	}
	if goos == "windows" {
		return managed.WindowsGatewayCommand("rulepack", "validate", "--dir", "<pack-dir>")
	}
	return managed.StandaloneGatewayPath(goos) + " rulepack validate --dir <pack dir>"
}

func loadScopedRulePack(cache *guardrail.RulePackCache, cfg *config.Config, s rulePackScope, scope string) (*guardrail.RulePack, error) {
	if s.ref.Name != "" && s.dir == "" && !cfg.EmbeddedRulePack(s.ref) {
		if rootErr := cfg.WindowsShippedRulePackRootError(s.ref.Name); rootErr != nil {
			// A managed Windows install ships the pack under the trusted
			// ProgramData root: name that, not policy_dir (GAP-0085).
			return nil, fmt.Errorf("%s rule pack %q: the folder this release ships it in cannot be found because %v; run %s as LocalSystem or from an elevated PowerShell prompt to register and write it again (%s)",
				scope, s.ref.Name, rootErr, managed.WindowsSetupCommand("/repair"), managed.WindowsSetupSource)
		}
		if config.IsBuiltinRulePack(s.ref.Name) {
			return nil, fmt.Errorf("%s rule pack %q: policy_dir is not set", scope, s.ref.Name)
		}
		return nil, fmt.Errorf("%s rule pack %q is neither built in (%s) nor a guardrail.custom_packs entry",
			scope, s.ref.Name, strings.Join(config.BuiltinRulePacks, ", "))
	}
	base, err := loadValidatedRulePack(cache, s.dir, scope)
	var packErr *guardrail.RulePackError
	if err != nil && cfg.SecureClientIntegration() &&
		errors.As(err, &packErr) && packErr.Code == "invalid_manifest" {
		// Secure Client ignored malformed optional manifests before v9.
		base, err = guardrail.LoadRulePackForSecureClient(s.dir)
	}
	if err != nil && errors.As(err, &packErr) && packErr.Code == "directory_not_found" {
		// The folder a managed Windows Setup ships a pack in is not there:
		// name the repair that writes it (#1445).
		if advice := cfg.WindowsShippedRulePackAdvice(s.dir); advice != "" {
			err = fmt.Errorf("%w; %s", err, advice)
		}
	}
	if err != nil {
		return nil, err
	}
	if name := cfg.WindowsShippedRulePackName(s.dir); name != "" {
		// A shipped pack is this binary's own copy, byte for byte: a folder
		// an administrator or a program changed is refused, not loaded, so
		// a weakened strict pack never decides (#1445).
		want, digestErr := guardrail.ShippedRulePackFilesDigest(name)
		if digestErr != nil || !strings.EqualFold(base.FilesDigest(), want) {
			return nil, fmt.Errorf("%s rule pack %q: the files in %s are not the %s pack this release ships; %s",
				scope, s.ref.Name, s.dir, name, cfg.WindowsShippedRulePackAdvice(s.dir))
		}
	}
	custom, isCustom := cfg.UsableCustomRulePack(s.ref.Name)
	if isCustom {
		// The pin covers the pack's own files (FilesDigest), not the
		// embedded defaults it inherits for missing components.
		got := "sha256:" + base.FilesDigest()
		if !strings.EqualFold(strings.TrimSpace(custom.Digest), got) {
			hint := ""
			if cfg.EnterpriseProfile() == "" {
				// The per-user fix, for any scope that selects the pack
				// (GAP-0128); a managed admin config is edited by its owner.
				hint = fmt.Sprintf("; on this install: defenseclaw config set guardrail.custom_packs.%s.digest %s", s.ref.Name, got)
			}
			return nil, fmt.Errorf("%s rule pack %q: digest %s does not match guardrail.custom_packs.%s.digest; "+
				"review the pack, then pin the digest above in that key (`%s` "+
				"prints it on the \"custom_packs pin\" line; a pin computed by a release before the digest covered only the pack's own files "+
				"needs this one-time re-pin)%s",
				scope, s.ref.Name, got, s.ref.Name, rulePackValidateCommand(cfg, runtime.GOOS), hint)
		}
	}
	if isCustom {
		// A custom pack the 0.8.x upgrade of 1.0.0 to 1.0.3 rebased carries
		// no migrated_literal marks: its migration record names the rules.
		base = guardrail.MarkMigratedLiteralRules(base, config.ExpressedRulePackRules(migrationConfigPath(cfg)))
	}
	if len(s.layers) != 0 {
		base, err = guardrail.Compose(base, protectionPackSource, guardrailCustomizations(s.layers)...)
		if err != nil {
			return nil, fmt.Errorf("%s rule pack %q: %w", scope, s.dir, err)
		}
	}
	// Resolve levels from the same loaded bytes whose digest was checked above.
	// Reading the path again could observe a later manifest edit.
	notePackPosture(s.dir, base.Posture())
	notePackTable(base, s.dir, base.Tiers)
	return base, nil
}

// reportUnrebasedRulePacks raises an alert for each 0.8.x custom pack the
// upgrade pinned without its 1.0 copy (config.UnrebasedRulePacks): its rules
// that blocked a tool call with a pattern alone now only record the match
// (GAP-1358). It repeats at each start until the record is acknowledged.
func (s *Sidecar) reportUnrebasedRulePacks(ctx context.Context) {
	cfg := s.currentConfig()
	if cfg == nil || s.logger == nil {
		return
	}
	for _, failure := range unrebasedRulePacks(cfg) {
		fmt.Fprintln(os.Stderr, "[guardrail] WARNING: "+failure)
		_ = s.logger.LogActionCtxSeverity(ctx, string(audit.ActionUpgrade), "rule-pack",
			"rule_pack_rebase=failed "+failure, "HIGH")
	}
}

// reportBrokenCustomRulePacks warns at start of each guardrail.custom_packs
// entry that fails config.CustomRulePackError, and status names the same
// error. A selection of it loads its built-in fallback pack; a stale pin is
// refused instead, until the pin is reviewed and corrected.
func (s *Sidecar) reportBrokenCustomRulePacks(ctx context.Context) {
	cfg := s.currentConfig()
	if cfg == nil || s.logger == nil {
		return
	}
	for _, problem := range cfg.CustomRulePackErrors() {
		failure := problem.Error() + "; a setting that selects it loads its built-in pack"
		if config.IsStalePinError(problem) {
			failure = problem.Error() + "; the gateway refuses it until the pin matches the files"
		}
		fmt.Fprintln(os.Stderr, "[guardrail] WARNING: "+failure)
		_ = s.logger.LogActionCtxSeverity(ctx, string(audit.ActionConfigUpdate), "rule-pack",
			"custom_pack=invalid "+failure, "HIGH")
	}
}

// unrebasedRulePacks is config.UnrebasedRulePacks of cfg's migration record.
func unrebasedRulePacks(cfg *config.Config) []string {
	path := migrationConfigPath(cfg)
	if path == "" {
		return nil
	}
	return config.UnrebasedRulePacks(path)
}

// migrationConfigPath is the config file whose migration-v9.json describes
// cfg: the file it was loaded from, which may be outside data_dir
// (DEFENSECLAW_CONFIG), else config.yaml in data_dir (GAP-1383).
func migrationConfigPath(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	if path := strings.TrimSpace(cfg.ConfigFilePath); path != "" {
		return path
	}
	if dir := strings.TrimSpace(cfg.DataDir); dir != "" {
		return filepath.Join(dir, config.DefaultConfigName)
	}
	return ""
}

func guardrailCustomizations(layers []config.GuardrailRulesConfig) []guardrail.Customization {
	out := make([]guardrail.Customization, 0, len(layers))
	for _, layer := range layers {
		c := guardrail.Customization{
			Protections:       layer.Protections,
			Enable:            layer.Enable,
			Disable:           layer.Disable,
			SeverityOverrides: layer.SeverityOverrides,
		}
		for _, s := range layer.Suppressions {
			c.Suppressions = append(c.Suppressions, guardrail.FindingSuppression{
				ID:             s.ID,
				FindingPattern: s.FindingPattern,
				EntityPattern:  s.EntityPattern,
				Reason:         s.Reason,
			})
		}
		for _, t := range layer.SensitiveTools {
			c.SensitiveTools = append(c.SensitiveTools, guardrail.SensitiveToolOverride{
				Name:                t.Name,
				ResultInspection:    t.ResultInspection,
				JudgeResult:         t.JudgeResult,
				MinEntitiesForAlert: t.MinEntitiesForAlert,
			})
		}
		c.Steering = steeringEntries(layer.Steering)
		out = append(out, c)
	}
	return out
}

func steeringEntries(entries []config.GuardrailSteeringEntry) []guardrail.SteeringEntry {
	var out []guardrail.SteeringEntry
	for _, s := range entries {
		out = append(out, guardrail.SteeringEntry{
			ID:             s.ID,
			FindingPattern: s.FindingPattern,
			Instead:        s.Instead,
			Why:            s.Why,
			Preventive:     s.Preventive,
		})
	}
	return out
}

// installScanRulePack is the composed pack the install-time scan of a
// connector's skills applies on top of the skill scanner, the gateway's side
// of the rule-pack overlay of `defenseclaw skill scan`. It is nil when the
// connector's scope selects no pack and no guardrail.rules, so a default
// install scans as before. The pack comes from the live generation, which
// composed it with every guardrail.rules layer.
func installScanRulePack(connector string) *guardrail.RulePack {
	g := currentGeneration()
	// Secure Client: Cisco AI Defense decides and local regex detection is off.
	if g == nil || g.Config == nil || ManagedEnterpriseActive() {
		return nil
	}
	selects := func(connector string) bool {
		ref := g.Config.EffectiveRulePackRefForConnector(connector)
		return ref.Name != "" || ref.Dir != "" || len(g.Config.ScanRulesForConnector(connector)) > 0
	}
	if connector = canonicalConnectorRulePackKey(connector); connector != "" && selects(connector) {
		if pack := g.RulePacks["conn:"+connector]; pack != nil {
			return pack
		}
	}
	if selects("") {
		return g.RulePacks["global"]
	}
	return nil
}

// applicationProtectionRulePackScope is the global application_protection
// pack override, when one is set. It can apply to a connector discovered
// after publication, so a reload validates it on its own.
func applicationProtectionRulePackScope(cfg *config.Config) (rulePackScope, bool) {
	overlay := cfg.ApplicationProtection.Guardrail
	ref := config.RulePackRef{Name: strings.TrimSpace(overlay.RulePack)}
	if ref.Name == "" {
		ref.Dir = strings.TrimSpace(overlay.RulePackDir)
	}
	if ref.Name == "" && ref.Dir == "" {
		return rulePackScope{}, false
	}
	return rulePackScope{ref: ref, dir: cfg.ResolveRulePackDir(ref), layers: rulePackLayers(cfg, "")}, true
}
