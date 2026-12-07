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

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/configwrite"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/pathidentity"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/box"
)

// The Windows bundle lifecycle supplies generation metadata for a staged
// bundle whose rendered config is the file installed by Setup.
var managedStandaloneBundleGeneration = func(string, []byte) (configwrite.Options, bool, error) {
	return configwrite.Options{}, false, nil
}

// managedStandaloneBundleCurrent reports a current (confirmed) signed policy
// bundle on this host; the Windows bundle lifecycle supplies it.
var managedStandaloneBundleCurrent = func() (bool, error) { return false, nil }

// managedStandaloneConfigFromBundle reports whether the installed config at
// path belongs to a signed policy bundle: its config generation record names
// a bundle, or a bundle is current on this host. An unreadable record counts
// as a bundle's, so the v9 Cursor repair never rewrites an explicit, signed
// value (a bundle whose bytes match an old migration result).
func managedStandaloneConfigFromBundle(path string) (bool, error) {
	state, err := configwrite.ReadGenerationState(path)
	switch {
	case err == nil && state.BundleID != "":
		return true, nil
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return true, nil
	}
	return managedStandaloneBundleCurrent()
}

// config is the operator-facing config group of the gateway binary. Like
// config-v8 it runs without the root pre-run, which would load the very
// file being migrated. Main has no config group, so a Secure Client
// computer leaves it out of its help; it stays runnable there and answers
// that the config stays on config_version 8 (issue #1092, GAP-0270).
var configCmd = &cobra.Command{
	Use:         "config",
	Short:       "Migrate or validate config.yaml",
	Annotations: map[string]string{secureClientHiddenAnnotation: "true"},
	PersistentPreRunE: func(_ *cobra.Command, _ []string) error {
		return nil
	},
	PersistentPostRun: func(_ *cobra.Command, _ []string) {},
}

var (
	configMigrateTo      int
	configMigratePath    string
	configMigrateDataDir string
	configMigrateDryRun  bool
	configMigrateJSON    bool
	configMigrateAck     bool
)

var configMigrateCmd = &cobra.Command{
	Use:   "migrate",
	Short: "Migrate config.yaml to config_version 10 (or back to 9 for an older release)",
	Long: "--to 10 (the default) runs every step a config_version 8 or 9 file needs. " +
		"8 -> 9 moves the admission policy from policies/rego/data.json, the skill/mcp/plugin_actions keys, " +
		"rule_pack_dir, the v8 scanner keys, update_check, a leftover privacy section and (on a per-user install) the operator " +
		"block/allow entries of audit.db into config.yaml; it keeps config.yaml.v8.bak and writes " +
		"migration-v9.json with every value moved and every conflict. 9 -> 10 moves openshell to sandbox " +
		"(the OpenShell-only keys under sandbox.openshell) and enterprise.openshell to enterprise.sandbox.openshell; " +
		"it keeps config.yaml.v9.bak and writes migration-v10.json. --to 9 on a config_version 10 file moves " +
		"those keys back, keeping every value, for a release that reads config_version 9; it keeps " +
		"config.yaml.v10.bak. --dry-run changes nothing.",
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, _ []string) error {
		if configMigrateTo != config.ConfigVersionV9 && configMigrateTo != config.ConfigVersionV10 {
			return fmt.Errorf("config migrate supports --to %d and --to %d", config.ConfigVersionV9, config.ConfigVersionV10)
		}
		if configMigrateDryRun && configMigrateAck {
			// --ack writes migration-v9.json, and --dry-run writes nothing (GAP-0627).
			return errors.New("--dry-run writes nothing and --ack marks migration-v9.json as read: use one of them")
		}
		path := strings.TrimSpace(configMigratePath)
		if path == "" && strings.TrimSpace(configMigrateDataDir) != "" {
			path = filepath.Join(configMigrateDataDir, "config.yaml")
		}
		if path == "" {
			path = config.ConfigPath()
		}
		if raw, err := os.ReadFile(path); err == nil && config.SecureClientSource(raw) {
			// Nothing to do, not a failure: config_version 8 is current for this
			// file, so an installer or `defenseclaw migrate` that runs this
			// command keeps succeeding (issue #1092).
			if configMigrateJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{
					"migrated": false, "dry_run": configMigrateDryRun, "written": []string{}, "record": map[string]any{},
				})
			}
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s is a Secure Client config, which stays on config_version 8; nothing to migrate.\n", path)
			return err
		}
		if configMigrateAck {
			// A record that is not pending needs nothing from config.yaml; a
			// pending one completes through MigrateV9, which reads it again.
			input, err := configMigrateV9Input(path)
			if err != nil {
				input = config.MigrateV9Input{ConfigPath: path}
			}
			if err := config.AcknowledgeMigrationV9(context.Background(), input); errors.Is(err, fs.ErrNotExist) {
				// No migration ran here, so there is nothing to mark as read
				// (GAP-1677): say so and succeed, as doctor shows no row.
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "There is no config_version 9 migration record (%s); nothing to acknowledge.\n",
					config.MigrationRecordPath(path))
				return err
			} else if err != nil {
				return fmt.Errorf("acknowledge %s: %w", config.MigrationRecordPath(path), err)
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "Marked the config_version 9 migration record as read.")
			return err
		}
		ctx := context.Background()
		raw, _ := os.ReadFile(path)
		version := config.SourceConfigVersion(raw)
		if configMigrateTo == config.ConfigVersionV9 && version == config.ConfigVersionV10 {
			if err := checkBoxDowngradeState(path, raw, configMigrateDataDir); err != nil {
				return err
			}
			down, err := config.MigrateV10ToV9(ctx, config.MigrateV10Input{ConfigPath: path, Source: raw, DryRun: configMigrateDryRun})
			if err != nil {
				return err
			}
			return printConfigMigrateV10Result(cmd, down, nil)
		}
		input, err := configMigrateV9Input(path)
		if err != nil {
			return err
		}
		input.DryRun = configMigrateDryRun
		result, err := config.MigrateV9(ctx, input)
		if err != nil {
			return err
		}
		// A managed configuration is the administrator's: it stays on
		// config_version 9, which this release reads (mapped in memory).
		if configMigrateTo == config.ConfigVersionV9 || input.Managed && version <= config.ConfigVersionV9 {
			return printConfigMigrateResult(cmd, result)
		}
		// MigrateV9 ran first on a config_version 9 or 10 file too: it folds
		// a legacy custom-providers.json and completes a pending v9 record.
		// 8 -> 9 -> 10: the second step reads what the first wrote (or, for
		// --dry-run, would write).
		upInput := config.MigrateV10Input{ConfigPath: path, DryRun: configMigrateDryRun}
		if configMigrateDryRun {
			upInput.Source = result.Migrated
		}
		up, err := config.MigrateV10(ctx, upInput)
		if err != nil {
			return err
		}
		if result.Record.FromVersion >= config.ConfigVersionV9 && result.ProvidersFold == nil && len(result.Written) == 0 {
			result = nil // nothing ran before the 9 -> 10 step
		}
		return printConfigMigrateV10Result(cmd, up, result)
	},
}

// A version 9 release cannot read Box's private records. Refuse before the
// config writer runs, including in dry-run mode, until every Box is removed.
func checkBoxDowngradeState(path string, raw []byte, requestedDataDir string) error {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve config path before downgrade: %w", err)
	}
	cfg, err := config.LoadRuntimeV8InspectionCandidateFromBytes(path, raw)
	if err != nil {
		return fmt.Errorf("inspect Box state before config downgrade: %w", err)
	}
	runtimeDir := cfg.DataDir
	if !filepath.IsAbs(runtimeDir) {
		runtimeDir, err = filepath.Abs(runtimeDir)
		if err != nil {
			return fmt.Errorf("resolve runtime data directory before downgrade: %w", err)
		}
	}
	dataDirs := []string{filepath.Clean(runtimeDir)}
	dataDir := config.MigrationDataDir(absPath, raw)
	if !filepath.IsAbs(dataDir) {
		dataDir = filepath.Join(filepath.Dir(absPath), dataDir)
	}
	dataDir = filepath.Clean(dataDir)
	if !slices.Contains(dataDirs, dataDir) {
		dataDirs = append(dataDirs, dataDir)
	}
	if requestedDataDir != "" {
		if strings.HasPrefix(requestedDataDir, "~/") {
			home, err := os.UserHomeDir()
			if err != nil {
				return fmt.Errorf("resolve requested data directory before downgrade: %w", err)
			}
			requestedDataDir = filepath.Join(home, requestedDataDir[2:])
		}
		requestedDataDir, err = filepath.Abs(requestedDataDir)
		if err != nil {
			return fmt.Errorf("resolve requested data directory before downgrade: %w", err)
		}
		if !slices.Contains(dataDirs, requestedDataDir) {
			dataDirs = append(dataDirs, requestedDataDir)
		}
	}
	var names []string
	unknown := false
	for _, dataDir := range dataDirs {
		found, uncertain := box.DowngradeState(dataDir, cfg.Sandbox.Box.DataDir)
		unknown = unknown || uncertain
		for _, name := range found {
			if !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	if len(names) == 0 && !unknown {
		return nil
	}
	var detail []string
	for _, name := range names {
		detail = append(detail, fmt.Sprintf("%s (stop with `defenseclaw sandbox stop %s`, then delete with `defenseclaw sandbox delete %s`)", name, name, name))
	}
	if unknown {
		detail = append(detail, "unreadable or incomplete Box state; inspect the Box records and data directory")
	}
	return fmt.Errorf("config: cannot downgrade to config_version 9 while Strands Box state remains: %s", strings.Join(detail, "; "))
}

func init() {
	configMigrateCmd.Flags().IntVar(&configMigrateTo, "to", config.ConfigVersionV10, "target config_version (10, or 9 to move a config_version 10 file back)")
	configMigrateCmd.Flags().StringVar(&configMigratePath, "config", "", "config.yaml (default: <data-dir>/config.yaml)")
	configMigrateCmd.Flags().StringVar(&configMigrateDataDir, "data-dir", "", "data directory holding config.yaml")
	configMigrateCmd.Flags().BoolVar(&configMigrateDryRun, "dry-run", false, "show what would move; write nothing")
	configMigrateCmd.Flags().BoolVar(&configMigrateJSON, "json", false, "print the result as JSON")
	configMigrateCmd.Flags().BoolVar(&configMigrateAck, "ack", false,
		"mark migration-v9.json as read; a pending record is completed first, without its audit.db cleanup")
	configCmd.AddCommand(configMigrateCmd)
	rootCmd.AddCommand(configCmd)
}

// printProvidersFold reports the fold of a legacy custom-providers.json into
// a config already at config_version 9 (GAP-0163).
func printProvidersFold(out io.Writer, fold *config.ProvidersFold, written []string, dryRun bool) error {
	switch {
	case fold.Refused != "":
		fmt.Fprintf(out, "config.yaml is already migrated; %s was not folded into it.\n", fold.Overlay)
	case dryRun:
		fmt.Fprintf(out, "Would fold %s into config.yaml llm_providers.custom: %s.\n", fold.Overlay, strings.Join(fold.Folded, ", "))
	default:
		fmt.Fprintf(out, "Folded %s into config.yaml llm_providers.custom: %s.\n", fold.Overlay, strings.Join(fold.Folded, ", "))
	}
	for _, note := range fold.Notes {
		fmt.Fprintf(out, "  note     %s\n", note)
	}
	if fold.Retired != "" {
		fmt.Fprintf(out, "  retired  %s -> %s\n", fold.Overlay, fold.Retired)
	}
	if len(written) > 0 {
		fmt.Fprintf(out, "Wrote %s.\n", strings.Join(written, ", "))
	}
	return nil
}

// rebaseRulePackForMigration is guardrail.PlanRulePackRebase in the config
// package's terms (GAP-0360).
func rebaseRulePackForMigration(dir string) (*config.RulePackRebasePlan, error) {
	plan, err := guardrail.PlanRulePackRebase(dir)
	if err != nil || plan == nil {
		return nil, err
	}
	return &config.RulePackRebasePlan{
		Files: plan.Files, Digest: plan.Digest, Updated: plan.Updated,
		Carried: plan.Carried, Expressed: plan.Expressed, AlertOnly: plan.AlertOnly, Disabled: plan.Disabled,
		Merged: plan.Merged, Linked: plan.Linked, Renamed: plan.Renamed, Tagged: plan.Tagged,
	}, nil
}

// configMigrateV9Input resolves the data.json and audit.db inputs of the
// config at path. A v8 file the runtime loader refuses (it still carries a key
// the runtime no longer knows, such as update_check or skill_actions) falls
// back to the document's own path keys.
func configMigrateV9Input(path string) (config.MigrateV9Input, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return config.MigrateV9Input{}, err
	}
	raw, err := os.ReadFile(abs)
	if err != nil {
		return config.MigrateV9Input{}, fmt.Errorf("read %s: %w", abs, err)
	}
	input := config.MigrateV9Input{
		ConfigPath:     abs,
		Source:         raw,
		RulePackDigest: guardrail.RulePackDigest,
		RebaseRulePack: rebaseRulePackForMigration,
	}
	policyDir, auditDB := "", ""
	if cfg, loadErr := config.LoadRuntimeV8File(abs); loadErr == nil {
		policyDir, auditDB = cfg.PolicyDir, cfg.AuditDB
		input.DataDir = cfg.DataDir
		input.Managed = cfg.StandaloneEnterprise()
	} else {
		var plain struct {
			PolicyDir     string `yaml:"policy_dir"`
			Observability struct {
				Local struct {
					Path string `yaml:"path"`
				} `yaml:"local"`
			} `yaml:"observability"`
		}
		if err := yaml.Unmarshal(raw, &plain); err != nil {
			return config.MigrateV9Input{}, fmt.Errorf("parse %s: %w", abs, err)
		}
		dataDir := config.MigrationDataDir(abs, raw)
		input.DataDir = dataDir
		policyDir = strings.TrimSpace(plain.PolicyDir)
		if policyDir == "" {
			policyDir = filepath.Join(dataDir, "policies")
		}
		auditDB = strings.TrimSpace(plain.Observability.Local.Path)
		if auditDB == "" {
			auditDB = filepath.Join(dataDir, "audit.db")
		}
		input.Managed = config.StandaloneManagedSource(raw)
	}
	if policyDir != "" {
		input.PolicyDir, input.DataJSONPath = config.V8PolicyDataJSON(policyDir)
	}
	input.AuditDBPath = expandMigrationInputPath(auditDB)
	// The migrated document is validated the way the gateway loads it, with
	// the credentials of the data directory's .env: a destination key stored
	// there by `defenseclaw keys set` (the normal layout) must resolve
	// (GAP-0035).
	if input.DataDir != "" {
		loadDotEnvIntoOS(filepath.Join(input.DataDir, ".env"))
	}
	return input, nil
}

// expandMigrationInputPath uses the same ~/ expansion as the gateway's
// in-memory v8 migration for the audit.db path.
func expandMigrationInputPath(path string) string {
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}

// migrateManagedStandaloneConfig is the Windows standalone lifecycle's
// config step (the Unix lifecycle does the same inside its transaction): a
// config_version 8 administrator config installed by Setup is migrated to 9
// in place (config.yaml.v8.bak, migration-v9.json, actor lifecycle), and an
// installed config the writer has not recorded gets its
// config.generation.json entry. approvedSHA256 is the sha256 of the approved
// source this run installed at path (Setup's CONFIG=), "" when it installed
// none: a hand-edit record of exactly those bytes is the lifecycle's own
// write that the hook guardian claimed, and it is recorded again as the
// lifecycle's generation (GAP-0646). Without an approved source a hand-edit
// record stays a hand edit. The caller has already pinned the managed
// standalone environment.
func migrateManagedStandaloneConfig(ctx context.Context, path, approvedSHA256 string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	opt, err := managedStandaloneLifecycleRecordOptions(path, raw, "enterprise windows ensure")
	if err != nil {
		return err
	}
	// A staged bundle binds the bytes already installed through the
	// generation record alone. An unreadable record is the only evidence of
	// what installed them: refuse before the step migrates, records or
	// re-permissions anything, so the transaction fails and keeps it.
	if err := configwrite.RefuseUnprovenBundleBinding(path, opt); err != nil {
		return err
	}
	// Without a bundle an unreadable record is still the only evidence of
	// the generation the gateway enforces: never reset it (GAP-0236). A
	// record that decodes only in part (a truncated write) proves no counter
	// either; the Windows ensure recovers a provable one before this step.
	if _, err := configwrite.ReadGenerationState(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("cannot prove the previous config generation from %s; restore that file from the last verified administrator backup, then run %s.%s", configwrite.GenerationPath(path), windowsEnterpriseSetupCommand("/ensure", "CONFIG=<approved absolute config path>", "JSON=1"), windowsEnterpriseSetupSourceNote)
	}
	restoreACL, err := keepConfigDACL(path)
	if err != nil {
		return fmt.Errorf("read the access control list of %s: %w", path, err)
	}
	written := []string{configwrite.GenerationPath(path)}
	if config.NeedsMigrationV9(raw) {
		input, err := configMigrateV9Input(path)
		if err != nil {
			return err
		}
		input.Managed = true
		if _, err := config.MigrateV9(ctx, input); err != nil {
			return fmt.Errorf("migrate %s to config_version 9: %w", path, err)
		}
		if opt.Bundle.ID != "" {
			migrated, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			opt.ExpectSHA256 = configwrite.SHA256Hex(migrated)
			if _, err := configwrite.Locked(ctx, path, opt, func() (bool, error) { return true, nil }); err != nil {
				return err
			}
		}
		// Only config-owned files take config.yaml's DACL. MigrateV9 also
		// writes .env and may touch policy files; their ACLs belong to
		// those files, not to the readable config (GAP-0440).
		return restoreACL(append(written, path, path+config.ConfigV8BackupSuffix, config.MigrationRecordPath(path))...)
	}
	fromBundle := opt.Bundle.ID != ""
	if !fromBundle {
		if fromBundle, err = managedStandaloneConfigFromBundle(path); err != nil {
			return err
		}
	}
	if !fromBundle {
		// Bytes the hook guardian kept as an edit it could not record yet
		// (it could not tell whether a lifecycle run owned config.yaml) are
		// recorded as that hand edit first, so this step goes on exactly as
		// if the guardian had recorded them, and never adopts them as the
		// lifecycle's (GAP-0646 review L2, REVIEW-g646 #5).
		if handEdit, ok := managedConfigHandEditOptions(path, raw, approvedSHA256, "the Windows lifecycle config step"); ok {
			if _, err := configwrite.Locked(ctx, path, handEdit, func() (bool, error) { return true, nil }); err != nil {
				return err
			}
		}
		if repaired, err := repairManagedStandaloneCursorFailMode(ctx, path, raw, opt); err != nil {
			return err
		} else if repaired {
			return restoreACL(append(written, path, config.MigrationRecordPath(path))...)
		}
	}
	if state, err := configwrite.ReadGenerationState(path); err == nil &&
		state.ConfigSHA256 == configwrite.SHA256Hex(raw) &&
		(!configwrite.IsHandEditActor(state.Actor) || !strings.EqualFold(approvedSHA256, configwrite.SHA256Hex(raw))) &&
		(opt.Bundle.ID == "" || managedStandaloneGenerationMatches(state, raw, opt)) {
		// Already recorded, but the record still takes the DACL of the
		// config: an uninstall that keeps state leaves it administrator-only,
		// and the gateway service reads it for its generation (GAP-0293).
		return restoreACL(written...)
	}
	// Bytes this run installed from its approved source are recorded only
	// as those bytes: a config.yaml that changed after the check above is a
	// conflict, never the lifecycle's generation (GAP-0646 review 4).
	if approvedSHA256 != "" && strings.EqualFold(approvedSHA256, configwrite.SHA256Hex(raw)) {
		opt.RecordSHA256 = approvedSHA256
	}
	managedStandaloneConfigBeforeRecord(path)
	if _, err := configwrite.Locked(ctx, path, opt, func() (bool, error) { return true, nil }); err != nil {
		return err
	}
	if opt.RecordSHA256 != "" {
		// This run installed exactly these bytes from its approved source:
		// a hand edit kept for them is approved now.
		forgetManagedConfigHandEdit(path, raw)
	}
	return restoreACL(written...)
}

// managedStandaloneConfigBeforeRecord runs just before the config step
// records the installed config.yaml. A seam for tests.
var managedStandaloneConfigBeforeRecord = func(string) {}

// managedStandaloneLifecycleRecordOptions is what the Windows standalone
// lifecycle records for raw at path: the lifecycle actor with reason, or the
// principal and bundle of a bundle staged for those bytes. Setup's pre-step
// and the transaction's config step use it, so a config.yaml either of them
// writes is recorded the same way (GAP-0646).
func managedStandaloneLifecycleRecordOptions(path string, raw []byte, reason string) (configwrite.Options, error) {
	opt := configwrite.Options{Actor: configwrite.ActorLifecycle, Reason: reason}
	bundleOpt, ok, err := managedStandaloneBundleGeneration(path, raw)
	if err != nil {
		return opt, err
	}
	if ok {
		opt = bundleOpt
		opt.ExpectSHA256 = configwrite.SHA256Hex(raw)
	}
	return opt, nil
}

// repairManagedStandaloneCursorFailMode writes config.RepairMigratedCursorFailMode
// for the installed config through the config writer (lifecycle actor,
// compare-and-swap on raw), then its migration record. An open the 1.0.0-1.0.2
// migration wrote is not the administrator's, and managed hooks honour an
// explicit open since 1.0.3. No record means no change; a record that is
// there but cannot be read or decoded (G-small loop 4), or that decodes
// without the fields every migration writes (G-small loop round 2,
// config.DecodeMigrationRecord), is an error, so the step never reports a
// Cursor fail mode the record proves rewritten as settled.
func repairManagedStandaloneCursorFailMode(ctx context.Context, path string, raw []byte, opt configwrite.Options) (bool, error) {
	recordPath := config.MigrationRecordPath(path)
	recordRaw, err := readManagedMigrationRecord(recordPath, managedMigrationRecordMaxBytes)
	if err != nil {
		return false, err
	}
	if recordRaw == nil {
		return false, nil
	}
	record, err := config.DecodeMigrationRecord(recordRaw)
	if err != nil {
		return false, fmt.Errorf("decode %s: %w", recordPath, err)
	}
	repaired, updated, ok := config.RepairMigratedCursorFailMode(raw, record)
	if !ok {
		return false, nil
	}
	opt.ExpectSHA256 = configwrite.SHA256Hex(raw)
	if _, err := configwrite.ReplaceDocument(ctx, path, repaired, opt); err != nil {
		return false, fmt.Errorf("restore the migrated Cursor hook_fail_mode in %s: %w", path, err)
	}
	return true, config.WriteMigrationRecord(path, updated)
}

// managedMigrationRecordMaxBytes bounds a migration-v9.json read, as the
// Windows lifecycle bounds the config it sits beside.
const managedMigrationRecordMaxBytes = 4 << 20

// readManagedMigrationRecord reads the migration-v9.json at path, which the
// lifecycle writes as a plain file next to the installed config: nil and no
// error only when nothing is at path. Anything else there (a directory, a
// symbolic link, a junction or another reparse point, a link whose target is
// gone included), a record past limit, or one that changes while it is read
// is an error, never no record. Reads that followed the path took a dangling
// link for a missing record, and ensure reported compliance while the Cursor
// correction the record may prove stayed unapplied (G-small).
func readManagedMigrationRecord(path string, limit int64) ([]byte, error) {
	info, err := pathidentity.LstatPinned(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file (mode %s)", path, info.Mode().Type())
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if !os.SameFile(info, opened) {
		return nil, fmt.Errorf("read %s: it was replaced while it was read", path)
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	return raw, nil
}

// recordRestoredManagedStandaloneConfig records the config.yaml a lifecycle
// rollback put back as a new config generation, as the Unix lifecycle does.
// The rolled-back run may have recorded, and the gateway reported, a
// generation for the config it installed, and the counter never goes back.
// Nothing happens without a generation record (the transaction removes one
// it created) or when the record already names the restored bytes. The file
// is not migrated: a rollback leaves the config as it was.
func recordRestoredManagedStandaloneConfig(ctx context.Context, path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	state, err := configwrite.ReadGenerationState(path)
	if err != nil || state.ConfigSHA256 == configwrite.SHA256Hex(raw) {
		return nil
	}
	restoreACL, err := keepConfigDACL(path)
	if err != nil {
		return fmt.Errorf("read the access control list of %s: %w", path, err)
	}
	opt := configwrite.Options{Actor: configwrite.ActorLifecycle, Reason: "enterprise windows rollback"}
	// A restored config the hook guardian kept as a hand edit (recorded as
	// one before this run recorded its own, or one it could not record) is
	// recorded as that edit again, not as the rollback's (GAP-0646 review L2).
	if handEdit, kept := managedConfigHandEditOptions(path, raw, "", "an enterprise windows rollback"); kept {
		opt = handEdit
	}
	if _, err := configwrite.Locked(ctx, path, opt, func() (bool, error) { return true, nil }); err != nil {
		return err
	}
	return restoreACL(configwrite.GenerationPath(path))
}

func printConfigMigrateResult(cmd *cobra.Command, result *config.MigrateV9Result) error {
	out := cmd.OutOrStdout()
	already := result.Record.FromVersion == config.ConfigVersionV9
	if configMigrateJSON {
		payload := struct {
			Migrated      bool                   `json:"migrated"`
			DryRun        bool                   `json:"dry_run"`
			Written       []string               `json:"written"`
			Record        config.MigrationRecord `json:"record"`
			ProvidersFold *config.ProvidersFold  `json:"providers_fold,omitempty"`
		}{!already && !configMigrateDryRun, configMigrateDryRun, result.Written, result.Record, result.ProvidersFold}
		if payload.Written == nil {
			payload.Written = []string{}
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}
	if already {
		if fold := result.ProvidersFold; fold != nil {
			return printProvidersFold(out, fold, result.Written, configMigrateDryRun)
		}
		_, err := fmt.Fprintln(out, "config.yaml is already config_version 9; nothing to migrate.")
		return err
	}
	verb := "Migrated"
	if configMigrateDryRun {
		verb = "Would migrate"
	}
	r := result.Record
	fmt.Fprintf(out, "%s config.yaml to config_version 9: %d values moved, %d conflicts, %d audit.db entries moved.\n",
		verb, len(r.Moved), len(r.Conflicts), r.ActionsRowsMoved)
	for _, move := range r.Moved {
		fmt.Fprintf(out, "  moved    %s -> %s\n", move.From, move.To)
	}
	for _, conflict := range r.Conflicts {
		fmt.Fprintf(out, "  conflict %s: kept %s, dropped %s (%s)\n", conflict.To, conflict.Kept, conflict.Lost, conflict.Reason)
	}
	for _, removed := range r.Removed {
		fmt.Fprintf(out, "  removed  %s (no reader)\n", removed)
	}
	for _, note := range r.Notes {
		fmt.Fprintf(out, "  note     %s\n", note)
	}
	for _, line := range config.MigratedRuleLines(r) {
		fmt.Fprintf(out, "  rule     %s\n", line)
	}
	for _, line := range r.UnenforcedRegoData {
		fmt.Fprintf(out, "  WARNING  %s\n", line)
	}
	if len(result.Written) > 0 {
		fmt.Fprintf(out, "Wrote %s.\n", strings.Join(result.Written, ", "))
	}
	return nil
}

// printConfigMigrateV10Result reports a 9 -> 10 migration or its inverse,
// after the 8 -> 9 one when prior is set (`--to 10` on a config_version 8
// file). JSON carries the last step's record and every file written.
func printConfigMigrateV10Result(cmd *cobra.Command, result *config.MigrateV10Result, prior *config.MigrateV9Result) error {
	out := cmd.OutOrStdout()
	written := append([]string{}, result.Written...)
	if prior != nil {
		written = append(append([]string{}, prior.Written...), written...)
	}
	if configMigrateJSON {
		payload := struct {
			Migrated      bool                    `json:"migrated"`
			DryRun        bool                    `json:"dry_run"`
			Written       []string                `json:"written"`
			Record        config.MigrationRecord  `json:"record"`
			PriorRecord   *config.MigrationRecord `json:"prior_record,omitempty"`
			ProvidersFold *config.ProvidersFold   `json:"providers_fold,omitempty"`
		}{Migrated: !result.Already && !configMigrateDryRun, DryRun: configMigrateDryRun, Written: written, Record: result.Record}
		if prior != nil {
			if prior.Record.FromVersion == config.ObservabilityV8ConfigVersion {
				payload.PriorRecord = &prior.Record
			}
			payload.ProvidersFold = prior.ProvidersFold
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}
	if prior != nil {
		if prior.Record.FromVersion != config.ObservabilityV8ConfigVersion {
			// The file was on 9 or 10: only the providers fold is news.
			if prior.ProvidersFold != nil {
				if err := printProvidersFold(out, prior.ProvidersFold, prior.Written, configMigrateDryRun); err != nil {
					return err
				}
			}
		} else if err := printConfigMigrateResult(cmd, prior); err != nil {
			return err
		}
	}
	r := result.Record
	if result.Already {
		_, err := fmt.Fprintf(out, "config.yaml is already config_version %d; nothing to migrate.\n", r.ToVersion)
		return err
	}
	verb := "Migrated"
	if configMigrateDryRun {
		verb = "Would migrate"
	}
	if r.ToVersion == config.ConfigVersionV9 {
		fmt.Fprintf(out, "%s config.yaml back to config_version 9 (sandbox -> openshell, enterprise.sandbox.openshell -> enterprise.openshell).\n", verb)
	} else {
		fmt.Fprintf(out, "%s config.yaml to config_version 10: %d keys moved.\n", verb, len(r.Moved))
	}
	for _, move := range r.Moved {
		fmt.Fprintf(out, "  moved    %s -> %s\n", move.From, move.To)
	}
	for _, note := range r.Notes {
		fmt.Fprintf(out, "  note     %s\n", note)
	}
	if len(result.Written) > 0 {
		fmt.Fprintf(out, "Wrote %s.\n", strings.Join(result.Written, ", "))
	}
	return nil
}

// repairManagedStandaloneConfigGeneration changes metadata only after exact
// approved bytes and a proven previous counter have been established.
func repairManagedStandaloneConfigGeneration(ctx context.Context, path string, approved []byte, floor uint64) (bool, error) {

	opt := configwrite.Options{Actor: configwrite.ActorLifecycle, Reason: "enterprise windows ensure (recovered config generation)", GenerationFloor: floor}
	if bundleOpt, ok, err := managedStandaloneBundleGeneration(path, approved); err != nil {
		return false, err
	} else if ok {
		opt = bundleOpt
		opt.GenerationFloor = max(bundleOpt.GenerationFloor, floor)
	}
	opt.RecordSHA256 = configwrite.SHA256Hex(approved)
	if opt.GenerationFloor == 0 {
		return false, fmt.Errorf("cannot prove the previous config generation; restore %s from the last verified administrator backup, then run %s.%s", configwrite.GenerationPath(path), windowsEnterpriseSetupCommand("/ensure", "CONFIG=<approved absolute config path>", "JSON=1"), windowsEnterpriseSetupSourceNote)
	}
	restoreACL, err := keepConfigDACL(path)
	if err != nil {
		return false, err
	}
	changed := false
	_, err = configwrite.Locked(ctx, path, opt, func() (bool, error) {
		installed, err := os.ReadFile(path)
		if err != nil {
			return false, err
		}
		if !bytes.Equal(installed, approved) {
			return false, configwrite.ErrConflict
		}
		state, readErr := configwrite.ReadGenerationState(path)
		changed = readErr != nil || !managedStandaloneGenerationMatches(state, installed, opt)
		return changed, nil
	})
	if err != nil {
		return false, err
	}
	return changed, restoreACL(configwrite.GenerationPath(path))
}

func managedStandaloneGenerationMatches(state configwrite.GenerationState, raw []byte, opt configwrite.Options) bool {
	return state.Generation > 0 && state.Generation >= opt.GenerationFloor &&
		state.ConfigSHA256 == configwrite.SHA256Hex(raw) && !configwrite.IsHandEditActor(state.Actor) &&
		(opt.Bundle.ID == "" || state.Actor == opt.Actor && state.BundleID == opt.Bundle.ID &&
			state.BundleVersion == opt.Bundle.Version && state.SignerKeyID == opt.Bundle.SignerKeyID)
}
