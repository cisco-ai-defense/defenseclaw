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
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/defenseclaw/defenseclaw/internal/cliusage"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/hookcli"
)

const (
	emergencyStopCLISchemaVersion = 1
	emergencyStopGatewayAPIPath   = "/api/v1/emergency-stop"
	emergencyStopReloadAPIPath    = "/api/v1/admin/emergency-stop/reload"
)

// Test seams for emergency-stop CLI commands.
var (
	emergencyStopSecureClientFn = func() bool { return hookcli.SecureClientHost() }
	emergencyStopManagedHostFn  = func() bool { return bundleManagedDevice() }
	emergencyStopPrivilegedFn   = func() bool { return identityRefreshPrivileged() }
	emergencyStopNowFn          = time.Now
	emergencyStopManagedStoreFn = resolveManagedEmergencyStopStore
	emergencyStopManagedLatchFn = defaultEmergencyStopManagedLatch
	emergencyStopOSSDataDirFn   = resolveOSSEmergencyStopDataDir
	emergencyStopGatewayGetFn   func(ctx context.Context, managedHost bool, loadedCfg *config.Config, out any) error
	emergencyStopGatewayPokeFn  func(ctx context.Context, managedHost bool, loadedCfg *config.Config) error
	emergencyStopHelperPokeFn   func(ctx context.Context, managedHost bool) error
	emergencyStopAfterCommitFn  func(ctx context.Context, managedHost bool, stopSandboxes bool, snap *emergencystop.Snapshot, res *emergencystop.ApplyResult) error
)

func defaultEmergencyStopAfterCommit(ctx context.Context, managedHost, stopSandboxes bool, snap *emergencystop.Snapshot, res *emergencystop.ApplyResult) error {
	sandboxErr := emergencyStopSandboxesAfterCommit(ctx, managedHost, stopSandboxes, snap, res)
	containErr := emergencyStopContainAfterCommit(ctx, managedHost, snap, res)
	return errors.Join(sandboxErr, containErr)
}

func init() {
	emergencyStopGatewayGetFn = defaultEmergencyStopGatewayGet
	emergencyStopGatewayPokeFn = defaultEmergencyStopGatewayPoke
	emergencyStopHelperPokeFn = pokeEmergencyStopSensorHelper
	emergencyStopAfterCommitFn = defaultEmergencyStopAfterCommit
	enterpriseCmd.AddCommand(newEmergencyStopCommand(true))
	rootCmd.AddCommand(newEmergencyStopCommand(false))
}

type emergencyStopContext struct {
	managed     bool
	store       emergencystop.Store
	auditDBPath string
	cfg         *config.Config
	actor       string
}

func newEmergencyStopCommand(enterpriseOnly bool) *cobra.Command {
	short := "Engage, release or inspect Emergency Stop"
	if enterpriseOnly {
		short = "Engage, release or inspect Emergency Stop (standalone enterprise)"
	}
	annotations := map[string]string{"defenseclaw.skip-daemon-bootstrap": "true"}
	if enterpriseOnly {
		annotations[hookcli.SecureClientAbsentAnnotation] = "true"
	}
	cmd := &cobra.Command{
		Use:   "emergency-stop",
		Short: short,
		Long: `Engage, release or inspect DefenseClaw Emergency Stop ("kill switch").

Emergency Stop enforces immediate, fail-closed halting of AI agent activity
independently of normal guardrail rules and config hot-reloads:

  - deny      Block tool calls, model proxy and ACP requests (hooks/gateway/latch)
  - halt      Also reject ACP sessions and new sandbox starts (and optionally stop running sandboxes)
  - contain   Also freeze matching host agent processes and prevent respawns
  - terminate Gracefully stop then forcefully terminate matching host agent processes

On a standalone managed device, mutating actions require root (Linux/macOS) or
an elevated Administrator/SYSTEM shell (Windows) via the enterprise
emergency-stop subcommands (<engage|release|status|list|events|resync|ingest>).`,
		Annotations:       annotations,
		SilenceUsage:      true,
		PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
		Args:              cobra.ArbitraryArgs,
		RunE: func(c *cobra.Command, args []string) error {
			if len(args) > 0 {
				return fmt.Errorf("unknown subcommand %q for %q%s", args[0], c.CommandPath(), cliusage.DidYouMean(c, args[0]))
			}
			return c.Help()
		},
	}
	cmd.AddCommand(
		newEmergencyStopEngageCommand(enterpriseOnly),
		newEmergencyStopReleaseCommand(enterpriseOnly),
		newEmergencyStopStatusCommand(enterpriseOnly),
		newEmergencyStopListCommand(enterpriseOnly),
		newEmergencyStopEventsCommand(enterpriseOnly),
		newEmergencyStopResyncCommand(enterpriseOnly),
		newEmergencyStopIngestCommand(enterpriseOnly),
	)
	return cmd
}

func resolveEmergencyStopContext(enterpriseOnly, mutating, allowStandardUserStatus bool) (*emergencyStopContext, error) {
	if emergencyStopSecureClientFn() {
		return nil, errors.New("not_supported_secure_client: Emergency Stop is not supported on Secure Client deployments")
	}
	isManaged := emergencyStopManagedHostFn()
	if enterpriseOnly {
		if !emergencyStopPrivilegedFn() {
			return nil, errors.New("enterprise emergency-stop requires root (Linux/macOS) or an elevated Administrator/SYSTEM shell (Windows)")
		}
		if !isManaged {
			return nil, errors.New("this computer is not a standalone managed device; use `defenseclaw emergency-stop` for a per-user install")
		}
	}
	if isManaged {
		if !emergencyStopPrivilegedFn() {
			if allowStandardUserStatus && !mutating {
				return &emergencyStopContext{
					managed: true,
					actor:   currentEmergencyStopActor(),
				}, nil
			}
			return nil, errors.New("this computer has a managed DefenseClaw deployment; an administrator must run `defenseclaw-gateway enterprise emergency-stop`")
		}
		store, auditDB, err := emergencyStopManagedStoreFn()
		if err != nil {
			return nil, err
		}
		loadedCfg := tryLoadEmergencyStopConfig(true)
		if loadedCfg != nil && strings.TrimSpace(loadedCfg.AuditDB) != "" {
			auditDB = loadedCfg.AuditDB
		}
		return &emergencyStopContext{
			managed:     true,
			store:       store,
			auditDBPath: auditDB,
			cfg:         loadedCfg,
			actor:       currentEmergencyStopActor(),
		}, nil
	}

	// OSS per-user install.
	dataDir, loadedCfg, err := emergencyStopOSSDataDirFn()
	if err != nil {
		return nil, err
	}
	auditDB := filepath.Join(dataDir, config.DefaultAuditDBName)
	if loadedCfg != nil && strings.TrimSpace(loadedCfg.AuditDB) != "" {
		auditDB = loadedCfg.AuditDB
	}
	store := emergencystop.NewFileStore(emergencystop.FileStoreOptions{
		Layout: emergencystop.OSSLayout(dataDir),
	})
	return &emergencyStopContext{
		managed:     false,
		store:       store,
		auditDBPath: auditDB,
		cfg:         loadedCfg,
		actor:       currentEmergencyStopActor(),
	}, nil
}

func resolveOSSEmergencyStopDataDir() (string, *config.Config, error) {
	loadedCfg := tryLoadEmergencyStopConfig(false)
	if loadedCfg != nil && strings.TrimSpace(loadedCfg.DataDir) != "" {
		return filepath.Clean(loadedCfg.DataDir), loadedCfg, nil
	}
	if home := strings.TrimSpace(os.Getenv("DEFENSECLAW_HOME")); home != "" {
		return filepath.Clean(home), loadedCfg, nil
	}
	userHome, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(userHome) == "" {
		return "", loadedCfg, fmt.Errorf("resolve DefenseClaw data directory: %w", err)
	}
	return filepath.Join(userHome, ".defenseclaw"), loadedCfg, nil
}

func tryLoadEmergencyStopConfig(managedHost bool) *config.Config {
	if managedHost {
		if err := enterpriseDiscoveryPinManagedEnv(); err != nil {
			return nil
		}
	}
	loaded, err := config.LoadFromFile("")
	if err != nil {
		return nil
	}
	return loaded
}

func currentEmergencyStopActor() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return "local-admin"
}

// ---------------------------------------------------------------------------
// engage
// ---------------------------------------------------------------------------

type emergencyStopActionOutput struct {
	SchemaVersion   int                  `json:"schema_version"`
	Command         string               `json:"command"`
	OK              bool                 `json:"ok"`
	Epoch           uint64               `json:"epoch"`
	DirectiveID     string               `json:"directive_id,omitempty"`
	Mode            string               `json:"mode,omitempty"`
	Scope           *emergencystop.Scope `json:"scope,omitempty"`
	Issuer          string               `json:"issuer,omitempty"`
	Seq             uint64               `json:"seq,omitempty"`
	ActiveCount     int                  `json:"active_count"`
	ReleasedIDs     []string             `json:"released_ids,omitempty"`
	ExpiredIDs      []string             `json:"expired_ids,omitempty"`
	Quarantined     []string             `json:"quarantined,omitempty"`
	StateSHA256     string               `json:"state_sha256,omitempty"`
	GatewayReloaded bool                 `json:"gateway_reloaded"`
	StopSandboxes   bool                 `json:"stop_sandboxes,omitempty"`
	LayerResults    map[string]string    `json:"layer_results,omitempty"`
	Warnings        []string             `json:"warnings,omitempty"`
	Error           string               `json:"error,omitempty"`
}

func newEmergencyStopEngageCommand(enterpriseOnly bool) *cobra.Command {
	var (
		mode          string
		connectors    []string
		users         []string
		uids          []string
		sids          []string
		ttl           string
		reason        string
		id            string
		issuer        string
		stopSandboxes bool
		asJSON        bool
	)
	cmd := &cobra.Command{
		Use:          "engage",
		Short:        "Engage an Emergency Stop directive",
		SilenceUsage: true,
		Annotations:  map[string]string{"defenseclaw.skip-daemon-bootstrap": "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			ectx, err := resolveEmergencyStopContext(enterpriseOnly, true, false)
			if err != nil {
				return emitEmergencyStopError(cmd, asJSON, "engage", err)
			}
			now := emergencyStopNowFn().UTC()
			m := emergencystop.Mode(strings.ToLower(strings.TrimSpace(mode)))
			if m == "" {
				m = emergencystop.ModeDeny
			}
			var ttlSec int64
			ttlStr := strings.TrimSpace(ttl)
			if ttlStr != "" {
				d, derr := time.ParseDuration(ttlStr)
				if derr != nil || d < 0 {
					return emitEmergencyStopError(cmd, asJSON, "engage", fmt.Errorf("invalid --ttl %q", ttlStr))
				}
				if d > 0 && d < time.Second {
					// Whole seconds only: a sub-second TTL would truncate to 0,
					// which means "never expires".
					return emitEmergencyStopError(cmd, asJSON, "engage",
						fmt.Errorf("invalid --ttl %q: the shortest TTL is 1s (omit --ttl or use 0 for a stop that never expires)", ttlStr))
				}
				ttlSec = int64(d / time.Second)
			}
			scope, err := buildEmergencyStopScope(connectors, users, uids, sids)
			if err != nil {
				return emitEmergencyStopError(cmd, asJSON, "engage", err)
			}
			dirID := strings.TrimSpace(id)
			if dirID == "" {
				dirID = emergencystop.NewDirectiveID(now)
			}
			iss := strings.TrimSpace(issuer)
			if iss == "" {
				iss = emergencystop.LocalAdminIssuer
			}
			rsn := strings.TrimSpace(reason)
			if rsn == "" {
				rsn = "operator engaged emergency stop"
			}
			seq, err := emergencystop.NextLocalSeq(ectx.store, iss)
			if err != nil {
				return emitEmergencyStopError(cmd, asJSON, "engage", err)
			}
			dir := &emergencystop.Directive{
				Schema:     emergencystop.DirectiveSchema,
				ID:         dirID,
				Issuer:     iss,
				Seq:        seq,
				Action:     emergencystop.ActionEngage,
				Mode:       m,
				Scope:      scope,
				TTLSeconds: ttlSec,
				Reason:     rsn,
			}
			var enabledPtr *bool
			if ectx.cfg != nil {
				en := ectx.cfg.EmergencyStop.IsEnabled()
				enabledPtr = &en
			}
			gatewayReloaded := false
			applyOpts := emergencystop.ApplyOptions{
				Store:   ectx.store,
				Actor:   ectx.actor,
				Now:     emergencyStopNowFn,
				Enabled: enabledPtr,
				PokeGateway: func(ctx context.Context) error {
					if err := emergencyStopGatewayPokeFn(ctx, ectx.managed, ectx.cfg); err != nil {
						return err
					}
					gatewayReloaded = true
					return nil
				},
				PokeHelper: func(ctx context.Context) error {
					return emergencyStopHelperPokeFn(ctx, ectx.managed)
				},
			}
			if emergencyStopAfterCommitFn != nil {
				applyOpts.AfterStateCommitted = func(ctx context.Context, snap *emergencystop.Snapshot, res *emergencystop.ApplyResult) error {
					return emergencyStopAfterCommitFn(ctx, ectx.managed, stopSandboxes, snap, res)
				}
			}
			res, err := emergencystop.Apply(cmd.Context(), dir, applyOpts)
			if err != nil {
				return emitEmergencyStopError(cmd, asJSON, "engage", err)
			}
			out := &emergencyStopActionOutput{
				SchemaVersion:   emergencyStopCLISchemaVersion,
				Command:         "engage",
				OK:              true,
				Epoch:           res.Epoch,
				DirectiveID:     res.DirectiveID,
				Mode:            string(m),
				Scope:           &scope,
				Issuer:          res.Issuer,
				Seq:             res.Seq,
				ActiveCount:     res.ActiveCount,
				ExpiredIDs:      res.ExpiredIDs,
				StateSHA256:     res.StateSHA256,
				GatewayReloaded: gatewayReloaded,
				StopSandboxes:   stopSandboxes,
				LayerResults:    res.LayerResults,
				Warnings:        res.Warnings,
			}
			return printEmergencyStopOutput(cmd, asJSON, out, func(w io.Writer) {
				fmt.Fprintf(w, "Emergency Stop ENGAGED (id=%s mode=%s epoch=%d active=%d)\n",
					out.DirectiveID, out.Mode, out.Epoch, out.ActiveCount)
				if !out.GatewayReloaded {
					fmt.Fprintln(w, "  Note: gateway reload could not be reached; outage latch is active on disk.")
				}
				for _, warn := range out.Warnings {
					fmt.Fprintf(w, "  Warning: %s\n", warn)
				}
			})
		},
	}
	cmd.Flags().StringVar(&mode, "mode", string(emergencystop.ModeDeny), "enforcement mode: deny, halt, contain, terminate")
	cmd.Flags().StringSliceVar(&connectors, "connector", nil, "limit to connector name(s) (repeatable)")
	cmd.Flags().StringSliceVar(&users, "user", nil, "limit to OS username(s) (repeatable)")
	cmd.Flags().StringSliceVar(&uids, "uid", nil, "limit to POSIX UID(s) (repeatable)")
	cmd.Flags().StringSliceVar(&sids, "sid", nil, "limit to Windows SID(s) (repeatable)")
	cmd.Flags().StringVar(&ttl, "ttl", "", "auto-expiry duration (e.g. 30m, 2h)")
	cmd.Flags().StringVar(&reason, "reason", "", "audit reason for engaging emergency stop")
	cmd.Flags().StringVar(&id, "id", "", "explicit directive ID (auto-generated if omitted)")
	cmd.Flags().StringVar(&issuer, "issuer", emergencystop.LocalAdminIssuer, "directive issuer identifier")
	cmd.Flags().BoolVar(&stopSandboxes, "stop-sandboxes", false, "also stop running matching sandboxes immediately")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print result as JSON")
	return cmd
}

func buildEmergencyStopScope(connectors, users, uids, sids []string) (emergencystop.Scope, error) {
	var cleanConn []string
	var selectors []emergencystop.UserSelector
	seenUID := map[uint32]struct{}{}
	seenSID := map[string]struct{}{}
	seenName := map[string]struct{}{}
	for _, c := range connectors {
		if v := strings.ToLower(strings.TrimSpace(c)); v != "" {
			cleanConn = append(cleanConn, v)
		}
	}
	for _, u := range uids {
		v := strings.TrimSpace(u)
		if v == "" {
			continue
		}
		parsed, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return emergencystop.Scope{}, fmt.Errorf("invalid --uid %q: must be an unsigned 32-bit integer", v)
		}
		uid := uint32(parsed)
		if _, ok := seenUID[uid]; !ok {
			seenUID[uid] = struct{}{}
			selectors = append(selectors, emergencystop.UserSelector{UID: &uid})
		}
	}
	for _, s := range sids {
		v := strings.TrimSpace(s)
		if v == "" {
			continue
		}
		if _, ok := seenSID[v]; !ok {
			seenSID[v] = struct{}{}
			selectors = append(selectors, emergencystop.UserSelector{SID: v})
		}
	}
	for _, u := range users {
		v := strings.TrimSpace(u)
		if v == "" {
			continue
		}
		if _, ok := seenName[v]; !ok {
			seenName[v] = struct{}{}
			selectors = append(selectors, emergencystop.UserSelector{Name: v})
		}
		if rUID, rSID := resolvePlatformUserID(v); rUID != "" {
			if parsed, err := strconv.ParseUint(rUID, 10, 32); err == nil {
				uid := uint32(parsed)
				if _, ok := seenUID[uid]; !ok {
					seenUID[uid] = struct{}{}
					selectors = append(selectors, emergencystop.UserSelector{UID: &uid})
				}
			}
		} else if rSID != "" {
			if _, ok := seenSID[rSID]; !ok {
				seenSID[rSID] = struct{}{}
				selectors = append(selectors, emergencystop.UserSelector{SID: rSID})
			}
		}
	}
	if len(cleanConn) == 0 && len(selectors) == 0 {
		return emergencystop.Scope{All: true}, nil
	}
	return emergencystop.Scope{
		Connectors: cleanConn,
		Users:      selectors,
	}, nil
}

// ---------------------------------------------------------------------------
// release
// ---------------------------------------------------------------------------

func newEmergencyStopReleaseCommand(enterpriseOnly bool) *cobra.Command {
	var (
		ids        []string
		releaseAll bool
		resetStore bool
		reason     string
		issuer     string
		asJSON     bool
	)
	cmd := &cobra.Command{
		Use:          "release",
		Short:        "Release one or all active Emergency Stop directives",
		SilenceUsage: true,
		Annotations:  map[string]string{"defenseclaw.skip-daemon-bootstrap": "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			ectx, err := resolveEmergencyStopContext(enterpriseOnly, true, false)
			if err != nil {
				return emitEmergencyStopError(cmd, asJSON, "release", err)
			}
			if !releaseAll && len(ids) == 0 {
				return emitEmergencyStopError(cmd, asJSON, "release", errors.New("specify --id <directive-id> or --all"))
			}
			if resetStore && !releaseAll {
				return emitEmergencyStopError(cmd, asJSON, "release", errors.New("--reset-store requires --all"))
			}
			now := emergencyStopNowFn().UTC()
			iss := strings.TrimSpace(issuer)
			if iss == "" {
				iss = emergencystop.LocalAdminIssuer
			}
			rsn := strings.TrimSpace(reason)
			if rsn == "" {
				rsn = "operator released emergency stop"
			}
			seq, err := emergencystop.NextLocalSeq(ectx.store, iss)
			if err != nil {
				return emitEmergencyStopError(cmd, asJSON, "release", err)
			}
			dir := &emergencystop.Directive{
				Schema:     emergencystop.DirectiveSchema,
				ID:         emergencystop.NewDirectiveID(now),
				Issuer:     iss,
				Seq:        seq,
				Action:     emergencystop.ActionRelease,
				Reason:     rsn,
				ReleaseIDs: ids,
			}
			if releaseAll {
				dir.Scope = emergencystop.Scope{All: true}
			}
			gatewayReloaded := false
			applyOpts := emergencystop.ApplyOptions{
				Store:      ectx.store,
				Actor:      ectx.actor,
				Now:        emergencyStopNowFn,
				ResetStore: resetStore,
				PokeGateway: func(ctx context.Context) error {
					if err := emergencyStopGatewayPokeFn(ctx, ectx.managed, ectx.cfg); err != nil {
						return err
					}
					gatewayReloaded = true
					return nil
				},
				PokeHelper: func(ctx context.Context) error {
					return emergencyStopHelperPokeFn(ctx, ectx.managed)
				},
			}
			if emergencyStopAfterCommitFn != nil {
				applyOpts.AfterStateCommitted = func(ctx context.Context, snap *emergencystop.Snapshot, res *emergencystop.ApplyResult) error {
					return emergencyStopAfterCommitFn(ctx, ectx.managed, false, snap, res)
				}
			}
			res, err := emergencystop.Apply(cmd.Context(), dir, applyOpts)
			if err != nil {
				return emitEmergencyStopError(cmd, asJSON, "release", err)
			}
			out := &emergencyStopActionOutput{
				SchemaVersion:   emergencyStopCLISchemaVersion,
				Command:         "release",
				OK:              true,
				Epoch:           res.Epoch,
				DirectiveID:     res.DirectiveID,
				Issuer:          res.Issuer,
				Seq:             res.Seq,
				ActiveCount:     res.ActiveCount,
				ReleasedIDs:     res.ReleasedIDs,
				ExpiredIDs:      res.ExpiredIDs,
				Quarantined:     res.Quarantined,
				StateSHA256:     res.StateSHA256,
				GatewayReloaded: gatewayReloaded,
				LayerResults:    res.LayerResults,
				Warnings:        res.Warnings,
			}
			return printEmergencyStopOutput(cmd, asJSON, out, func(w io.Writer) {
				fmt.Fprintf(w, "Emergency Stop RELEASED (epoch=%d released=%d remaining=%d)\n",
					out.Epoch, len(out.ReleasedIDs), out.ActiveCount)
				if len(out.Quarantined) > 0 {
					fmt.Fprintf(w, "  Quarantined corrupt files: %s\n", strings.Join(out.Quarantined, ", "))
				}
				for _, warn := range out.Warnings {
					fmt.Fprintf(w, "  Warning: %s\n", warn)
				}
			})
		},
	}
	cmd.Flags().StringSliceVar(&ids, "id", nil, "directive ID(s) to release (repeatable)")
	cmd.Flags().BoolVar(&releaseAll, "all", false, "release all active emergency-stop directives")
	cmd.Flags().BoolVar(&resetStore, "reset-store", false, "quarantine corrupt state/latch while preserving anti-replay floors (requires --all)")
	cmd.Flags().StringVar(&reason, "reason", "", "audit reason for releasing emergency stop")
	cmd.Flags().StringVar(&issuer, "issuer", emergencystop.LocalAdminIssuer, "directive issuer identifier")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print result as JSON")
	return cmd
}
