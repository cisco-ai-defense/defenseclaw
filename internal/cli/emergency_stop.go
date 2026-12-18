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
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/cliusage"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop/latch"
	"github.com/defenseclaw/defenseclaw/internal/hookcli"
	"github.com/defenseclaw/defenseclaw/internal/managed"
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
an elevated Administrator/SYSTEM shell (Windows) via:
  defenseclaw-gateway enterprise emergency-stop <engage|release|status|list|events|resync>`,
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

// ---------------------------------------------------------------------------
// status & list
// ---------------------------------------------------------------------------

type emergencyStopStatusOutput struct {
	SchemaVersion    int                             `json:"schema_version"`
	Command          string                          `json:"command"`
	OK               bool                            `json:"ok"`
	Engaged          bool                            `json:"engaged"`
	Invalid          bool                            `json:"invalid"`
	InvalidReason    string                          `json:"invalid_reason,omitempty"`
	Epoch            uint64                          `json:"epoch"`
	ActiveCount      int                             `json:"active_count"`
	GatewayReachable bool                            `json:"gateway_reachable"`
	Degraded         bool                            `json:"degraded"`
	LatchExisted     bool                            `json:"latch_existed,omitempty"`
	LatchEpoch       uint64                          `json:"latch_epoch,omitempty"`
	LatchEntries     []latch.Entry                   `json:"latch_entries,omitempty"`
	Directives       []emergencystop.ActiveDirective `json:"directives,omitempty"`
	Floors           map[string]uint64               `json:"floors,omitempty"`
	RawGateway       map[string]any                  `json:"gateway,omitempty"`
	Error            string                          `json:"error,omitempty"`
}

func newEmergencyStopStatusCommand(enterpriseOnly bool) *cobra.Command {
	var (
		verbose bool
		asJSON  bool
	)
	cmd := &cobra.Command{
		Use:          "status",
		Short:        "Show current Emergency Stop status (falls back to on-disk state if gateway is unreachable)",
		SilenceUsage: true,
		Annotations:  map[string]string{"defenseclaw.skip-daemon-bootstrap": "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			ectx, err := resolveEmergencyStopContext(enterpriseOnly, false, true)
			if err != nil {
				return emitEmergencyStopError(cmd, asJSON, "status", err)
			}
			out := collectEmergencyStopStatus(cmd.Context(), ectx, "status", verbose)
			return printEmergencyStopOutput(cmd, asJSON, out, func(w io.Writer) {
				printEmergencyStopStatusText(w, out, verbose)
			})
		},
	}
	cmd.Flags().BoolVar(&verbose, "verbose", false, "include active directives, latch entries and issuer sequence floors")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print status as JSON")
	return cmd
}

func newEmergencyStopListCommand(enterpriseOnly bool) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:          "list",
		Short:        "List active Emergency Stop directives",
		SilenceUsage: true,
		Annotations:  map[string]string{"defenseclaw.skip-daemon-bootstrap": "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			ectx, err := resolveEmergencyStopContext(enterpriseOnly, false, false)
			if err != nil {
				return emitEmergencyStopError(cmd, asJSON, "list", err)
			}
			out := collectEmergencyStopStatus(cmd.Context(), ectx, "list", true)
			return printEmergencyStopOutput(cmd, asJSON, out, func(w io.Writer) {
				if out.Invalid {
					fmt.Fprintf(w, "STATE INVALID (fail-closed): %s\n", out.InvalidReason)
					return
				}
				if len(out.Directives) == 0 {
					fmt.Fprintln(w, "No active Emergency Stop directives.")
					return
				}
				for _, ad := range out.Directives {
					exp := "none"
					if ad.ExpiresAtUnix > 0 {
						exp = time.Unix(ad.ExpiresAtUnix, 0).UTC().Format(time.RFC3339)
					}
					fmt.Fprintf(w, "- %s  mode=%s  scope=%s  issuer=%s#%d  expires=%s  reason=%q\n",
						ad.Directive.ID, ad.Directive.Mode, formatScopeSummary(ad.Directive.Scope),
						ad.Directive.Issuer, ad.Directive.Seq, exp, ad.Directive.Reason)
				}
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print directives as JSON")
	return cmd
}

func collectEmergencyStopStatus(ctx context.Context, ectx *emergencyStopContext, command string, verbose bool) *emergencyStopStatusOutput {
	out := &emergencyStopStatusOutput{
		SchemaVersion: emergencyStopCLISchemaVersion,
		Command:       command,
		OK:            true,
	}
	// First try live gateway status.
	var gwBody map[string]any
	if err := emergencyStopGatewayGetFn(ctx, ectx.managed, ectx.cfg, &gwBody); err == nil && gwBody != nil {
		out.GatewayReachable = true
		if active, ok := gwBody["active"].(bool); ok {
			out.Engaged = active
		} else if engaged, ok := gwBody["engaged"].(bool); ok {
			out.Engaged = engaged
		}
		out.Invalid, _ = gwBody["invalid"].(bool)
		out.InvalidReason, _ = gwBody["invalid_reason"].(string)
		if v, ok := gwBody["epoch"].(float64); ok && v >= 0 {
			out.Epoch = uint64(v)
		}
		if dirs, ok := gwBody["active_directives"].([]any); ok {
			out.ActiveCount = len(dirs)
		} else if v, ok := gwBody["active_count"].(float64); ok && v >= 0 {
			out.ActiveCount = int(v)
		}
		if verbose {
			out.RawGateway = gwBody
		}
	} else {
		out.GatewayReachable = false
		out.Degraded = true
	}

	// Enrich (or compute degraded view) from local store when accessible.
	if ectx.store != nil {
		now := emergencyStopNowFn().UTC()
		snap, ls := emergencystop.LoadSnapshot(ectx.store, now)
		out.LatchExisted = ls.LatchExisted
		out.LatchEpoch = ls.LatchEpoch
		if doc, existed, lerr := ectx.store.ReadLatch(); lerr == nil && existed {
			out.LatchEntries = doc.Entries
		}
		if !out.GatewayReachable {
			out.Epoch = ls.StateEpoch
			out.Invalid = ls.Invalid
			out.InvalidReason = ls.InvalidReason
			if snap != nil {
				out.Engaged = snap.HasActiveAt(now) || snap.Invalid
				out.ActiveCount = len(snap.ActiveDirectives(now))
			}
		}
		if verbose && snap != nil {
			out.Directives = snap.ActiveDirectives(now)
		}
		if verbose {
			if st, existed, serr := ectx.store.LoadState(); serr == nil && existed && st != nil {
				out.Floors = st.Floors
			}
		}
	}
	if ectx.store == nil && ectx.managed && !out.GatewayReachable {
		applyManagedLatchStatus(out, emergencyStopNowFn().UTC())
	}
	return out
}

// defaultEmergencyStopManagedLatch is the standalone managed outage latch
// and how to trust it: root-owned and not group/world-writable on Unix,
// managed.ValidateTrustedFilePath on Windows (as the ACP guard reads it).
func defaultEmergencyStopManagedLatch() (string, latch.Options) {
	layout, err := managed.StandaloneLayoutFor(runtime.GOOS)
	if err != nil {
		return "", latch.Options{}
	}
	if runtime.GOOS == "windows" {
		return layout.EmergencyStopLatchPath, latch.Options{
			TrustCheck: func(p string) error { return managed.ValidateTrustedFilePath(p, "emergency-stop latch") },
		}
	}
	return layout.EmergencyStopLatchPath, latch.Options{RequireTrustedOwner: true}
}

// applyManagedLatchStatus fills the degraded status of a standard user on a
// managed host while the gateway is down. The root-only store is out of
// reach, but the public zero-PII latch the hooks read says whether a stop
// holds: present with an unexpired line is ENGAGED; present but corrupt or
// untrusted is INVALID (the hooks fail closed on it too); absent is
// DISENGAGED.
func applyManagedLatchStatus(out *emergencyStopStatusOutput, now time.Time) {
	path, opts := emergencyStopManagedLatchFn()
	if path == "" {
		return
	}
	doc, existed, err := latch.ReadFile(path, opts)
	out.LatchExisted = existed
	if !existed {
		return
	}
	if err != nil {
		out.Invalid, out.Engaged = true, true
		out.InvalidReason = "emergency-stop latch is unreadable or untrusted: " + err.Error()
		return
	}
	out.Epoch, out.LatchEpoch = doc.Epoch, doc.Epoch
	out.LatchEntries = doc.Entries
	active := 0
	for _, e := range doc.Entries {
		if e.ExpiresAtUnix == 0 || now.Unix() < e.ExpiresAtUnix {
			active++
		}
	}
	out.Engaged = active > 0
	out.ActiveCount = active
}

func printEmergencyStopStatusText(w io.Writer, out *emergencyStopStatusOutput, verbose bool) {
	stateLabel := "DISENGAGED"
	switch {
	case out.Invalid:
		stateLabel = "INVALID (FAIL-CLOSED)"
	case out.Engaged:
		stateLabel = "ENGAGED"
	}
	fmt.Fprintf(w, "Emergency Stop: %s (epoch=%d active=%d)\n", stateLabel, out.Epoch, out.ActiveCount)
	if out.Degraded {
		fmt.Fprintln(w, "  View: degraded (gateway unreachable; read directly from on-disk store)")
	} else {
		fmt.Fprintln(w, "  View: live (gateway reachable)")
	}
	if out.Invalid && out.InvalidReason != "" {
		fmt.Fprintf(w, "  Invalid reason: %s\n", out.InvalidReason)
		fmt.Fprintln(w, "  Recover with: release --all --reset-store")
	}
	if verbose {
		fmt.Fprintf(w, "  Outage latch: present=%v epoch=%d\n", out.LatchExisted, out.LatchEpoch)
		for _, ad := range out.Directives {
			exp := "none"
			if ad.ExpiresAtUnix > 0 {
				exp = time.Unix(ad.ExpiresAtUnix, 0).UTC().Format(time.RFC3339)
			}
			fmt.Fprintf(w, "  Directive %s: mode=%s scope=%s issuer=%s#%d expires=%s reason=%q\n",
				ad.Directive.ID, ad.Directive.Mode, formatScopeSummary(ad.Directive.Scope),
				ad.Directive.Issuer, ad.Directive.Seq, exp, ad.Directive.Reason)
		}
		if len(out.Floors) > 0 {
			issuers := make([]string, 0, len(out.Floors))
			for k := range out.Floors {
				issuers = append(issuers, k)
			}
			sort.Strings(issuers)
			var parts []string
			for _, k := range issuers {
				parts = append(parts, fmt.Sprintf("%s=%d", k, out.Floors[k]))
			}
			fmt.Fprintf(w, "  Issuer floors: %s\n", strings.Join(parts, ", "))
		}
	}
}

func formatScopeSummary(s emergencystop.Scope) string {
	if s.All {
		return "all"
	}
	var parts []string
	if len(s.Connectors) > 0 {
		parts = append(parts, "connectors="+strings.Join(s.Connectors, ","))
	}
	if len(s.Users) > 0 {
		var names, uids, sids []string
		for _, u := range s.Users {
			switch {
			case u.Name != "":
				names = append(names, u.Name)
			case u.UID != nil:
				uids = append(uids, strconv.FormatUint(uint64(*u.UID), 10))
			case u.SID != "":
				sids = append(sids, u.SID)
			}
		}
		if len(names) > 0 {
			parts = append(parts, "users="+strings.Join(names, ","))
		}
		if len(uids) > 0 {
			parts = append(parts, "uids="+strings.Join(uids, ","))
		}
		if len(sids) > 0 {
			parts = append(parts, "sids="+strings.Join(sids, ","))
		}
	}
	if len(s.Groups) > 0 {
		parts = append(parts, "groups="+strings.Join(s.Groups, ","))
	}
	if len(s.Profiles) > 0 {
		parts = append(parts, "profiles="+strings.Join(s.Profiles, ","))
	}
	if len(parts) == 0 {
		return "scoped"
	}
	return strings.Join(parts, " ")
}

// ---------------------------------------------------------------------------
// events
// ---------------------------------------------------------------------------

type emergencyStopEventView struct {
	Timestamp string `json:"timestamp"`
	Action    string `json:"action"`
	Severity  string `json:"severity"`
	Actor     string `json:"actor,omitempty"`
	Target    string `json:"target,omitempty"`
	Outcome   string `json:"outcome,omitempty"`
	Details   string `json:"details,omitempty"`
}

type emergencyStopEventsOutput struct {
	SchemaVersion int                      `json:"schema_version"`
	Command       string                   `json:"command"`
	OK            bool                     `json:"ok"`
	Events        []emergencyStopEventView `json:"events"`
	Error         string                   `json:"error,omitempty"`
}

func newEmergencyStopEventsCommand(enterpriseOnly bool) *cobra.Command {
	var (
		limit  int
		asJSON bool
	)
	cmd := &cobra.Command{
		Use:          "events",
		Short:        "Show recent Emergency Stop audit events",
		SilenceUsage: true,
		Annotations:  map[string]string{"defenseclaw.skip-daemon-bootstrap": "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			ectx, err := resolveEmergencyStopContext(enterpriseOnly, false, false)
			if err != nil {
				return emitEmergencyStopError(cmd, asJSON, "events", err)
			}
			if limit <= 0 {
				limit = 50
			}
			if limit > 500 {
				limit = 500
			}
			events, err := loadEmergencyStopAuditEvents(ectx.auditDBPath, limit)
			if err != nil {
				return emitEmergencyStopError(cmd, asJSON, "events", err)
			}
			out := &emergencyStopEventsOutput{
				SchemaVersion: emergencyStopCLISchemaVersion,
				Command:       "events",
				OK:            true,
				Events:        events,
			}
			return printEmergencyStopOutput(cmd, asJSON, out, func(w io.Writer) {
				if len(out.Events) == 0 {
					fmt.Fprintln(w, "No Emergency Stop events recorded.")
					return
				}
				for _, ev := range out.Events {
					fmt.Fprintf(w, "%s  %-24s  %-8s  target=%s  %s\n",
						ev.Timestamp, ev.Action, ev.Severity, ev.Target, ev.Details)
				}
			})
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 50, "maximum number of events to return (1-500)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print events as JSON")
	return cmd
}

func loadEmergencyStopAuditEvents(dbPath string, limit int) ([]emergencyStopEventView, error) {
	if strings.TrimSpace(dbPath) == "" {
		return []emergencyStopEventView{}, nil
	}
	if _, err := os.Stat(dbPath); errors.Is(err, os.ErrNotExist) {
		return []emergencyStopEventView{}, nil
	}
	store, err := audit.NewStore(dbPath)
	if err != nil {
		return nil, fmt.Errorf("open audit database %s: %w", dbPath, err)
	}
	defer func() { _ = store.Close() }()
	// Fetch a generous window and filter emergency-stop-* rows.
	scanLimit := limit * 10
	if scanLimit < 500 {
		scanLimit = 500
	}
	if scanLimit > 5000 {
		scanLimit = 5000
	}
	rows, err := store.ListEvents(scanLimit)
	if err != nil {
		return nil, err
	}
	out := make([]emergencyStopEventView, 0, limit)
	for _, r := range rows {
		if !strings.HasPrefix(r.Action, "emergency-stop-") && !strings.Contains(r.Details, "EMERGENCY-STOP") {
			continue
		}
		out = append(out, emergencyStopEventView{
			Timestamp: r.Timestamp.UTC().Format(time.RFC3339),
			Action:    r.Action,
			Severity:  r.Severity,
			Actor:     r.Actor,
			Target:    r.Target,
			Details:   r.Details,
		})
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// resync
// ---------------------------------------------------------------------------

func newEmergencyStopResyncCommand(enterpriseOnly bool) *cobra.Command {
	var (
		issuer    string
		acceptSeq uint64
		asJSON    bool
	)
	cmd := &cobra.Command{
		Use:          "resync",
		Short:        "Advance an issuer's anti-replay sequence floor after a chained sequence gap",
		SilenceUsage: true,
		Annotations:  map[string]string{"defenseclaw.skip-daemon-bootstrap": "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			ectx, err := resolveEmergencyStopContext(enterpriseOnly, true, false)
			if err != nil {
				return emitEmergencyStopError(cmd, asJSON, "resync", err)
			}
			iss := strings.TrimSpace(issuer)
			if iss == "" {
				return emitEmergencyStopError(cmd, asJSON, "resync", errors.New("--issuer is required"))
			}
			epoch, err := emergencystop.ResyncFloor(cmd.Context(), ectx.store, iss, acceptSeq, ectx.actor, emergencyStopNowFn().UTC())
			if err != nil {
				return emitEmergencyStopError(cmd, asJSON, "resync", err)
			}
			gatewayReloaded := emergencyStopGatewayPokeFn(cmd.Context(), ectx.managed, ectx.cfg) == nil
			out := &emergencyStopActionOutput{
				SchemaVersion:   emergencyStopCLISchemaVersion,
				Command:         "resync",
				OK:              true,
				Epoch:           epoch,
				Issuer:          iss,
				Seq:             acceptSeq,
				GatewayReloaded: gatewayReloaded,
			}
			return printEmergencyStopOutput(cmd, asJSON, out, func(w io.Writer) {
				fmt.Fprintf(w, "Emergency Stop issuer floor resynced (issuer=%s floor=%d epoch=%d)\n", iss, acceptSeq, epoch)
			})
		},
	}
	cmd.Flags().StringVar(&issuer, "issuer", "", "issuer identifier whose sequence floor to advance (required)")
	cmd.Flags().Uint64Var(&acceptSeq, "accept-seq", 0, "new anti-replay floor sequence number (cannot lower floor)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print result as JSON")
	return cmd
}

// ---------------------------------------------------------------------------
// Gateway HTTP helpers & output formatting
// ---------------------------------------------------------------------------

func defaultEmergencyStopGatewayGet(ctx context.Context, managedHost bool, loadedCfg *config.Config, out any) error {
	if managedHost {
		_, err := enterpriseGatewayGet(emergencyStopGatewayAPIPath, out)
		return err
	}
	return ossEmergencyStopGatewayRequest(ctx, http.MethodGet, emergencyStopGatewayAPIPath, loadedCfg, nil, out)
}

func defaultEmergencyStopGatewayPoke(ctx context.Context, managedHost bool, loadedCfg *config.Config) error {
	if managedHost {
		var ignored map[string]any
		_, err := enterpriseGatewayPost(emergencyStopReloadAPIPath, []byte(`{}`), &ignored)
		return err
	}
	return ossEmergencyStopGatewayRequest(ctx, http.MethodPost, emergencyStopReloadAPIPath, loadedCfg, []byte(`{}`), nil)
}

func ossEmergencyStopGatewayRequest(ctx context.Context, method, path string, loadedCfg *config.Config, body []byte, out any) error {
	host := "127.0.0.1"
	port := 18970
	var token string
	if loadedCfg != nil {
		if h := gatewayClientHost(loadedCfg); h != "" {
			host = h
		}
		if loadedCfg.Gateway.APIPort > 0 {
			port = loadedCfg.Gateway.APIPort
		}
		token = daemonGatewayToken(loadedCfg)
		if token == "" {
			token = strings.TrimSpace(loadedCfg.Gateway.ResolvedToken())
		}
	}
	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, "http://"+net.JoinHostPort(host, strconv.Itoa(port))+path, r)
	if err != nil {
		return err
	}
	if method != http.MethodGet {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-DefenseClaw-Client", "defenseclaw-gateway-cli")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-DefenseClaw-Token", token)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("gateway answered HTTP %d", resp.StatusCode)
	}
	if out != nil {
		return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
	}
	return nil
}

func printEmergencyStopOutput(cmd *cobra.Command, asJSON bool, payload any, textFn func(io.Writer)) error {
	w := cmd.OutOrStdout()
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}
	textFn(w)
	return nil
}

func emitEmergencyStopError(cmd *cobra.Command, asJSON bool, command string, err error) error {
	if asJSON {
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		_ = enc.Encode(&emergencyStopActionOutput{
			SchemaVersion: emergencyStopCLISchemaVersion,
			Command:       command,
			OK:            false,
			Error:         err.Error(),
		})
	}
	return err
}
