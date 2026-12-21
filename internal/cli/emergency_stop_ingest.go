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
	"path/filepath"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/enterprisebundle"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// Test seams for `emergency-stop ingest`.
var (
	emergencyStopAnchorsPathFn                           = defaultEmergencyStopAnchorsPath
	emergencyStopAnchorsTrustFn emergencystop.TrustCheck = func(path, _ string) error {
		return enterprisebundle.TrustAnchorFile(path)
	}
	// emergencyStopInboxTrustFn checks the inbox folder and every folder
	// above it before a drain reads an entry: root/SYSTEM or the service
	// account owns them and no standard user can write them.
	emergencyStopInboxTrustFn emergencystop.TrustCheck = managed.ValidateTrustedRuntimeDir
	// emergencyStopManagedStoreTrustFn checks state.json and the latch before
	// the managed CLI store reads them (the gateway and the sensor helper
	// read the same files with the same check).
	emergencyStopManagedStoreTrustFn emergencystop.TrustCheck = managed.ValidateTrustedFilePath
	// emergencyStopIngestContextFn resolves the ingest verb's context.
	emergencyStopIngestContextFn = resolveEmergencyStopContext
)

// defaultEmergencyStopAnchorsPath is <etc>/trust/emergency-stop-anchors.json
// of the standalone layout, next to the bundle trust anchors MDM installs.
func defaultEmergencyStopAnchorsPath() (string, error) {
	bundleAnchors, err := enterprisebundle.AnchorsPath(runtime.GOOS)
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(bundleAnchors), emergencystop.SignedAnchorsFileName), nil
}

type emergencyStopIngestOutput struct {
	SchemaVersion   int                           `json:"schema_version"`
	Command         string                        `json:"command"`
	OK              bool                          `json:"ok"`
	Source          string                        `json:"source"`
	AnchorsPath     string                        `json:"anchors_path,omitempty"`
	InboxDir        string                        `json:"inbox_dir,omitempty"`
	Applied         int                           `json:"applied"`
	Rejected        int                           `json:"rejected"`
	Deferred        int                           `json:"deferred"`
	Remaining       int                           `json:"remaining"`
	GatewayReloaded bool                          `json:"gateway_reloaded"`
	Receipts        []emergencystop.IngestReceipt `json:"receipts"`
	Code            string                        `json:"code,omitempty"`
	Error           string                        `json:"error,omitempty"`
}

// newEmergencyStopIngestCommand is `emergency-stop ingest`: verify and apply
// signed emergency-stop-signed-v1 directives from one file (--file) or the
// signed drop-in inbox (--inbox, run by the systemd path unit, the launchd
// WatchPaths job and the Windows guardian).
func newEmergencyStopIngestCommand(enterpriseOnly bool) *cobra.Command {
	var (
		file        string
		inbox       bool
		anchorsPath string
		asJSON      bool
	)
	cmd := &cobra.Command{
		Use:   "ingest",
		Short: "Verify and apply signed Emergency Stop directives (one file or the drop-in inbox)",
		Long: `Verify and apply signed Emergency Stop directives (emergency-stop-signed-v1).

Each envelope must be signed (Ed25519 or ECDSA P-256) by a key in the
emergency-stop trust anchors (default <etc>/trust/emergency-stop-anchors.json)
whose purposes cover the directive action (engage or release) and whose
issuers include the directive issuer. Signed issuers must chain their
sequence numbers (prev_seq) and every directive must carry not_after.

  --file PATH  verify and apply one envelope; the file is left in place
  --inbox      drain the drop-in inbox: applied envelopes move to processed/,
               refused ones to rejected/, each with a .receipt.json; the drain
               summary is written to inbox-receipt.json. The inbox accepts
               directives only when emergency_stop.signed_inbox is true.

Standalone managed devices only; requires root (Linux/macOS) or an elevated
Administrator/SYSTEM shell (Windows).`,
		SilenceUsage: true,
		Annotations:  map[string]string{"defenseclaw.skip-daemon-bootstrap": "true"},
		Args:         cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			file = strings.TrimSpace(file)
			if (file == "") == !inbox {
				return emitEmergencyStopError(cmd, asJSON, "ingest", errors.New("set exactly one of --file or --inbox"))
			}
			ectx, err := emergencyStopIngestContextFn(enterpriseOnly, true, false)
			if err != nil {
				return emitEmergencyStopError(cmd, asJSON, "ingest", err)
			}
			if !ectx.managed {
				return emitEmergencyStopError(cmd, asJSON, "ingest", errors.New("not_supported_unmanaged: signed Emergency Stop ingest requires a standalone managed device"))
			}
			out, runErr := runEmergencyStopIngest(cmd.Context(), ectx, file, inbox, anchorsPath)
			if perr := printEmergencyStopOutput(cmd, asJSON, out, func(w io.Writer) { printEmergencyStopIngestText(w, out) }); perr != nil && runErr == nil {
				runErr = perr
			}
			return runErr
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "ingest one signed directive envelope file")
	cmd.Flags().BoolVar(&inbox, "inbox", false, "drain the signed drop-in inbox")
	cmd.Flags().StringVar(&anchorsPath, "anchors", "", "emergency-stop trust anchors file (default <etc>/trust/"+emergencystop.SignedAnchorsFileName+")")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the ingest receipts as JSON")
	return cmd
}

// emergencyStopInboxRefusal is why the inbox refuses every entry (nil: it
// verifies each one): config.yaml could not be loaded, the signed inbox is
// off in config, or the trust anchors could not be loaded. The inbox is
// opt-in, so it fails closed: an unreadable or malformed config.yaml cannot
// confirm emergency_stop.signed_inbox and refuses every entry. A refused
// inbox is still drained into rejected/ so a trigger never re-fires on the
// same file.
func emergencyStopInboxRefusal(cfg *config.Config, anchorsErr error) error {
	if cfg == nil {
		return fmt.Errorf("%w: config.yaml could not be loaded, so emergency_stop.signed_inbox cannot be confirmed; fix the config to accept drop-in directives", emergencystop.ErrSignedInboxDisabled)
	}
	if !cfg.EmergencyStop.SignedInbox {
		return fmt.Errorf("%w: set emergency_stop.signed_inbox: true to accept drop-in directives", emergencystop.ErrSignedInboxDisabled)
	}
	return anchorsErr
}

// runEmergencyStopIngest verifies and applies one file or drains the inbox
// of ectx's managed store. The returned output is always non-nil.
func runEmergencyStopIngest(ctx context.Context, ectx *emergencyStopContext, file string, inbox bool, anchorsFlag string) (*emergencyStopIngestOutput, error) {
	out := &emergencyStopIngestOutput{
		SchemaVersion: emergencyStopCLISchemaVersion,
		Command:       "ingest",
		Source:        "file",
		Receipts:      []emergencystop.IngestReceipt{},
	}
	if inbox {
		out.Source = "inbox"
	}
	fail := func(err error) (*emergencyStopIngestOutput, error) {
		out.OK = false
		out.Code = emergencystop.ErrorCode(err)
		out.Error = err.Error()
		return out, err
	}
	if ectx == nil || ectx.store == nil {
		return fail(errors.New("emergency-stop store is not available"))
	}
	anchorsPath := strings.TrimSpace(anchorsFlag)
	if anchorsPath == "" {
		p, err := emergencyStopAnchorsPathFn()
		if err != nil {
			return fail(fmt.Errorf("%w: resolve trust anchor path: %v", emergencystop.ErrAnchorsMissing, err))
		}
		anchorsPath = p
	}
	out.AnchorsPath = anchorsPath
	anchors, anchorsErr := emergencystop.LoadSignedAnchors(anchorsPath, emergencyStopAnchorsTrustFn)

	var enabledPtr *bool
	if ectx.cfg != nil {
		en := ectx.cfg.EmergencyStop.IsEnabled()
		enabledPtr = &en
	}
	opts := emergencystop.IngestOptions{
		Store:   ectx.store,
		Anchors: anchors,
		Actor:   ectx.actor,
		Now:     emergencyStopNowFn,
		Enabled: enabledPtr,
		PokeGateway: func(ctx context.Context) error {
			if err := emergencyStopGatewayPokeFn(ctx, ectx.managed, ectx.cfg); err != nil {
				return err
			}
			out.GatewayReloaded = true
			return nil
		},
		PokeHelper: func(ctx context.Context) error {
			return emergencyStopHelperPokeFn(ctx, ectx.managed)
		},
	}
	if emergencyStopAfterCommitFn != nil {
		opts.AfterStateCommitted = func(ctx context.Context, snap *emergencystop.Snapshot, res *emergencystop.ApplyResult) error {
			return emergencyStopAfterCommitFn(ctx, ectx.managed, false, snap, res)
		}
	}

	if !inbox {
		if anchorsErr != nil {
			return fail(anchorsErr)
		}
		rec, err := emergencystop.IngestFile(ctx, file, opts)
		if rec != nil {
			out.Receipts = append(out.Receipts, *rec)
			countEmergencyStopIngestOutcome(out, rec.Outcome)
		}
		if err != nil {
			return fail(err)
		}
		out.OK = true
		return out, nil
	}

	out.InboxDir = ectx.store.Layout().InboxDir
	opts.RefuseAll = emergencyStopInboxRefusal(ectx.cfg, anchorsErr)
	// A managed inbox is drained by root/SYSTEM: refuse to read one a
	// standard user could write or swap (the drain fails, entries stay).
	if ectx.managed {
		opts.TrustCheck = emergencyStopInboxTrustFn
	}
	res, err := emergencystop.IngestInboxDir(ctx, opts)
	if res != nil {
		out.Applied = res.Applied
		out.Rejected = res.Rejected
		out.Deferred = res.Deferred
		out.Remaining = res.Remaining
		out.Receipts = append(out.Receipts, res.Receipts...)
	}
	if err != nil {
		return fail(err)
	}
	// Refused entries are handled outcomes (archived with a receipt), not a
	// failed drain: a failed oneshot would only make the trigger noisier.
	out.OK = true
	if opts.RefuseAll != nil {
		out.Code = emergencystop.ErrorCode(opts.RefuseAll)
	}
	return out, nil
}

func countEmergencyStopIngestOutcome(out *emergencyStopIngestOutput, outcome string) {
	switch outcome {
	case emergencystop.IngestApplied:
		out.Applied++
	case emergencystop.IngestDeferred:
		out.Deferred++
	default:
		out.Rejected++
	}
}

func printEmergencyStopIngestText(w io.Writer, out *emergencyStopIngestOutput) {
	fmt.Fprintf(w, "Emergency Stop ingest (%s): applied=%d rejected=%d deferred=%d remaining=%d\n",
		out.Source, out.Applied, out.Rejected, out.Deferred, out.Remaining)
	for _, r := range out.Receipts {
		switch r.Outcome {
		case emergencystop.IngestApplied:
			fmt.Fprintf(w, "  applied   %s  %s %s (issuer=%s seq=%d key=%s epoch=%d active=%d)\n",
				r.Source, r.Action, r.DirectiveID, r.Issuer, r.Seq, r.KeyID, r.Epoch, r.ActiveCount)
		default:
			fmt.Fprintf(w, "  %-9s %s  %s: %s\n", r.Outcome, r.Source, r.Code, r.Error)
		}
		for _, warn := range r.Warnings {
			fmt.Fprintf(w, "    Warning: %s\n", warn)
		}
	}
	if out.Applied > 0 && !out.GatewayReloaded {
		fmt.Fprintln(w, "  Note: gateway reload could not be reached; outage latch is active on disk.")
	}
	if out.Error != "" {
		fmt.Fprintf(w, "  Error: %s\n", out.Error)
	}
}

// emergencyStopInboxEventPath reports whether an fsnotify event path is an
// entry of the signed inbox folder inboxDir ("" watches no inbox). Windows
// paths compare case-insensitively.
func emergencyStopInboxEventPath(name, inboxDir string) bool {
	if name == "" || inboxDir == "" {
		return false
	}
	dir := filepath.Clean(inboxDir)
	parent := filepath.Dir(filepath.Clean(name))
	if runtime.GOOS == "windows" {
		return strings.EqualFold(parent, dir)
	}
	return parent == dir
}
