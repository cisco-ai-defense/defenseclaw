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
	"runtime"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/enterpriseunix"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/harness"
)

// emergencyStopSandboxesBudget bounds the whole sandbox fan-out of one
// engage: a MicroVM's synced stop takes up to a few minutes, the accounts
// stop a few at once.
const emergencyStopSandboxesBudget = 8 * time.Minute

// emergencyStopSandboxLayerKey is the ApplyResult.LayerResults key of the
// sandbox layer.
const emergencyStopSandboxLayerKey = emergencystop.LayerSandbox

// emergencyStopManagedSandboxesFn is the managed fan-out; tests replace it.
var emergencyStopManagedSandboxesFn = func(ctx context.Context, opts enterpriseunix.EmergencyStopSandboxesOptions) (enterpriseunix.EmergencyStopSandboxesResult, error) {
	return enterpriseunix.EmergencyStopSandboxesOnHost(ctx, runtime.GOOS, appVersion, opts)
}

// emergencyStopSandboxesAfterCommit is the engage's sandbox step
// (emergencyStopAfterCommitFn), run once the new state is committed and
// the gateway was poked. Only `--stop-sandboxes` asks for it, and only an
// engage.
//
// On a standalone managed Linux or macOS host it stops, through each
// account's own sandbox daemon, the running sandboxes of every account an
// active directive covers (enterpriseunix.EmergencyStopSandboxesOnHost), so
// they stop even while the gateway is down; a running gateway suspends and
// stops them on its own as well (Layer 3). The fan-out works per account:
// a covered account's sandboxes all stop, whatever their connector, a
// directive scoped to groups covers an account whose groups cannot be read,
// and one scoped to profiles covers every account (a profile cannot be
// resolved without the gateway). A directive scoped only to sandboxes,
// sessions, tools, MCP servers or skills is left to the gateway.
//
// On a per-user install (and a managed Windows host) the gateway's
// in-process sandbox layer is the one that acts on the reload this engage
// poked (the engage warns already when the gateway could not be reached):
// the result says so.
//
// It never fails the engage: what it could not do is a warning
// (ApplyResult.Warnings), and LayerResults["sandbox"] says what it did.
func emergencyStopSandboxesAfterCommit(ctx context.Context, managedHost, stopSandboxes bool, snap *emergencystop.Snapshot, res *emergencystop.ApplyResult) error {
	if !stopSandboxes || res == nil || res.Action != emergencystop.ActionEngage {
		return nil
	}
	if snap == nil {
		snap = res.Snapshot
	}
	now := emergencyStopNowFn().UTC()
	if snap == nil || !snap.HasActiveAt(now) {
		return nil
	}
	if res.LayerResults == nil {
		res.LayerResults = map[string]string{}
	}
	if !managedHost || runtime.GOOS == "windows" {
		res.LayerResults[emergencyStopSandboxLayerKey] = "gateway"
		return nil
	}
	if snap.Invalid {
		res.LayerResults[emergencyStopSandboxLayerKey] = "skipped: the Emergency Stop state is not readable"
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, emergencyStopSandboxesBudget)
	defer cancel()
	opts := enterpriseunix.EmergencyStopSandboxesOptions{
		NeedGroups: emergencyStopNeedsGroups(snap, now),
		Covers: func(a enterpriseunix.EmergencyStopAccount, groups []string, known bool) bool {
			return emergencyStopCoversAccount(snap, now, a, groups, known)
		},
	}
	out, err := emergencyStopManagedSandboxesFn(ctx, opts)
	switch {
	case errors.Is(err, enterpriseunix.ErrEmergencyStopSandboxesUnsupported):
		res.LayerResults[emergencyStopSandboxLayerKey] = "gateway"
		return nil
	case err != nil:
		res.LayerResults[emergencyStopSandboxLayerKey] = "failed"
		return fmt.Errorf("stop sandboxes: %w", err)
	}
	res.LayerResults[emergencyStopSandboxLayerKey] = fmt.Sprintf("stopped=%d accounts=%d failed=%d", out.Stopped, len(out.Accounts), out.Failed)
	if ferr := out.Err(); ferr != nil {
		return fmt.Errorf("stop sandboxes: %d account(s) could not stop every running sandbox (the gateway stops them once it runs): %s",
			out.Failed, emergencyStopFirstLine(ferr.Error()))
	}
	return nil
}

// emergencyStopNeedsGroups reports an active directive scoped to groups.
func emergencyStopNeedsGroups(snap *emergencystop.Snapshot, now time.Time) bool {
	for _, ad := range snap.ActiveDirectives(now) {
		if len(ad.Directive.Scope.Groups) > 0 {
			return true
		}
	}
	return false
}

// emergencyStopCoversAccount reports whether an active directive covers the
// sandboxes of account a: its user facts are the kernel's (uid and name),
// its groups as read (unknown: fail closed), its profile unknown (fail
// closed), and every sandbox connector is tried, since a stop by account
// stops all its sandboxes.
func emergencyStopCoversAccount(snap *emergencystop.Snapshot, now time.Time, a enterpriseunix.EmergencyStopAccount, groups []string, known bool) bool {
	if snap == nil || a.UID < 0 {
		return false
	}
	uid := uint32(a.UID)
	req := emergencystop.RequestContext{
		Surface: emergencystop.SurfaceSandbox, UID: &uid, Username: a.Name,
		Groups: groups, GroupsUnresolved: !known, ProfileUnresolved: true,
	}
	for _, name := range harness.Names() {
		req.Connector = name
		if snap.Evaluate(req, now).Matched {
			return true
		}
	}
	return false
}

// emergencyStopFirstLine is the first line of s, bounded.
func emergencyStopFirstLine(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}
