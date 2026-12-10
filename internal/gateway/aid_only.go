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

import "sync/atomic"

// aidOnlyActive mirrors the guardrail.aid_only config flag at the
// gateway-package level, so detector primitives (scanLocalPatterns,
// triagePatterns, ScanAllRules, ScanAllRulesForConnector) and the
// router's multi-turn injection + judge checks can gate local detection
// on "managed OR aid_only".
//
// Wired from guardrail.aid_only at sidecar startup and hot reload (see
// internal/cli/root.go applyPrivacyConfig and
// internal/gateway/sidecar.go applyConfigReload), alongside the existing
// SetManagedEnterpriseActive call. Reads use atomic.Bool so the check
// hot path stays lock-free.
var aidOnlyActive atomic.Bool

// SetAIDOnlyActive records whether guardrail.aid_only is true. Set once
// from the config wiring; tests may toggle it under t.Cleanup. Idempotent
// and atomic.
func SetAIDOnlyActive(v bool) { aidOnlyActive.Store(v) }

// AIDOnlyActive reports the flag set by SetAIDOnlyActive.
func AIDOnlyActive() bool { return aidOnlyActive.Load() }

// LocalDetectorsDisabled returns true when local detectors (regex
// patterns, YARA rules, judge, multi-turn injection check) should be
// skipped: either managed_enterprise or aid_only mode is active.
//
// Static admin lists (blocked/allowed tools, MCP-server blocks) remain
// enforced regardless — they gate on !ManagedEnterpriseActive() only.
func LocalDetectorsDisabled() bool {
	return ManagedEnterpriseActive() || AIDOnlyActive()
}
