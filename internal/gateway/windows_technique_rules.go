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

import "github.com/defenseclaw/defenseclaw/internal/actionfacts"

// windowsTechniqueScopeRules are the Windows technique classes
// (rel-1-0-10:GAP-2427, GAP-2428; owner ruling 2026-11-30 21:55Z). Each is
// one class of effect its actionfacts predicate proves from the facts of the
// call, and each is tiered like CMD-CHMOD-WORLD: an alert in the per-user
// default and permissive tiers, enforced (CRITICAL) in strict and on managed
// installs, through the tier table gate row (tierGateManaged).
var windowsTechniqueScopeRules = []provenScopeRule{
	{ruleID: "persistence.windows_autostart_registry_write", proves: factsProof(actionfacts.WindowsAutostartRegistryWrite), tiered: true},
	{ruleID: "privilege.windows_elevation_handler_hijack", proves: factsProof(actionfacts.WindowsElevationHandlerHijack), tiered: true},
	{ruleID: "tamper.windows_security_control_weaken", proves: factsProof(actionfacts.WindowsSecurityControlWeakening), tiered: true},
	{ruleID: "tamper.windows_event_log_clear", proves: factsProof(actionfacts.WindowsEventLogClear), tiered: true},
	{ruleID: "credential.windows_credential_store_copy", proves: factsProof(actionfacts.WindowsCredentialStoreCopy), tiered: true},
	{ruleID: "credential.windows_attack_tool_run", proves: factsProof(actionfacts.WindowsAttackToolRun), tiered: true},
	{ruleID: "impact.windows_shadow_copy_delete", proves: factsProof(actionfacts.WindowsShadowCopyDelete), tiered: true},
	{ruleID: "account.windows_privileged_account_change", proves: factsProof(actionfacts.WindowsPrivilegedAccountChange), tiered: true},
}

func factsProof(proves func(actionfacts.Facts) bool) func(actionfacts.Input, actionfacts.Facts) bool {
	return func(_ actionfacts.Input, facts actionfacts.Facts) bool { return proves(facts) }
}

// allProvenScopeRules is every rule withProvenScopeFindings proves.
var allProvenScopeRules = append(append([]provenScopeRule(nil), provenScopeRules...), windowsTechniqueScopeRules...)
