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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/enterprisepolicy"
	"github.com/defenseclaw/defenseclaw/internal/enterprisestatus"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/unixidentity"
)

// Machine policy codes in the lifecycle result.
const (
	codeMachinePolicy           = "machine_policy_failed"
	codeMachinePolicyIncomplete = "machine_policy_incomplete"
	codePerUserHooks            = "per_user_hooks_remaining"
	// codePerUserState names an enrolled account whose DefenseClaw
	// per-user state an uninstall --purge could not remove.
	codePerUserState = "per_user_state_remaining"
	// codeClaudeVersionFloorMissing names DefenseClaw's Claude Code version
	// floor drop-in as wanted but absent. It is a warning, not a verify
	// failure: the hooks are in place, and the floor stops no build older
	// than 2.1.163, which predates the setting.
	codeClaudeVersionFloorMissing = "claude_version_floor_missing"
	codeClaudeShellOptions        = "claudecode_shell_options"
	// codeMachinePolicyOff names an enabled connector whose machine policy
	// ownership is off: its sessions run without DefenseClaw's hooks. It is
	// a warning, not a verify failure: the administrator chose it.
	codeMachinePolicyOff = "machine_policy_off"
)

// MachinePolicyManager publishes, verifies and removes DefenseClaw's hooks
// in vendor machine policy (internal/enterprisepolicy). The lifecycle is
// the only writer on unix: it publishes inside every install, upgrade,
// repair and ensure transaction and removes DefenseClaw's entries on
// uninstall. Tests substitute a fake or a rooted real manager.
type MachinePolicyManager interface {
	// Intended lists the machine-policy connectors cfg asks for.
	Intended(cfg *config.Config) ([]string, error)
	Publish(cfg *config.Config) (enterprisepolicy.Result, error)
	Verify(cfg *config.Config) (enterprisepolicy.Result, error)
	RemoveAll() (enterprisepolicy.Result, error)
}

type policyManager struct {
	env *Env
	// skipTrust disables enterprisepolicy's ancestor ownership checks; only
	// rooted test environments set it.
	skipTrust bool
}

func newMachinePolicyManager(env *Env) MachinePolicyManager {
	return &policyManager{env: env}
}

// options maps the standalone layout onto the (possibly rooted) host. The
// hook binary stays canonical: it is the command written into vendor
// policy, not a file this process opens.
func (m *policyManager) options(cfg *config.Config) (enterprisepolicy.Options, error) {
	env := m.env
	var opts enterprisepolicy.Options
	if cfg == nil {
		opts = enterprisepolicy.LayoutOptions(env.Layout, "", "")
	} else {
		var err error
		if opts, err = enterprisepolicy.StandaloneOptions(env.Layout, "", "", cfg); err != nil {
			return enterprisepolicy.Options{}, err
		}
	}
	opts.GOOS = env.GOOS
	opts.Root = env.Root
	opts.StateDir = env.P(opts.StateDir)
	opts.PublicPolicyPath = env.P(opts.PublicPolicyPath)
	// OpenCodePluginPath stays canonical: it is the path OpenCode's managed
	// config names; enterprisepolicy inspects it under Root.
	opts.SkipTrustChecks = m.skipTrust
	opts.AdoptAdministratorEdits = env.adoptMachinePolicyEdits
	opts.Now = env.Now
	if cfg != nil {
		var err error
		opts.CopilotUserHomes, opts.CopilotOutOfScopeHomes, err = m.copilotAccountHomes(cfg)
		if err != nil {
			return enterprisepolicy.Options{}, err
		}
	}
	return opts, opts.Validate()
}

// copilotHomeScope is the Copilot Local homes of one enrollment reading: the
// homes whose hook file is expected, the homes outside enrollment, and the
// homes of deleted accounts whose current holders could not be read clearly.
type copilotHomeScope struct {
	scoped, outOfScope, unclear []string
}

// copilotAccountHomes is the scoped and out-of-scope homes of
// copilotAccountScope; a home it cannot judge is in neither.
func (m *policyManager) copilotAccountHomes(cfg *config.Config) ([]string, []string, error) {
	scope, err := m.copilotAccountScope(cfg)
	return scope.scoped, scope.outOfScope, err
}

// copilotAccountScope applies the current Copilot enrollment to the
// enumerator's eligible-accounts record. That record can predate a manifest
// or exclude_users edit. The guardian's own record also names old homes that
// need removal, so verify can report a still-active hook outside scope.
func (m *policyManager) copilotAccountScope(cfg *config.Config) (copilotHomeScope, error) {
	if !slices.Contains(enterprisepolicy.StandaloneConnectors(cfg), enterprisepolicy.ConnectorCopilot) {
		return copilotHomeScope{}, nil
	}
	env := m.env
	data, err := readBounded(env.P(enterprisehooks.UnixEligibleAccountsPath(env.Layout.ManifestPath)), maxInputBytes)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return copilotHomeScope{}, fmt.Errorf("read Copilot eligible accounts: %w", err)
	}
	var record struct {
		Accounts []enterprisehooks.UnixEligibleAccount `json:"accounts"`
	}
	if err == nil {
		if err := json.Unmarshal(data, &record); err != nil {
			return copilotHomeScope{}, fmt.Errorf("parse Copilot eligible accounts: %w", err)
		}
	}
	eligible := record.Accounts
	accounts := eligible
	enrollment := cfg.Enterprise.Enrollment
	// enrolled says whether the manifest enrolls an account; every account is
	// enrolled where enrollment does not read the manifest.
	enrolled := func(enterprisehooks.UnixEligibleAccount) bool { return true }
	if strings.EqualFold(strings.TrimSpace(enrollment.Mode), config.EnterpriseEnrollmentManifest) ||
		strings.EqualFold(strings.TrimSpace(enrollment.UnenrolledUsers), config.EnterpriseUnenrolledDeny) {
		manifest, err := enterprisehooks.LoadStandaloneManifest(env.P(env.Layout.ManifestPath))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return copilotHomeScope{}, fmt.Errorf("read Copilot enrollment manifest: %w", err)
		}
		var targets []enterprisehooks.ManifestTarget
		for _, target := range manifest.Targets {
			if strings.EqualFold(strings.TrimSpace(target.Connector), enterprisepolicy.ConnectorCopilot) &&
				(target.Enabled == nil || *target.Enabled) {
				targets = append(targets, target)
			}
		}
		enrolled = func(account enterprisehooks.UnixEligibleAccount) bool {
			return len(enterprisehooks.ManifestEnrolledAccounts([]enterprisehooks.UnixEligibleAccount{account}, enterprisehooks.Manifest{Targets: targets})) == 1
		}
		allowed := enterprisehooks.ManifestEnrolledAccounts(accounts, enterprisehooks.Manifest{Targets: targets})
		inManifest := make(map[int]bool, len(allowed))
		for _, account := range allowed {
			inManifest[account.UID] = true
		}
		filtered := accounts[:0:0]
		for _, account := range accounts {
			if inManifest[account.UID] {
				filtered = append(filtered, account)
			}
		}
		accounts = filtered
	}
	leftOut := make(map[string]bool, len(enrollment.ExcludeUsers)+len(enrollment.ExemptUsers))
	for _, entry := range append(append([]string{}, enrollment.ExcludeUsers...), enrollment.ExemptUsers...) {
		leftOut[strings.TrimSpace(entry)] = true
	}
	var entries []scopeEntry
	goneHomes := newConfirmedGoneHomes()
	// The accounts recorded beyond the enrolled ones add a home once
	// for the live and once for the gone, so a gone account cannot hide a
	// live one at its home.
	liveSeen, goneSeen := map[string]bool{}, map[string]bool{}
	for _, account := range accounts {
		gone := goneHomes.note(account.User, account.UID, account.Home)
		entries = append(entries, scopeEntry{
			home: account.Home, outOfScope: leftOut[account.User] || leftOut[strconv.Itoa(account.UID)], gone: gone,
		})
		if gone {
			goneSeen[account.Home] = true
		} else {
			liveSeen[account.Home] = true
		}
	}
	leftOver := func(user string, uid int, home string) {
		gone := goneHomes.note(user, uid, home)
		seen := liveSeen
		if gone {
			seen = goneSeen
		}
		if !seen[home] {
			entries = append(entries, scopeEntry{home: home, outOfScope: true, gone: gone})
			seen[home] = true
		}
	}
	for _, account := range eligible {
		leftOver(account.User, account.UID, account.Home)
	}
	for _, recordPath := range []string{
		filepath.Join(env.Layout.GuardianAuthDir, enterprisehooks.UnixCopilotVSCodeAccountsFileName),
		enterprisehooks.UnixCopilotVSCodeAccountsPath(env.Layout.ManifestPath),
	} {
		for _, account := range env.accountRecords(recordPath) {
			leftOver(account.User, account.UID, account.Home)
		}
	}
	// An account the directory confirms gone contributes nothing: a leftover
	// Local file in its home is nothing to enroll or to report, and the
	// guardian retires the account in the pass that verify would otherwise
	// call it an account outside enrollment (GAP-0777). It contributes
	// nothing even where a live account shares its home, so the deleted
	// account cannot put the home of the live one out of scope. A fresh read
	// of the whole search policy asks who holds the home of a gone account
	// now, even when a recorded account is live there (the record has not
	// caught up with a replacement, local or from a directory): each holder
	// the record does not already name as live is scoped by its own name and
	// uid, never by the deleted account, since enrollment may leave out the
	// one and not the other. A read that does not answer, or whose answer is
	// not a complete one, makes the home unclear, always, even where a
	// recorded account is live there: that account stays judged by its own
	// entry, and the caller reports the home pending, since a home that may
	// have another holder is never called free. A home with no live account
	// is in neither list, so no hook file in it is called drift.
	var scoped, outOfScope, unclear []string
	add := func(home string, out bool) {
		if out {
			outOfScope = append(outOfScope, env.P(home))
		} else {
			scoped = append(scoped, env.P(home))
		}
	}
	judged := map[string]bool{}
	for _, entry := range entries {
		if !entry.gone {
			add(entry.home, entry.outOfScope)
			continue
		}
		if judged[entry.home] {
			continue
		}
		judged[entry.home] = true
		holders, err := goneHomes.accountsAt(entry.home)
		if err != nil {
			// A home whose holders the directory did not clearly answer is
			// unclear, even where a recorded account is live: that account
			// is still judged by its own entry, but it does not prove the
			// home has no other holder, so the home is reported pending.
			unclear = append(unclear, env.P(entry.home))
			continue
		}
		for _, holder := range holders {
			if goneHomes.liveAccount(entry.home, holder.Name, holder.UID) {
				continue
			}
			add(entry.home, leftOut[holder.Name] || leftOut[strconv.Itoa(holder.UID)] ||
				!enrolled(enterprisehooks.UnixEligibleAccount{User: holder.Name, UID: holder.UID, Home: entry.home}))
		}
	}
	// Status and verify read no settings below a home that does not answer
	// (GAP-1751); describeUnansweredHomes names it.
	scoped = slices.DeleteFunc(scoped, func(home string) bool { return !env.homeAnswers(home) })
	outOfScope = slices.DeleteFunc(outOfScope, func(home string) bool { return !env.homeAnswers(home) })
	return copilotHomeScope{scoped: scoped, outOfScope: outOfScope, unclear: unclear}, nil
}

// accountHomes are the homes (under Root) in a root-only record in the
// eligible-accounts format: the enumerator's eligible accounts or the
// guardian's VS Code Local accounts. An unreadable record is no homes.
func (env *Env) accountHomes(recordPath string) []string {
	homes := []string{}
	for _, home := range env.canonicalAccountHomes(recordPath) {
		homes = append(homes, env.P(home))
	}
	return homes
}

// canonicalAccountHomes is the homes of the accounts an eligible-accounts
// record names, as the record spells them.
func (env *Env) canonicalAccountHomes(recordPath string) []string {
	var homes []string
	for _, account := range env.accountRecords(recordPath) {
		homes = append(homes, account.Home)
	}
	return homes
}

// accountRecord is one account of an eligible-accounts record: the name and
// uid it was enrolled under, and its home as the record spells it.
type accountRecord struct {
	User string
	UID  int
	Home string
}

// accountRecords are the accounts of a root-only record in the
// eligible-accounts format that name a home. An unreadable record has none.
func (env *Env) accountRecords(recordPath string) []accountRecord {
	data, err := readBounded(env.P(recordPath), maxInputBytes)
	if err != nil {
		return nil
	}
	var record struct {
		Accounts []struct {
			User string `json:"user"`
			UID  int    `json:"uid"`
			Home string `json:"home"`
		} `json:"accounts"`
	}
	if json.Unmarshal(data, &record) != nil {
		return nil
	}
	var accounts []accountRecord
	for _, account := range record.Accounts {
		if home := strings.TrimSpace(account.Home); home != "" {
			accounts = append(accounts, accountRecord{User: strings.TrimSpace(account.User), UID: account.UID, Home: home})
		}
	}
	return accounts
}

// scopeEntry is one account's contribution to the Copilot Local homes: its
// home as the record spells it, whether enrollment leaves it out, and whether
// a fresh directory read confirms it gone.
type scopeEntry struct {
	home       string
	outOfScope bool
	gone       bool
}

// confirmedGoneHomes asks, once per account (name and uid), whether a fresh
// directory read confirms it gone by the evidence the guardian retires a
// target on (guardianAccountConfirmedGone), and tracks per home the accounts
// recorded at it that are live.
type confirmedGoneHomes struct {
	asked map[string]bool
	held  map[string]homeAccounts
	// liveAt is the named accounts recorded live at each home (name:uid).
	liveAt map[string]map[string]bool
}

// homeAccounts is the answer of one fresh read of the accounts at a home.
type homeAccounts struct {
	accounts []unixidentity.HomeAccount
	err      error
}

func newConfirmedGoneHomes() *confirmedGoneHomes {
	return &confirmedGoneHomes{asked: map[string]bool{}, held: map[string]homeAccounts{}, liveAt: map[string]map[string]bool{}}
}

// note records one account recorded at home and returns whether it is
// confirmed gone. An account with no name is never confirmed gone.
func (g *confirmedGoneHomes) note(user string, uid int, home string) bool {
	if user == "" {
		return false
	}
	key := user + ":" + strconv.Itoa(uid)
	gone, asked := g.asked[key]
	if !asked {
		gone = guardianAccountConfirmedGone(user, uid)
		g.asked[key] = gone
	}
	if !gone {
		if g.liveAt[home] == nil {
			g.liveAt[home] = map[string]bool{}
		}
		g.liveAt[home][key] = true
	}
	return gone
}

// liveAccount reports whether the account (name and uid) is one of those
// recorded live at home, which the scope already judges by its own entry.
func (g *confirmedGoneHomes) liveAccount(home, user string, uid int) bool {
	return g.liveAt[home][user+":"+strconv.Itoa(uid)]
}

// accountsAt are the live accounts a fresh read of the search policy finds
// at home, asked once per home.
func (g *confirmedGoneHomes) accountsAt(home string) ([]unixidentity.HomeAccount, error) {
	answer, asked := g.held[home]
	if !asked {
		answer.accounts, answer.err = guardianAccountsAtHome(home)
		g.held[home] = answer
	}
	return answer.accounts, answer.err
}

// guardianAccountConfirmedGone is unixidentity.AccountUIDGone for a recorded
// uid and AccountRecordGone for a name alone: a directory that does not
// answer, a live account and every platform other than macOS are false.
// Tests replace it.
var guardianAccountConfirmedGone = func(user string, uid int) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if uid > 0 {
		return unixidentity.AccountUIDGone(ctx, user, uid)
	}
	return unixidentity.AccountRecordGone(ctx, user)
}

// guardianAccountsAtHome is unixidentity.AccountsAtHome: the accounts of the
// whole search policy (local and bound directory nodes) with home as their
// home folder; a directory that does not answer is an error. Tests replace it.
var guardianAccountsAtHome = func(home string) ([]unixidentity.HomeAccount, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return unixidentity.AccountsAtHome(ctx, home)
}

func (m *policyManager) Intended(cfg *config.Config) ([]string, error) {
	opts, err := m.options(cfg)
	if err != nil {
		return nil, err
	}
	// Every transaction renders the managed OpenCode plugin with the
	// deployment's files before it publishes, so the plan puts OpenCode on
	// machine policy even on the first install, before the file exists.
	opts.OpenCodePluginPlanned = true
	return enterprisepolicy.MachinePolicyConnectors(opts, enterprisepolicy.StandaloneConnectors(cfg)), nil
}

func (m *policyManager) Publish(cfg *config.Config) (enterprisepolicy.Result, error) {
	opts, err := m.options(cfg)
	if err != nil {
		return enterprisepolicy.Result{}, &codedError{code: codeMachinePolicy, err: err}
	}
	return enterprisepolicy.Publish(opts, enterprisepolicy.StandaloneConnectors(cfg))
}

func (m *policyManager) Verify(cfg *config.Config) (enterprisepolicy.Result, error) {
	opts, err := m.options(cfg)
	if err != nil {
		return enterprisepolicy.Result{}, &codedError{code: codeMachinePolicy, err: err}
	}
	return enterprisepolicy.VerifyAll(opts, enterprisepolicy.StandaloneConnectors(cfg))
}

func (m *policyManager) RemoveAll() (enterprisepolicy.Result, error) {
	opts, err := m.options(nil)
	if err != nil {
		return enterprisepolicy.Result{}, err
	}
	return enterprisepolicy.RemoveAll(opts)
}

// coveredMachinePolicy is the subset of intended whose DefenseClaw entries
// the result reports in place: the set the runtime descriptor records, so
// the gateway never treats a connector as machine-policy protected when its
// vendor file does not carry the hook.
func coveredMachinePolicy(intended []string, result enterprisepolicy.Result) []string {
	covered := map[string]bool{}
	for _, name := range result.MachinePolicyConnectors {
		covered[name] = true
	}
	out := []string{}
	for _, name := range intended {
		if covered[name] {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// reportMachinePolicy copies per-connector machine policy states into the
// lifecycle result and warns for every intended connector that is not
// covered.
func (e *Env) reportMachinePolicy(r *enterprisestatus.Result, intended []string, result enterprisepolicy.Result, err error) {
	e.reportMachinePolicyExcept(r, intended, result, err, nil)
}

// reportMachinePolicyExcept is reportMachinePolicy for callers that report
// the connectors in skip themselves. A connector under ownership: verify_only
// gets a warning of its own that names the export, so a lifecycle failure
// made only of those does not end with "run repair", which never writes
// such a file (GAP-0918).
func (e *Env) reportMachinePolicyExcept(r *enterprisestatus.Result, intended []string, result enterprisepolicy.Result, err error, skip []string) {
	for _, state := range result.States {
		if state.Route != enterprisepolicy.RouteMachinePolicy {
			continue
		}
		r.MachinePolicy[state.Connector] = state.ToStatus()
		if state.Connector == enterprisepolicy.ConnectorClaudeCode && (r.Action == ActionStatus || r.Action == ActionVerify) {
			for _, detail := range state.Details {
				if strings.Contains(detail, " sets env SHELLOPTS with noexec") || strings.Contains(detail, " sets env SHELLOPTS to \"\"") {
					r.AddWarning(codeClaudeShellOptions, detail)
				}
			}
		}
	}
	var missing, exportOnly []string
	covered := coveredMachinePolicy(intended, result)
	for _, name := range intended {
		switch {
		case contains(covered, name) || contains(skip, name):
		case e.verifyOnlyExport(name, result) != "":
			exportOnly = append(exportOnly, name)
		default:
			missing = append(missing, machinePolicyLabel(name, result))
		}
	}
	if len(missing) > 0 {
		message := "DefenseClaw hooks are not in place in vendor machine policy for " + strings.Join(missing, ", ")
		if err != nil {
			message += ": " + err.Error()
		}
		r.AddWarning(codeMachinePolicyIncomplete, message)
	}
	for index, name := range exportOnly {
		message := fmt.Sprintf("DefenseClaw hooks are not in place in vendor machine policy for %s, so %s runs without them; %s",
			machinePolicyLabel(name, result), name, e.verifyOnlyExport(name, result))
		if index == 0 && err != nil && len(missing) == 0 {
			message += " (" + err.Error() + ")"
		}
		r.AddWarning(codeMachinePolicyIncomplete, message)
	}
	if len(missing) == 0 && len(exportOnly) == 0 && err != nil && len(skip) == 0 {
		r.AddWarning(codeMachinePolicyIncomplete, err.Error())
	}
}

// machinePolicyLabel names a connector with the vendor machine-policy files
// DefenseClaw writes for it, for example "codex (/etc/codex/requirements.toml)".
func machinePolicyLabel(connector string, result enterprisepolicy.Result) string {
	for _, state := range result.States {
		if state.Connector == connector && state.Route == enterprisepolicy.RouteMachinePolicy && len(state.Paths) > 0 {
			return connector + " (" + strings.Join(state.Paths, ", ") + ")"
		}
	}
	return connector
}

func sameStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	a := append([]string(nil), left...)
	b := append([]string(nil), right...)
	sort.Strings(a)
	sort.Strings(b)
	for index := range a {
		if a[index] != b[index] {
			return false
		}
	}
	return true
}

// isCoded reports whether err carries code.
func isCoded(err error, code string) bool {
	var coded *codedError
	return errors.As(err, &coded) && coded.code == code
}

// publishMachinePolicy places DefenseClaw's hooks in vendor machine policy
// for the plan's config. A connector whose vendor file cannot take the
// entry is reported (security_complete stays false) instead of failing the
// whole transaction: every other connector still gets protected, and the
// descriptor is re-rendered to name only the connectors actually covered.
// Invalid options fail the transaction.
func (l *lifecycle) publishMachinePolicy(p *plan, changed map[string]bool) error {
	env, r := l.env, l.result
	l.machinePolicyPublished = true
	result, err := env.MachinePolicy.Publish(p.config.Loaded)
	if isCoded(err, codeMachinePolicy) {
		return err
	}
	// A connector that leaves machine policy while its vendor file cannot be
	// written keeps DefenseClaw's hooks there, and the new config's gateway
	// refuses every call they make: retiring Claude Code with
	// 90-defenseclaw.json held by chattr +i returned ok and locked every
	// Claude Code user out while status and verify read healthy (GAP-0743).
	// The transaction fails and rolls back instead; the previous config,
	// which still serves that connector, stays in force.
	if retire := (*enterprisepolicy.RetireError)(nil); errors.As(err, &retire) {
		return &codedError{code: codeMachinePolicy, err: fmt.Errorf(
			"%s; the previous config stays in force. Make the file writable (another tool holds it, for example with chattr +i) and run ensure again, or keep %s in guardrail.connectors",
			strings.ReplaceAll(err.Error(), "\n", "; "), retire.Connector)}
	}
	l.machinePolicyErr = err
	env.reportMachinePolicy(r, p.intended, result, err)
	for _, state := range result.States {
		if state.Changed {
			l.noteChange("%s", publishedPolicyChange(state, fmt.Sprintf("rewrote DefenseClaw's %s machine policy entries", state.Connector)))
		}
	}
	// A connector the config no longer publishes loses its hooks, and with
	// them DefenseClaw inspection; the result says so, because a removal by
	// mistake otherwise shows only as an agent that runs uninspected
	// (GAP-1019).
	for _, state := range result.Retired {
		if state.Changed {
			l.noteChange("removed DefenseClaw's %[1]s machine policy entries: the config no longer publishes %[1]s, so DefenseClaw does not inspect it on this computer until it is back in guardrail.connectors", state.Connector)
		}
	}
	covered := coveredMachinePolicy(p.intended, result)
	p.machinePolicy = covered
	p.render.MachinePolicy = covered
	policyOpts := enterprisepolicy.LayoutOptions(env.Layout, "", "")
	policyOpts.GOOS = env.GOOS
	policyOpts.Root = env.Root
	policyOpts.SkipTrustChecks = env.Root != "" // rooted test host
	p.render.PolicyViewDigests = make(map[string]string, len(covered))
	p.render.PolicyViewUserSources = make(map[string]map[string]string)
	for _, name := range covered {
		// The trusted pin is the view of the bytes this publish wrote, never
		// of whatever is on disk: a Codex requirements file that is not what
		// the publish just recorded (another writer between the write and
		// this read) is refused, not pinned, and the digest is of the bytes
		// that check read (GAP-1928).
		var digest string
		var digestErr error
		if name == enterprisepolicy.ConnectorCodex && codexMergedBy(result) {
			recorded := policyOpts
			recorded.StateDir = env.P(recorded.StateDir)
			digest, digestErr = enterprisepolicy.PublishedCodexPolicyViewDigest(recorded)
			if errors.Is(digestErr, enterprisepolicy.ErrCodexRequirementsChanged) {
				return &codedError{code: codeMachinePolicy, err: errors.New("pin codex policy view: requirements.toml changed after DefenseClaw published it; run ensure again once no other tool writes it")}
			}
		} else {
			digest, digestErr = enterprisepolicy.PolicyViewDigest(policyOpts, name)
		}
		if digestErr != nil {
			return &codedError{code: codeMachinePolicy, err: fmt.Errorf("pin %s policy view: %w", name, digestErr)}
		}
		p.render.PolicyViewDigests[name] = digest
		// An account entry that can not be pinned leaves only that
		// account's hook unproven (it alerts and keeps enforcing); it never
		// fails the host. describe reports it.
		pins, _, _ := enterprisepolicy.PolicyViewUserPins(policyOpts, name)
		if len(pins) != 0 {
			p.render.PolicyViewUserSources[name] = pins
		}
	}
	data, err := env.renderDescriptor(p.render)
	if err != nil {
		return &codedError{code: codeApply, err: err}
	}
	for index := range p.files {
		file := &p.files[index]
		if file.Path != env.Layout.DescriptorPath {
			continue
		}
		if bytes.Equal(file.Data, data) {
			return nil
		}
		if err := env.writeFileAtomic(env.P(file.Path), data, file.Mode, file.Owner); err != nil {
			return &codedError{code: codeApply, err: err}
		}
		file.Data = data
		file.SHA = sha256Bytes(data)
		if !changed[file.Path] {
			l.noteChange("rewrote %s", file.Path)
		}
		changed[file.Path] = true
		return nil
	}
	return &codedError{code: codeApply, err: errors.New("the plan has no runtime descriptor")}
}

// publishedPolicyChange is the change line for a connector's machine policy
// a publish wrote: plain unless the publish replaced an edit, which it then
// names with where the edit is kept, or a symbolic link (GAP-1967,
// GAP-1968).
func publishedPolicyChange(state enterprisepolicy.State, plain string) string {
	paths := strings.Join(state.Paths, ", ")
	switch {
	case state.SavedEdit != "":
		return fmt.Sprintf("restored the published %s machine policy %s over an edit made to it; the edited file is saved at %s (reconcile keeps an edit instead)",
			state.Connector, paths, state.SavedEdit)
	case state.ReplacedLink != "":
		return fmt.Sprintf("restored the published %s machine policy %s, which was a symbolic link to %s; the link was replaced, not followed",
			state.Connector, paths, state.ReplacedLink)
	}
	return plain
}

// codexMergedBy reports whether result published the Codex requirements
// file with ownership merge, the only mode that writes it and records what
// it wrote.
func codexMergedBy(result enterprisepolicy.Result) bool {
	for _, state := range result.States {
		if state.Connector == enterprisepolicy.ConnectorCodex {
			return state.Ownership == config.MachinePolicyOwnershipMerge
		}
	}
	return false
}

// requireRepairedMachinePolicy fails a repair after which verify would still
// find the vendor machine policy wrong. Repair returned ok while the Codex
// requirements file it was to put back stayed tampered (GAP-1928): it runs
// verify's policy-view check once more against the deployment repair
// committed.
func (l *lifecycle) requireRepairedMachinePolicy() {
	env, r := l.env, l.result
	if len(r.Errors) > 0 {
		return
	}
	record, err := env.loadDeployment()
	if err != nil || record == nil || len(record.MachinePolicyConnectors) == 0 {
		return
	}
	// The publish pins only the bytes it wrote (publishMachinePolicy), so a
	// view that differs from its pin here is a file repair did not put back.
	if drift, _ := l.policyViewPinProblems(record.MachinePolicyConnectors); len(drift) > 0 {
		r.AddError(codeMachinePolicy, "repair did not put back DefenseClaw's vendor machine policy, so verify still fails: "+strings.Join(drift, "; "))
	}
}

// policyViewAlert is how status names what an unproven policy view does to
// a managed hook: it never refuses a call because of it.
const policyViewAlert = "keeps enforcing the managed policy while the gateway raises a policy-view alert"

// policyViewPinProblems reports where a managed hook can not prove its
// policy view against the trusted descriptor. drift is what a new publish
// repairs, so ensure migrates older descriptors and re-pins on it;
// unpinnable is an account entry no publish can pin (an invalid name, a
// symlinked folder, an unreadable or oversize file), which leaves ensure a
// no-op. Status and verify report both to the administrator.
func (l *lifecycle) policyViewPinProblems(connectors []string) (drift, unpinnable []string) {
	if len(connectors) == 0 {
		return nil, nil
	}
	env := l.env
	path := env.P(env.Layout.DescriptorPath)
	if err := env.Trust(path, TrustAdminFile); err != nil {
		return []string{fmt.Sprintf("the managed runtime descriptor is not trusted: %v", err)}, nil
	}
	data, err := readBounded(path, 64<<10)
	if err != nil {
		return []string{fmt.Sprintf("cannot read the managed runtime descriptor: %v", err)}, nil
	}
	descriptor, err := managed.ParseRuntimeDescriptor(data)
	if err != nil {
		return []string{fmt.Sprintf("cannot parse the managed runtime descriptor: %v", err)}, nil
	}
	opts := enterprisepolicy.LayoutOptions(env.Layout, "", "")
	opts.GOOS, opts.Root, opts.SkipTrustChecks = env.GOOS, env.Root, env.Root != ""
	for _, name := range connectors {
		pin := descriptor.PolicyViewDigests[name]
		observed, err := enterprisepolicy.PolicyViewDigest(opts, name)
		switch {
		case pin == "":
			drift = append(drift, fmt.Sprintf("%s has no trusted policy-view digest; its managed hook %s", name, policyViewAlert))
		case err != nil:
			drift = append(drift, fmt.Sprintf("%s policy view cannot be read: %v; its managed hook %s", name, err, policyViewAlert))
		case observed != pin:
			drift = append(drift, fmt.Sprintf("%s policy view differs from its trusted digest; its managed hook %s", name, policyViewAlert))
		}
		currentUsers, unpinned, userErr := enterprisepolicy.PolicyViewUserPins(opts, name)
		if userErr != nil {
			unpinnable = append(unpinnable, fmt.Sprintf("%s per-account policy views cannot be pinned: %v; the managed hook of each account with a preference %s", name, userErr, policyViewAlert))
			continue
		}
		for _, problem := range unpinned {
			unpinnable = append(unpinnable, problem+"; that account's managed hook "+policyViewAlert)
		}
		if !maps.Equal(currentUsers, descriptor.PolicyViewUserSources[name]) {
			drift = append(drift, fmt.Sprintf("%s per-account policy views differ from their trusted pins; the affected accounts' managed hooks %s", name, policyViewAlert))
		}
	}
	return drift, unpinnable
}

func (l *lifecycle) policyViewPinsCurrent(connectors []string) bool {
	drift, _ := l.policyViewPinProblems(connectors)
	return len(drift) == 0
}

// restoreMachinePolicy puts vendor machine policy back to the previous
// deployment's config after a rollback of a transaction that published the
// new one. Otherwise a connector the failed run added or retired would keep
// entries the restored gateway does not serve.
func (l *lifecycle) restoreMachinePolicy(record *Deployment) {
	env, r := l.env, l.result
	raw, err := readBounded(env.committedConfigPath(), maxInputBytes)
	if err != nil || sha256Bytes(raw) != record.ConfigSHA256 {
		r.AddWarning(codeMachinePolicyIncomplete, "the previous config is not on record, so vendor machine policy was not restored after the rollback; run `"+
			env.lifecycleCommand(ActionRepair)+"`")
		return
	}
	validated, err := env.validateConfig(raw)
	if err == nil {
		_, err = env.MachinePolicy.Publish(validated.Loaded)
	}
	if err != nil {
		r.AddWarning(codeMachinePolicyIncomplete, "restore vendor machine policy for the previous config after the rollback: "+
			strings.ReplaceAll(err.Error(), "\n", "; ")+"; run `"+env.lifecycleCommand(ActionRepair)+"`")
	}
}

// machinePolicyDrift reports whether the vendor machine policy no longer
// carries the entries the committed deployment recorded, so ensure must
// re-apply.
func (l *lifecycle) machinePolicyDrift(p *plan) bool {
	result, err := l.env.MachinePolicy.Verify(p.config.Loaded)
	if isCoded(err, codeMachinePolicy) {
		return true
	}
	// A connector whose hooks came back (the administrator deployed the
	// export of a verify_only file) is applied too, so the gateway uses them
	// (GAP-0536).
	return !sameStrings(coveredMachinePolicy(p.machinePolicy, result), p.machinePolicy) ||
		!sameStrings(coveredMachinePolicy(p.intended, result), p.machinePolicy) ||
		missingClaudeVersionFloor(result) != "" || result.PublicPolicyProblem != ""
}

// missingClaudeVersionFloor is DefenseClaw's Claude Code version floor
// drop-in when the result reports it wanted and absent, otherwise "".
func missingClaudeVersionFloor(result enterprisepolicy.Result) string {
	for _, state := range result.States {
		if state.Connector == enterprisepolicy.ConnectorClaudeCode && state.VersionFloor != nil && state.VersionFloor.Missing {
			return state.VersionFloor.Path
		}
	}
	return ""
}

// describeMachinePolicy reports the vendor machine policy of the installed
// config without writing. It returns the problems that fail both status
// and verify: enrolled users' guardian-owned hook files that are missing
// or modified.
func (l *lifecycle) describeMachinePolicy(record *Deployment) []string {
	env, r := l.env, l.result
	raw, err := readBounded(env.P(env.Layout.ConfigPath), maxInputBytes)
	if err != nil {
		return nil
	}
	validated, err := env.validateConfig(raw)
	if err != nil {
		return nil
	}
	l.warnNoConnectorsEnabled(validated)
	l.warnUnenforcedAssetPolicy(validated)
	intended, err := env.MachinePolicy.Intended(validated.Loaded)
	if err != nil {
		r.AddWarning(codeMachinePolicy, err.Error())
		return nil
	}
	result, verifyErr := env.MachinePolicy.Verify(validated.Loaded)
	if isCoded(verifyErr, codeMachinePolicy) {
		r.AddWarning(codeMachinePolicy, verifyErr.Error())
		return nil
	}
	// A connector the last transaction placed that is gone from its vendor
	// file now is reported once, with the file and the command that puts it
	// back; the general "not in place" message covers the rest.
	var removed, unwanted []string
	if record != nil && record.MachinePolicyConnectors != nil {
		recorded := coveredMachinePolicy(record.MachinePolicyConnectors, result)
		for _, name := range intersectSorted(record.MachinePolicyConnectors, intended) {
			if !contains(recorded, name) {
				removed = append(removed, name)
			}
		}
		for _, name := range recorded {
			if !contains(intended, name) {
				unwanted = append(unwanted, name)
			}
		}
	}
	env.reportMachinePolicyExcept(r, intended, result, verifyErr, removed)
	// A connector whose DefenseClaw entries are gone from its vendor file runs
	// without hooks, so status fails on it as verify does (GAP-0529).
	var gone []string
	for index, name := range removed {
		message := fmt.Sprintf(
			"vendor machine policy for %s no longer carries the DefenseClaw hooks the last transaction placed, so %s runs without them; run `%s` to restore them",
			machinePolicyLabel(name, result), name, env.lifecycleCommand("repair"))
		if drift := driftConflicts(name, result); len(drift) > 0 {
			// The entries are in place, but agents cannot use them (a
			// directory users cannot read, a file mode) (GAP-0913).
			message = fmt.Sprintf("DefenseClaw hooks are in place in vendor machine policy for %s but do not protect %s: %s; run `%s` to restore them",
				machinePolicyLabel(name, result), name, strings.Join(drift, "; "), env.lifecycleCommand("repair"))
		}
		if export := env.verifyOnlyExport(name, result); export != "" {
			// repair never writes a file the administrator owns (GAP-0536).
			message = fmt.Sprintf("vendor machine policy for %s no longer carries the DefenseClaw hooks, so %s runs without them; %s",
				machinePolicyLabel(name, result), name, export)
		}
		if index == 0 && verifyErr != nil {
			message += " (" + verifyErr.Error() + ")"
		}
		r.AddWarning(codeMachinePolicyIncomplete, message)
		gone = append(gone, message)
	}
	// Hooks that came back after the last transaction left the connector out
	// (the administrator deployed the export of a verify_only file) are not
	// used until ensure applies them (GAP-0536).
	if record != nil && record.MachinePolicyConnectors != nil {
		for _, name := range coveredMachinePolicy(intended, result) {
			if !contains(record.MachinePolicyConnectors, name) {
				r.AddWarning(codeMachinePolicyIncomplete, fmt.Sprintf(
					"DefenseClaw hooks are in place in vendor machine policy for %s again, but the running deployment does not use them yet; run `%s` to apply them",
					machinePolicyLabel(name, result), env.lifecycleCommand(ActionEnsure)))
			}
		}
	}
	// DefenseClaw's entries in place protect nothing when a higher-precedence
	// source outranks them (a com.anthropic.claudecode or com.openai.codex
	// managed-preferences profile without the hooks) or the file carries a
	// conflicting value (Codex allow_managed_hooks_only flipped to false).
	// enterprise policy verify reports such a connector not covered; status
	// and verify said nothing while the agent ran without enforcement
	// (GAP-0534, GAP-0531). Version floor conflicts stay
	// claude_version_floor_missing, which verify does not fail on.
	inPlace := coveredMachinePolicy(intended, result)
	for _, state := range result.States {
		if state.Route != enterprisepolicy.RouteMachinePolicy || state.Covered || !contains(inPlace, state.Connector) {
			continue
		}
		var reasons []string
		for _, conflict := range state.Conflicts {
			if !strings.HasPrefix(conflict, claudeVersionFloorConflict) {
				reasons = append(reasons, conflict)
			}
		}
		if len(reasons) == 0 && len(state.HigherPrecedence) > 0 {
			reasons = append(reasons, strings.Join(state.HigherPrecedence, ", ")+" outranks them")
		}
		if len(reasons) == 0 {
			continue
		}
		r.AddWarning(codeMachinePolicyIncomplete, fmt.Sprintf(
			"DefenseClaw hooks are in place in vendor machine policy for %s but do not protect %s: %s",
			machinePolicyLabel(state.Connector, result), state.Connector, strings.Join(reasons, "; ")))
	}
	// ownership: off for a connector guardrail.connectors still enables
	// left status and verify fully green while its sessions ran without
	// DefenseClaw's hooks; only policy show said so (GAP-0922). OpenCode
	// keeps its per-user plugin under ownership: off.
	for _, state := range result.States {
		if state.Ownership != config.MachinePolicyOwnershipOff || state.Connector == enterprisepolicy.ConnectorOpenCode ||
			enterprisepolicy.RouteFor(state.Connector, env.GOOS) != enterprisepolicy.RouteMachinePolicy {
			continue
		}
		r.AddWarning(codeMachinePolicyOff, fmt.Sprintf(
			"guardrail.connectors enables %s, but enterprise.machine_policy.connectors.%s.ownership is off: DefenseClaw neither writes nor checks its machine policy and installs no per-user hooks for it, so %s sessions run without DefenseClaw's hooks; set ownership to merge or verify_only to protect it, or disable the connector",
			state.Connector, state.Connector, state.Connector))
	}
	for _, name := range unwanted {
		r.AddWarning(codeMachinePolicyIncomplete, fmt.Sprintf(
			"vendor machine policy for %s still carries DefenseClaw hooks, but the installed config.yaml no longer asks for them; run `%s` to apply the config",
			machinePolicyLabel(name, result), env.lifecycleCommand("ensure")))
	}
	if path := missingClaudeVersionFloor(result); path != "" {
		r.AddWarning(codeClaudeVersionFloorMissing, fmt.Sprintf(
			"DefenseClaw's Claude Code version floor %s is missing; `%s` (or reconcile or repair) writes it back",
			path, env.lifecycleCommand("ensure")))
	}
	// A per-user file the guardian owns (Copilot's VS Code Local hook file)
	// that a user deleted or edited leaves that agent surface unguarded
	// until the guardian rewrites it, so status and verify both fail on it
	// (WIN-R1-25, #1055), as on managed Windows. Two cases are not drift:
	// a home that no longer exists (a deleted account, which
	// guardian_target_account_removed reports; GAP-1209), and an account
	// the guardian has not written the file for yet (a fresh install or a
	// newly enrolled user; GAP-1267), which is a warning until its pass.
	homeOf := map[string]string{}
	scope, _ := (&policyManager{env: env}).copilotAccountScope(validated.Loaded)
	for _, home := range scope.unclear {
		r.MarkSecurityIncomplete(codeCopilotHomeUnclear)
		r.AddWarning(codeCopilotHomeUnclear, fmt.Sprintf(
			"the accounts that hold %s could not be read clearly from the directory in this run, so DefenseClaw's Copilot Local hook there is not checked; its account was deleted and the home is neither called free nor failed; run `%s` again in a minute",
			boundedGuardianReason(home), env.lifecycleCommand(ActionVerify)))
	}
	for _, home := range scope.scoped {
		homeOf[enterprisepolicy.CopilotVSCodeLocalHookFilePath(home)] = home
		homeOf[enterprisepolicy.CopilotPluginHooksPath(home)] = home
	}
	// The guardian keeps its record in its data directory (GAP-1761); an
	// earlier build left it next to the manifest.
	written := map[string]bool{}
	for _, record := range []string{
		filepath.Join(env.Layout.GuardianAuthDir, enterprisehooks.UnixCopilotVSCodeAccountsFileName),
		enterprisehooks.UnixCopilotVSCodeAccountsPath(env.Layout.ManifestPath),
	} {
		for _, home := range env.accountHomes(record) {
			written[home] = true
		}
	}
	var drift []string
	for _, state := range result.States {
		var changed, pending []string
		for _, path := range state.UserFileDrift {
			home, known := homeOf[path]
			if known {
				if _, err := os.Lstat(home); errors.Is(err, os.ErrNotExist) {
					continue
				}
			}
			if known && !written[home] {
				pending = append(pending, path)
				continue
			}
			changed = append(changed, path)
		}
		if len(state.UserFileForeign) > 0 {
			drift = append(drift, fmt.Sprintf(
				"DefenseClaw's %s Local hook or plugin cannot be replaced for enrolled users: %s; the hook guardian leaves it in place: move the independent handlers aside or repair the file, then the guardian can write DefenseClaw's hooks on its next pass",
				state.Connector, firstPaths(state.UserFileForeign)))
			r.SecurityComplete = false
		}
		if len(pending) > 0 {
			r.AddWarning(codeGuardianUserFilePending, fmt.Sprintf(
				"DefenseClaw's %s hook file is not written yet for %d newly enrolled user(s): %s; the hook guardian writes it on its first pass for them",
				state.Connector, len(pending), firstPaths(pending)))
		}
		if len(changed) == 0 {
			continue
		}
		drift = append(drift, fmt.Sprintf(
			"DefenseClaw's %s hook file is missing, modified or has changed permissions for %d enrolled user(s): %s; the hook guardian rewrites it on its next pass",
			state.Connector, len(changed), firstPaths(changed)))
		r.SecurityComplete = false
	}
	if result.PublicPolicyProblem != "" {
		// The hook's foreign-hook guard refuses the summary, so every managed
		// hook call of every user is denied (GAP-2387).
		drift = append(drift, fmt.Sprintf(
			"the machine policy summary that every managed hook call reads is refused, so every hook call is denied: %s; `%s` rewrites it root-owned 0644",
			boundedGuardianReason(result.PublicPolicyProblem), env.lifecycleCommand("ensure")))
		r.SecurityComplete = false
	}
	return append(gone, drift...)
}

// driftConflicts are the conflicts of a connector whose DefenseClaw entries
// are in its vendor file but drifted from what a publish writes.
func driftConflicts(connector string, result enterprisepolicy.Result) []string {
	for _, state := range result.States {
		if state.Connector == connector && state.Drift && state.OwnedEntries > 0 {
			return state.Conflicts
		}
	}
	return nil
}

// claudeVersionFloorConflict starts every Claude Code version floor conflict.
const claudeVersionFloorConflict = "Claude Code version floor: "

// verifyOnlyExport is the remedy for a connector whose vendor file DefenseClaw
// only verifies (ownership verify_only): the administrator deploys the
// export, then runs ensure so the deployment uses the hooks again. It is ""
// for a file DefenseClaw writes, which repair restores.
func (e *Env) verifyOnlyExport(connector string, result enterprisepolicy.Result) string {
	for _, state := range result.States {
		if state.Connector == connector && state.Ownership == config.MachinePolicyOwnershipVerifyOnly {
			return fmt.Sprintf("missing_defenseclaw_hooks: DefenseClaw does not write this file (ownership: verify_only), so repair does not restore it; deploy the output of `%s enterprise policy export --connector %s` through your policy tool, then run `%s`",
				filepath.Join(e.Layout.BinDir, binGateway), connector, e.lifecycleCommand(ActionEnsure))
		}
	}
	return ""
}

// machinePolicyIncomplete reports whether the result warns that a vendor
// machine policy does not protect a connector, which security_complete
// cannot be while it is so.
func machinePolicyIncomplete(r *enterprisestatus.Result) bool {
	return hasMessageCode(r.Warnings, codeMachinePolicyIncomplete)
}

// codeGuardianUserFilePending names enrolled users whose guardian-owned
// per-user hook file the guardian has not written yet.
const codeGuardianUserFilePending = "guardian_user_file_pending"

// firstPaths lists up to five paths and counts the rest.
func firstPaths(paths []string) string {
	if len(paths) > 5 {
		paths = append(append([]string{}, paths[:5]...), fmt.Sprintf("and %d more", len(paths)-5))
	}
	return strings.Join(paths, ", ")
}

// codeNoConnectorsEnabled names a deployment whose config enables no
// connector although the enumerator found users to protect.
const codeNoConnectorsEnabled = "no_connectors_enabled"

// warnNoConnectorsEnabled reports a config that enrols no connector on a
// host with eligible users: the enumerator publishes no target for them, and
// status would otherwise read coverage and security complete with 0 targets.
// verify fails on it (GAP-0221). The connectors counted are the enumerator's
// own set, so the singular guardrail.connector the per-user CLI writes counts
// unless guardrail.connectors disables it (GAP-0263).
func (l *lifecycle) warnNoConnectorsEnabled(validated *validatedConfig) {
	env, r := l.env, l.result
	if len(enterprisehooks.EffectiveUnixHookConnectors(validated.Loaded, connector.NewDefaultRegistry())) > 0 {
		return
	}
	data, err := readBounded(env.P(enterprisehooks.UnixEligibleAccountsPath(env.Layout.ManifestPath)), maxInputBytes)
	if err != nil {
		return
	}
	var record struct {
		Accounts []json.RawMessage `json:"accounts"`
	}
	if json.Unmarshal(data, &record) != nil || len(record.Accounts) == 0 {
		return
	}
	users := "users"
	if len(record.Accounts) == 1 {
		users = "user"
	}
	// Name what counts and what was ignored: an administrator with an
	// openclaw entry read "enables no guardrail.connectors entry" as wrong
	// (GAP-0272).
	ignored := ""
	if entries := ignoredConnectorEntries(validated.Loaded, env.GOOS); len(entries) > 0 {
		ignored = " (ignored: " + strings.Join(entries, ", ") + ")"
	}
	r.AddWarning(codeNoConnectorsEnabled, fmt.Sprintf(
		"the enumerator found %d eligible %s, but config.yaml enables no connector the managed deployment protects in guardrail.connector or guardrail.connectors%s, so DefenseClaw protects no agent; enable the connectors to protect (for example guardrail.connectors.claudecode: {}) and run `%s`",
		len(record.Accounts), users, ignored, env.lifecycleCommand("ensure")))
	r.MarkSecurityIncomplete(codeNoConnectorsEnabled)
}

// codeAssetPolicyNotEnforced names an asset_policy default deny or
// registry_required that nothing on the host applies.
const codeAssetPolicyNotEnforced = "asset_policy_not_enforced"

// codeAssetPolicyRegistryEmpty names a registry_required whose empty
// registry refuses every asset of the type (p0 GAP-0940).
const codeAssetPolicyRegistryEmpty = "asset_policy_registry_empty"

// warnUnenforcedAssetPolicy reports an asset_policy default deny or
// registry_required that blocks nothing: a managed Linux or macOS host runs
// no install watcher for the users' skills, plugins and MCP servers, unless
// gateway.watcher names folders, and the hooks apply only the denied lists
// while runtime_detection is off. ensure, status and verify said nothing
// and the administrator's deny-by-default was silently inert (GAP-0957).
func (l *lifecycle) warnUnenforcedAssetPolicy(validated *validatedConfig) {
	if validated == nil || validated.Loaded == nil {
		return
	}
	watcher := validated.Loaded.Gateway.Watcher
	watched := func(targetType string) bool {
		switch targetType {
		case "skill":
			return watcher.Enabled && watcher.Skill.Enabled && len(watcher.Skill.Dirs) > 0
		case "plugin":
			return watcher.Enabled && watcher.Plugin.Enabled && len(watcher.Plugin.Dirs) > 0
		default:
			return false
		}
	}
	for _, message := range validated.Loaded.UnenforcedAssetPolicyRules(watched) {
		l.result.AddWarning(codeAssetPolicyNotEnforced, message)
	}
	for _, message := range validated.Loaded.EmptyRequiredAssetRegistries(watched) {
		l.result.AddWarning(codeAssetPolicyRegistryEmpty, message)
	}
}

// ignoredConnectorEntries lists the guardrail.connector and
// guardrail.connectors entries of a config whose effective connector set is
// empty, each with why it does not count.
func ignoredConnectorEntries(cfg *config.Config, goos string) []string {
	if cfg == nil {
		return nil
	}
	names := []string{cfg.Guardrail.Connector}
	for name := range cfg.Guardrail.Connectors {
		names = append(names, name)
	}
	platform := map[string]string{"linux": "Linux", "darwin": "macOS"}[goos]
	seen := map[string]bool{}
	out := []string{}
	for _, name := range names {
		key := strings.ToLower(strings.TrimSpace(name))
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		if !cfg.Guardrail.EffectiveEnabled(name) {
			out = append(out, key+" (enabled: false)")
		} else {
			out = append(out, key+" (not supported by managed enterprise on "+platform+")")
		}
	}
	sort.Strings(out)
	return out
}

func intersectSorted(values, allowed []string) []string {
	out := []string{}
	for _, value := range values {
		if contains(allowed, value) && !contains(out, value) {
			out = append(out, value)
		}
	}
	sort.Strings(out)
	return out
}

// republishMachinePolicy repairs DefenseClaw's vendor machine policy entries
// between transactions (the reconcile action). A verified view of the same
// covered connectors can be pinned without restarting services. A changed
// covered set still needs ensure to apply the deployment.
func (l *lifecycle) republishMachinePolicy(record *Deployment) {
	env, r := l.env, l.result
	raw, err := readBounded(env.P(env.Layout.ConfigPath), maxInputBytes)
	if err != nil {
		r.AddWarning(codeMachinePolicy, "read config: "+err.Error())
		return
	}
	validated, err := env.validateConfig(raw)
	if err != nil {
		r.AddWarning(codeMachinePolicy, err.Error())
		return
	}
	intended, err := env.MachinePolicy.Intended(validated.Loaded)
	if err != nil {
		r.AddWarning(codeMachinePolicy, err.Error())
		return
	}
	// Reconcile is how an administrator accepts an edit of a shared vendor
	// file: this publish keeps it, and the verified view is re-pinned below.
	// Ensure and repair put back the published file instead (GAP-1928).
	result, publishErr := func() (enterprisepolicy.Result, error) {
		env.adoptMachinePolicyEdits = true
		defer func() { env.adoptMachinePolicyEdits = false }()
		return env.MachinePolicy.Publish(validated.Loaded)
	}()
	if isCoded(publishErr, codeMachinePolicy) {
		r.AddWarning(codeMachinePolicy, publishErr.Error())
		return
	}
	env.reportMachinePolicy(r, intended, result, publishErr)
	if record != nil && record.MachinePolicyConnectors != nil &&
		!sameStrings(coveredMachinePolicy(intended, result), intersectSorted(record.MachinePolicyConnectors, intended)) {
		r.AddWarning(codeMachinePolicyIncomplete, "the machine-policy connectors in place differ from the runtime descriptor; run ensure")
	}
	if record != nil && len(record.MachinePolicyConnectors) != 0 && publishErr == nil {
		l.repinVerifiedMachinePolicyView(record, validated.Loaded, intended)
	}
}

// repinVerifiedMachinePolicyView changes only the policy-view digests in the
// committed descriptor. The root-side verifier must accept every machine
// policy source and the covered set must still match the running deployment.
// A partial publish, an outranking source, or a changed connector set cannot
// become a new trusted pin through reconcile.
func (l *lifecycle) repinVerifiedMachinePolicyView(record *Deployment, cfg *config.Config, intended []string) {
	env, r := l.env, l.result
	opts := enterprisepolicy.LayoutOptions(env.Layout, "", "")
	opts.GOOS, opts.Root, opts.SkipTrustChecks = env.GOOS, env.Root, env.Root != ""
	before := make(map[string]string, len(record.MachinePolicyConnectors))
	beforeUsers := make(map[string]map[string]string)
	for _, name := range record.MachinePolicyConnectors {
		digest, err := enterprisepolicy.PolicyViewDigest(opts, name)
		if err != nil {
			r.AddWarning(codeMachinePolicyIncomplete, fmt.Sprintf("cannot re-pin %s policy view: %v", name, err))
			return
		}
		before[name] = digest
		// describe reports an account entry that can not be pinned.
		beforeUsers[name], _, _ = enterprisepolicy.PolicyViewUserPins(opts, name)
	}
	verified, verifyErr := env.MachinePolicy.Verify(cfg)
	if verifyErr != nil || !verified.Complete() ||
		!sameStrings(coveredMachinePolicy(intended, verified), record.MachinePolicyConnectors) {
		return // describe reports any stale pin; machine-policy coverage is reported separately
	}
	path := env.P(env.Layout.DescriptorPath)
	if err := env.Trust(path, TrustAdminFile); err != nil {
		r.AddWarning(codeMachinePolicyIncomplete, "cannot re-pin the policy view: runtime descriptor is not trusted: "+err.Error())
		return
	}
	previous, err := readBounded(path, 64<<10)
	if err != nil || record.Files[env.Layout.DescriptorPath] != sha256Bytes(previous) {
		r.AddWarning(codeMachinePolicyIncomplete, "cannot re-pin the policy view: runtime descriptor differs from the committed deployment; run ensure")
		return
	}
	descriptor, err := managed.ParseRuntimeDescriptor(previous)
	if err != nil || !sameStrings(descriptor.MachinePolicyConnectors, record.MachinePolicyConnectors) {
		r.AddWarning(codeMachinePolicyIncomplete, "cannot re-pin the policy view: runtime descriptor connector set differs from the committed deployment; run ensure")
		return
	}
	digests := make(map[string]string, len(record.MachinePolicyConnectors))
	users := make(map[string]map[string]string)
	var repinned []string
	for _, name := range record.MachinePolicyConnectors {
		digest, err := enterprisepolicy.PolicyViewDigest(opts, name)
		if err != nil {
			r.AddWarning(codeMachinePolicyIncomplete, fmt.Sprintf("cannot re-pin %s policy view: %v", name, err))
			return
		}
		if digest != before[name] {
			r.AddWarning(codeMachinePolicyIncomplete, fmt.Sprintf("%s policy view changed during root verification; run ensure after the policy update finishes", name))
			return
		}
		digests[name] = digest
		pins, _, _ := enterprisepolicy.PolicyViewUserPins(opts, name)
		if !maps.Equal(pins, beforeUsers[name]) {
			r.AddWarning(codeMachinePolicyIncomplete, fmt.Sprintf("%s per-account policy view changed during root verification; run ensure after the policy update finishes", name))
			return
		}
		if len(pins) != 0 {
			users[name] = pins
		}
		if digest != descriptor.PolicyViewDigests[name] || !maps.Equal(pins, descriptor.PolicyViewUserSources[name]) {
			repinned = append(repinned, name)
		}
	}
	descriptor.PolicyViewDigests = digests
	descriptor.PolicyViewUserSources = users
	updated, err := managed.MarshalRuntimeDescriptor(descriptor)
	if err != nil {
		r.AddWarning(codeMachinePolicyIncomplete, "cannot re-pin the policy view: "+err.Error())
		return
	}
	if bytes.Equal(updated, previous) {
		return
	}
	if err := env.writeFileAtomic(path, updated, 0o644, rootOwner()); err != nil {
		r.AddWarning(codeMachinePolicyIncomplete, "cannot write the verified policy-view pin: "+err.Error())
		return
	}
	committed := *record
	committed.Files = copyStringMap(record.Files)
	committed.Files[env.Layout.DescriptorPath] = sha256Bytes(updated)
	committed.UpdatedAt = env.Now().UTC().Format(time.RFC3339)
	if err := env.saveDeployment(&committed); err != nil {
		if restoreErr := env.writeFileAtomic(path, previous, 0o644, rootOwner()); restoreErr != nil {
			r.AddWarning(codeMachinePolicyIncomplete, fmt.Sprintf("cannot record the verified policy-view pin: %v; cannot restore the previous descriptor: %v", err, restoreErr))
		} else {
			r.AddWarning(codeMachinePolicyIncomplete, "cannot record the verified policy-view pin: "+err.Error())
		}
		return
	}
	*record = committed
	// Reported for every action, reconcile included: an administrator's
	// policy edit becomes the trusted view only here.
	r.Changes = append(r.Changes, fmt.Sprintf("pinned the verified vendor machine-policy view of %s in the runtime descriptor", strings.Join(repinned, ", ")))
}
