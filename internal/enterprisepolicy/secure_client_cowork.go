// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package enterprisepolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
)

const secureClientCoworkDropInName = "90-defenseclaw-secure-client-cowork.json"

// Cowork reads Claude Code's machine settings and runs on behalf of an
// interactive account. Use that account's existing Secure Client hook and
// credential, with no second gateway call for ordinary Claude Code sessions.
// A user without a rendered hook, or an app holding a cached registration
// after uninstall, keeps Secure Client's hook-unavailable behavior.
const secureClientCoworkHook = `[ "${` + hookexec.CoworkEnvFlag + `:-}" = 1 ] || exit 0
[ "$(/usr/bin/id -u)" != 0 ] || exit 0
case "${HOME:-}" in /*) ;; *) exit 0 ;; esac
hook="$HOME/` + config.DefaultDataDirName + `/hooks/claude-code-hook.sh"
[ -O "$hook" ] && [ -f "$hook" ] && [ ! -L "$hook" ] && [ -x "$hook" ] || exit 0
exec "$hook"`

// PublishDarwinSecureClientCowork reconciles only Secure Client's Cowork
// registration. Standalone's Claude Code drop-in and administrator settings
// have independent ownership and are never written by this path.
func PublishDarwinSecureClientCowork(opts Options, enabled bool) (State, error) {
	if opts.goos() != "darwin" {
		return State{}, errors.New("Secure Client Cowork machine policy applies only to macOS")
	}
	dir, err := ClaudeManagedDir(opts)
	if err != nil {
		return State{}, err
	}
	path := joinFor(opts, joinFor(opts, dir, "managed-settings.d"), secureClientCoworkDropInName)
	state := State{Connector: secureClientCoworkRecord, Route: RouteMachinePolicy, Paths: []string{path}}

	recordFile, err := recordPath(opts, secureClientCoworkRecord)
	if err != nil {
		return state, err
	}
	if !opts.SkipTrustChecks {
		if err := validateTrustedAncestors(opts, platformPath(opts, recordFile)); err != nil {
			return state, err
		}
	}
	record, err := loadRecord(opts, secureClientCoworkRecord)
	if err != nil {
		return state, err
	}
	if record != nil && record.Path != path {
		return state, fmt.Errorf("Cowork ownership record refers to a different path: %s", record.Path)
	}
	if !enabled && record == nil {
		return removeUnrecordedSecureClientCowork(opts, path, state)
	}

	rendered, err := renderSecureClientCoworkDropIn()
	if err != nil {
		return state, err
	}
	strip := wholeFileStrip(func(current []byte) bool { return bytes.Equal(current, rendered) })
	if !enabled {
		err = restoreOrStrip(opts, secureClientCoworkRecord, path, strip, true, &state)
		return state, err
	}

	current, exists, err := readPolicyFile(opts, path)
	if err != nil {
		return state, err
	}
	matches := exists && bytes.Equal(current, rendered)
	if exists && !matches && !publishedByRecord(record, path) {
		return state, fmt.Errorf("Cowork machine policy path %s already holds an unowned file", path)
	}
	state.Changed, err = publishWithRecord(opts, secureClientCoworkRecord, path, current, exists, rendered, matches, strip, &state)
	if err == nil && len(state.Conflicts) != 0 {
		err = fmt.Errorf("Cowork machine policy: %s", state.Conflicts[0])
	}
	return state, err
}

// A publication can reach the filesystem just before ownership state is
// saved. Recover only the exact body in a trusted file. Unknown bytes or
// ancestry are insufficient evidence of ownership and stay in place.
func removeUnrecordedSecureClientCowork(opts Options, path string, state State) (State, error) {
	current, exists, err := readPolicyFileWith(opts, path, validateUnrecordedSecureClientCowork)
	if err != nil || !exists {
		return state, nil
	}
	rendered, err := renderSecureClientCoworkDropIn()
	if err != nil || !bytes.Equal(current, rendered) {
		return state, err
	}
	if err := removePolicyFileOver(opts, path, policyFileBase{exists: true, data: current}); err != nil {
		return state, err
	}
	state.Changed = true
	return state, nil
}

func validateUnrecordedSecureClientCowork(opts Options, path string) error {
	if err := validateTrustedPolicyFile(opts, path); err != nil {
		return err
	}
	for _, location := range append(publishedDirs(opts, path), path) {
		problem, err := publishedDirWriteACLProblem(opts, location)
		if err != nil {
			return err
		}
		if problem != "" {
			return errors.New(problem)
		}
	}
	return nil
}

func renderSecureClientCoworkDropIn() ([]byte, error) {
	groups, err := connector.ManagedHookGroupsForOS(ConnectorClaudeCode, "", "darwin")
	if err != nil {
		return nil, err
	}
	hooks := newObject()
	for _, group := range groups {
		if !slices.Contains(connector.CoworkPluginHookEvents, group.Event) {
			continue
		}
		handler := newObject()
		handler.set("type", "command")
		// Keep the fixed script in the shell-form command. If a client
		// ignores exec-form arguments, a bare shell would read hook input
		// as shell source. The hook event must travel only on stdin.
		handler.set("command", secureClientCoworkHook)
		handler.set("timeout", json.Number(fmt.Sprint(group.Timeout)))
		if group.Async {
			handler.set("async", true)
		}
		entry := newObject()
		if group.Matcher != "" {
			entry.set("matcher", group.Matcher)
		}
		entry.set("hooks", []any{handler})
		hooks.set(group.Event, []any{entry})
	}
	doc := newObject()
	doc.set("hooks", hooks)
	return encodeOrdered(doc)
}
