// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package enterprisepolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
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
	state, err := darwinSecureClientCoworkState(opts)
	if err != nil {
		return state, err
	}
	path := state.Paths[0]
	recordFile, err := recordPath(opts, secureClientCoworkRecord)
	if err != nil {
		return state, err
	}
	if !opts.SkipTrustChecks {
		if enabled {
			if err := validateTrustedAncestors(opts, platformPath(opts, recordFile)); err != nil {
				return state, err
			}
		} else {
			for _, location := range []string{recordFile, path} {
				if err := validateCoworkCleanupPath(opts, location); err != nil && !errors.Is(err, os.ErrNotExist) {
					return state, err
				}
			}
		}
	}
	record, err := loadRecord(opts, secureClientCoworkRecord)
	if err != nil {
		return state, err
	}
	if record != nil && record.Path != path {
		return state, fmt.Errorf("ownership record for Cowork refers to a different path: %s", record.Path)
	}
	if !enabled && record == nil {
		return removeUnrecordedSecureClientCowork(opts, path, state, false)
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
		return state, fmt.Errorf("unowned file at Cowork machine policy path %s", path)
	}
	state.Changed, err = publishWithRecord(opts, secureClientCoworkRecord, path, current, exists, rendered, matches, strip, &state)
	if err == nil && len(state.Conflicts) != 0 {
		err = fmt.Errorf("machine policy for Cowork: %s", state.Conflicts[0])
	}
	return state, err
}

func darwinSecureClientCoworkState(opts Options) (State, error) {
	if opts.goos() != "darwin" {
		return State{}, errors.New("machine policy for Secure Client Cowork applies only to macOS")
	}
	dir, err := ClaudeManagedDir(opts)
	if err != nil {
		return State{}, err
	}
	path := joinFor(opts, joinFor(opts, dir, "managed-settings.d"), secureClientCoworkDropInName)
	return State{Connector: secureClientCoworkRecord, Route: RouteMachinePolicy, Paths: []string{path}}, nil
}

// RemoveDarwinSecureClientCoworkExact removes only the exact current render
// from the trusted Claude policy tree. A bundle gateway can use it when the
// installed gateway or the ownership record lies beneath a shared ACL.
func RemoveDarwinSecureClientCoworkExact(opts Options) (State, error) {
	state, err := darwinSecureClientCoworkState(opts)
	if err != nil {
		return state, err
	}
	path := state.Paths[0]
	if !opts.SkipTrustChecks {
		if err := validateCoworkCleanupPath(opts, path); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return state, nil
			}
			return state, err
		}
	}
	return removeUnrecordedSecureClientCowork(opts, path, state, true)
}

// A publication can reach the filesystem just before ownership state is
// saved. Recover only the exact body in a trusted file. Unknown bytes or
// ancestry are insufficient evidence of ownership and stay in place.
func removeUnrecordedSecureClientCowork(opts Options, path string, state State, requireExact bool) (State, error) {
	current, exists, err := readPolicyFile(opts, path)
	if err != nil {
		return state, err
	}
	if !exists {
		return state, nil
	}
	rendered, err := renderSecureClientCoworkDropIn()
	if err != nil {
		return state, err
	}
	if !bytes.Equal(current, rendered) {
		if requireExact {
			return state, fmt.Errorf("Cowork machine policy at %s differs from the published render; cleanup requires a trusted ownership record", path)
		}
		return state, nil
	}
	if err := removePolicyFileOver(opts, path, policyFileBase{exists: true, data: current}); err != nil {
		return state, err
	}
	state.Changed = true
	return state, nil
}

// Walk from the root so resolving each child happens under a parent whose
// mode and ACL already prevent an unprivileged account from swapping it.
func validateCoworkCleanupPath(opts Options, path string) error {
	root := opts.Root
	if root == "" {
		root = "/"
	}
	locations := append([]string{platformPath(opts, path)}, publishedDirs(opts, path)...)
	locations = append(locations, root)
	for i, location := range slices.Backward(locations) {
		if err := validateTrustedElement(location, i != 0); err != nil {
			return err
		}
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
