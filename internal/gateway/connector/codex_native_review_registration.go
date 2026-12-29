// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const (
	CodexNativeReviewTool     = "mcp__cua_repl__js"
	CodexNativeReviewMatcher  = "^" + CodexNativeReviewTool + "$"
	codexNativeReviewEvent    = "PreToolUse"
	codexNativeReviewContract = "codex-hooks-v4"
	codexNativeReviewTeamFlag = "--codex-native-review-team-id"
	codexNativeReviewDirFlag  = "--codex-native-review-data-dir"
	codexNativeReviewAPIFlag  = "--api-addr"
	codexNativeReviewTimeout  = 30
)

// CodexNativeReviewSetup is the explicit per-user macOS installation option.
// The caller resolves the hook launcher and checks the signed app and each
// Codex runtime consuming the selected profile before setting this option.
type CodexNativeReviewSetup struct {
	TeamID      string
	HookCommand string
}

func codexNativeReviewCommandSHA256(command string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(command)))
}

// CodexNativeReviewPostureMatches reports whether the verified publication's
// lock describes the exact native registration the caller expects.
func CodexNativeReviewPostureMatches(posture *HookRegistrationPosture, setup *CodexNativeReviewSetup) bool {
	return posture != nil && setup != nil && setup.TeamID != "" && posture.CodexNativeReviewTeamID == setup.TeamID &&
		posture.CodexNativeReviewCommandSHA256 == codexNativeReviewCommandSHA256(setup.HookCommand)
}

// RestoreCodexNativeReviewPosture re-renders an already published command
// from trusted inputs and matches its fingerprint against the prior lock.
// A changed launcher, data directory or endpoint cannot restore that command.
func RestoreCodexNativeReviewPosture(opts SetupOpts, posture *HookRegistrationPosture) (*CodexNativeReviewSetup, error) {
	if posture == nil || (posture.CodexNativeReviewTeamID == "" && posture.CodexNativeReviewCommandSHA256 == "") {
		return nil, nil
	}
	team := posture.CodexNativeReviewTeamID
	command, err := BuildCodexNativeReviewHookCommand(NativeHookExecutable(), team, opts.DataDir, opts.APIAddr)
	setup := &CodexNativeReviewSetup{TeamID: team, HookCommand: command}
	if err != nil || !CodexNativeReviewPostureMatches(posture, setup) {
		return nil, errors.New("prior Codex native review registration no longer matches the installed launcher and gateway")
	}
	opts.CodexNativeReview = setup
	if err := validateCodexNativeReviewSetup(opts, HookContract{ContractID: opts.HookContractID}); err != nil {
		return nil, err
	}
	return setup, nil
}

// CodexUserConfigPath reports the user config path used by Codex setup.
func CodexUserConfigPath() string { return codexConfigPath() }

// BuildCodexNativeReviewHookCommand renders the exact local command for the
// dedicated registration. Quoting the executable protects paths with spaces.
func BuildCodexNativeReviewHookCommand(launcherPath, teamID, dataDir, apiAddr string) (string, error) {
	base := filepath.Base(launcherPath)
	if !codexNativeReviewAbsolutePath(launcherPath) || (base != "defenseclaw-hook" && base != "defenseclaw-gateway") {
		return "", errors.New("native review requires an absolute DefenseClaw hook launcher path")
	}
	if len(teamID) != 10 || strings.IndexFunc(teamID, func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
	}) >= 0 {
		return "", errors.New("native review requires a valid macOS signing team ID")
	}
	if !codexNativeReviewAbsolutePath(dataDir) || dataDir == string(filepath.Separator) {
		return "", errors.New("native review requires an absolute DefenseClaw data directory")
	}
	host, port, addressErr := net.SplitHostPort(apiAddr)
	portNumber, portErr := strconv.ParseUint(port, 10, 16)
	if addressErr != nil || portErr != nil || portNumber == 0 || !net.ParseIP(host).IsLoopback() {
		return "", errors.New("native review requires a numeric loopback gateway address")
	}
	arguments := append(codexNativeReviewCommandPrefix(), teamID,
		codexNativeReviewDirFlag, posixHookCommandWord(dataDir), codexNativeReviewAPIFlag, posixHookCommandWord(apiAddr))
	return posixHookCommandWord(launcherPath) + " " + strings.Join(arguments, " "), nil
}

func codexNativeReviewCommandPrefix() []string {
	return nativeHookBridgeArguments("codex", codexNativeReviewEvent, codexNativeReviewContract,
		[]string{"--fail-mode", "closed", codexNativeReviewTeamFlag})
}

func codexNativeReviewAbsolutePath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && !strings.ContainsAny(path, "\x00\r\n")
}

func codexNativeReviewCommandPins(command string) (team, dataDir, apiAddr string, valid bool) {
	if !strings.Contains(command, " "+codexNativeReviewTeamFlag+" ") {
		return "", "", "", false
	}
	path, args, ok := posixHookCommandSplit(command)
	prefix := " " + strings.Join(codexNativeReviewCommandPrefix(), " ") + " "
	if !ok || !strings.HasPrefix(args, prefix) {
		return "", "", "", false
	}
	team, afterTeam, ok := strings.Cut(args[len(prefix):], " "+codexNativeReviewDirFlag+" ")
	if !ok {
		return "", "", "", false
	}
	dataDir, afterDir, ok := posixHookCommandSplit(afterTeam)
	addressPrefix := " " + codexNativeReviewAPIFlag + " "
	if !ok || !strings.HasPrefix(afterDir, addressPrefix) {
		return "", "", "", false
	}
	apiAddr, _, ok = posixHookCommandSplit(afterDir[len(addressPrefix):])
	canonical, err := BuildCodexNativeReviewHookCommand(path, team, dataDir, apiAddr)
	return team, dataDir, apiAddr, ok && err == nil && command == canonical
}

func isCodexNativeReviewHook(rawHandler interface{}) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	handler, _ := rawHandler.(map[string]interface{})
	command, _ := handler["command"].(string)
	_, _, _, ok := codexNativeReviewCommandPins(command)
	return ok
}

func validateCodexNativeReviewSetup(opts SetupOpts, contract HookContract) error {
	if opts.CodexNativeReview == nil {
		return nil
	}
	if runtime.GOOS != "darwin" || opts.ManagedEnterprise || opts.SecureClientHookDelivery || opts.sandboxNativeOTLP {
		return errors.New("Codex native review requires a per-user macOS connector")
	}
	if contract.ContractID != codexNativeReviewContract {
		return fmt.Errorf("Codex native review requires hook contract %s", codexNativeReviewContract)
	}
	setup := opts.CodexNativeReview
	team, dataDir, apiAddr, ok := codexNativeReviewCommandPins(setup.HookCommand)
	if !ok || team != setup.TeamID || dataDir != opts.DataDir || apiAddr != opts.APIAddr {
		return errors.New("Codex native review launcher command does not match the pinned signing team and gateway")
	}
	return nil
}

// Codex's Rust regex does not support lookahead. The complement accepts any
// other length or a first mismatching character at one of the literal's positions.
func codexNativeReviewOtherToolsMatcher() string {
	tool := CodexNativeReviewTool
	parts := []string{fmt.Sprintf(`.{0,%d}`, len(tool)-1), fmt.Sprintf(`.{%d,}`, len(tool)+1)}
	for i, character := range tool {
		parts = append(parts, fmt.Sprintf(`%s[^%c].*`, tool[:i], character))
	}
	return `(?s)\A(?:` + strings.Join(parts, "|") + `)\z`
}

func addCodexNativeReviewRegistration(table map[string]interface{}, setup *CodexNativeReviewSetup) {
	groups := table[codexNativeReviewEvent].([]interface{})
	groups[0].(map[string]interface{})["matcher"] = codexNativeReviewOtherToolsMatcher()
	table[codexNativeReviewEvent] = append(groups, map[string]interface{}{
		"matcher": CodexNativeReviewMatcher,
		"hooks": []interface{}{map[string]interface{}{
			"type":      "command",
			"command":   setup.HookCommand,
			"timeout":   codexNativeReviewTimeout,
			"onFailure": "block",
		}},
	})
}

func hasCodexNativeReviewRegistration(groups []interface{}) bool {
	for _, rawGroup := range groups {
		group, _ := rawGroup.(map[string]interface{})
		handlers, _ := group["hooks"].([]interface{})
		for _, handler := range handlers {
			if isCodexNativeReviewHook(handler) {
				return true
			}
		}
	}
	return false
}

func checkCodexNativeReviewHookEnabled(hooks map[string]interface{}, configPath string, owned func(interface{}) bool) error {
	state, _ := hooks["state"].(map[string]interface{})
	if len(state) == 0 || hooks[codexNativeReviewEvent] == nil {
		return nil
	}
	eventKey := codexHookEventKeyLabel(codexNativeReviewEvent)
	locations, err := codexHookLocationsMatching(runtime.GOOS, eventKey, hooks[codexNativeReviewEvent], owned)
	if err != nil {
		return err
	}
	keySource := codexHookStateKeySource(configPath)
	for _, location := range locations {
		key := codexHookStateKey(keySource, eventKey, location.groupIndex, location.handlerIndex)
		entry, _ := state[key].(map[string]interface{})
		if entry["enabled"] == false {
			return errors.New("a DefenseClaw Codex PreToolUse hook is disabled in this profile")
		}
	}
	return nil
}

func replaceCodexNativeReviewRegistration(existing, generated []interface{}, isManaged func(interface{}) bool) ([]interface{}, error) {
	for groupIndex, rawGroup := range existing {
		group, _ := rawGroup.(map[string]interface{})
		handlers, _ := group["hooks"].([]interface{})
		if len(handlers) <= 1 {
			continue
		}
		for _, rawHandler := range handlers {
			if isCodexNativeReviewHook(rawHandler) {
				handler := rawHandler.(map[string]interface{})
				return nil, codexSharedGroupHookCopyError{group: groupIndex, command: handler["command"].(string)}
			}
		}
	}
	ordinary, err := replaceCodexHookInPlace(existing, generated[:1], func(handler interface{}) bool {
		return !isCodexNativeReviewHook(handler) && isManaged(handler)
	})
	if err != nil {
		return nil, err
	}
	if len(generated) == 1 {
		return removeCodexHookHandlersPreservingPositions(ordinary, isCodexNativeReviewHook)
	}
	if !hasCodexNativeReviewRegistration(ordinary) {
		for i, rawGroup := range ordinary {
			if isCodexNativeReviewVacantGroup(rawGroup) {
				ordinary[i] = generated[1]
				return ordinary, nil
			}
		}
	}
	return replaceCodexHookInPlace(ordinary, generated[1:], isCodexNativeReviewHook)
}

// Positional trust keys include group and handler indexes. Empty group slots
// keep the indices of later registrations. A shared group whose retained
// handlers would move requires an operator edit before the owned hook can go.
func removeCodexHookHandlersPreservingPositions(groups []interface{}, owned func(interface{}) bool) ([]interface{}, error) {
	remaining := append([]interface{}(nil), groups...)
	for i := len(groups) - 1; i >= 0; i-- {
		group, _ := groups[i].(map[string]interface{})
		handlers, _ := group["hooks"].([]interface{})
		firstOwned := len(handlers)
		for j, handler := range handlers {
			if owned(handler) {
				if firstOwned == len(handlers) {
					firstOwned = j
				}
			} else if firstOwned != len(handlers) {
				ownedHandler, _ := handlers[firstOwned].(map[string]interface{})
				command, _ := ownedHandler["command"].(string)
				return nil, codexSharedGroupHookCopyError{group: i, command: command}
			}
		}
		if firstOwned == len(handlers) {
			continue
		}
		if firstOwned == 0 && i == len(remaining)-1 && len(group) <= 2 {
			remaining = remaining[:i]
		} else {
			group["hooks"] = handlers[:firstOwned]
		}
	}
	return remaining, nil
}

func isCodexNativeReviewVacantGroup(rawGroup interface{}) bool {
	group, _ := rawGroup.(map[string]interface{})
	handlers, ok := group["hooks"].([]interface{})
	return ok && len(handlers) == 0 && len(group) == 2 && group["matcher"] == CodexNativeReviewMatcher
}

func removeCodexOwnedHookEvent(event string, groups []interface{}, hooksDir string) ([]interface{}, error) {
	owned := func(handler interface{}) bool { return isOwnedCodexHookHandler(handler, hooksDir) }
	if runtime.GOOS == "darwin" && event == codexNativeReviewEvent {
		if hasCodexNativeReviewRegistration(groups) {
			return removeCodexHookHandlersPreservingPositions(groups, owned)
		}
		for _, group := range groups {
			if isCodexNativeReviewVacantGroup(group) {
				return removeCodexHookHandlersPreservingPositions(groups, owned)
			}
		}
	}
	return removeMatchingHookHandlers(groups, owned), nil
}
