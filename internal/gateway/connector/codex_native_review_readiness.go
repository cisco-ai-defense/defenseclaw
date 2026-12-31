// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

var ErrCodexNativeReviewUnsupported = errors.New("could not verify a trusted fail-closed Computer Use hook in Codex")

// VerifyCodexNativeReviewRegistration reads the current user file without
// touching credentials, starting Codex, or accepting an unbounded file read.
func VerifyCodexNativeReviewRegistration(opts SetupOpts) error {
	if opts.CodexNativeReview == nil {
		return ErrCodexNativeReviewUnsupported
	}
	configPath := codexConfigPath()
	data, err := safefile.ReadRegularFileBounded(configPath, 8<<20)
	if err != nil {
		return err
	}
	cfg := map[string]any{}
	if err := parseCodexTOML(data, &cfg); err != nil {
		return err
	}
	hooks, ok := cfg["hooks"].(map[string]any)
	if !ok || codexHooksFeatureDisabled(cfg, configPath) != "" || codexHasCommandlessHandlers(hooks) {
		return ErrCodexNativeReviewUnsupported
	}
	return verifyTrustedCodexHookMatrix(hooks, configPath, filepath.Join(opts.DataDir, "hooks"), opts)
}

// CheckCodexNativeReviewClient checks one already trusted Codex executable.
// Discovery uses a disposable profile and never dispatches a tool or hook.
// Check each launcher sharing the target profile before splitting its hooks.
func CheckCodexNativeReviewClient(ctx context.Context, executable string) error {
	if runtime.GOOS != "darwin" || !filepath.IsAbs(executable) || filepath.Clean(executable) != executable {
		return ErrCodexNativeReviewUnsupported
	}
	initial, err := os.Stat(executable)
	if err != nil || !initial.Mode().IsRegular() || initial.Mode().Perm()&0o111 == 0 {
		return ErrCodexNativeReviewUnsupported
	}
	profileDir, err := os.MkdirTemp("", "defenseclaw-codex-review-")
	if err != nil {
		return fmt.Errorf("create disposable Codex profile: %w", err)
	}
	defer os.RemoveAll(profileDir)
	profileDir, err = winpath.EvalLinks(profileDir)
	if err != nil {
		return fmt.Errorf("resolve disposable Codex profile: %w", err)
	}
	profileTOMLPath := filepath.Join(profileDir, "config.toml")
	key, hash, err := writeCodexReviewProbeConfig(profileTOMLPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	result, err := callCodexAppServer(ctx, executable, profileDir, func(cmd *exec.Cmd) {
		cmd.Dir = profileDir
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
	}, "hooks/list", map[string][]string{"cwds": {profileDir}}, true)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCodexNativeReviewUnsupported, err)
	}
	final, err := os.Stat(executable)
	if err != nil || !os.SameFile(initial, final) || initial.Mode() != final.Mode() ||
		initial.Size() != final.Size() || !initial.ModTime().Equal(final.ModTime()) {
		return fmt.Errorf("executable changed during the Codex hook capability check: %w", ErrCodexNativeReviewUnsupported)
	}
	return verifyCodexReviewProbe(result, key, hash)
}

func writeCodexReviewProbeConfig(profileTOMLPath string) (key, hash string, err error) {
	const event = "pre_tool_use"
	const command = "/usr/bin/true"
	hash, err = codexCommandHookHashForPlatform("darwin", event, CodexNativeReviewMatcher, map[string]any{
		"type": "command", "command": command, "timeout": 2, "onFailure": "block",
	})
	if err != nil {
		return "", "", err
	}
	key = codexHookStateKey(codexHookStateKeySource(profileTOMLPath), event, 0, 0)
	data := fmt.Sprintf(`[features]
hooks = true
apps = false

[analytics]
enabled = false

[[hooks.PreToolUse]]
matcher = %s

[[hooks.PreToolUse.hooks]]
type = "command"
command = %s
timeout = 2
onFailure = "block"

[hooks.state.%s]
trusted_hash = %s
`, strconv.Quote(CodexNativeReviewMatcher), strconv.Quote(command), strconv.Quote(key), strconv.Quote(hash))
	if err := os.WriteFile(profileTOMLPath, []byte(data), 0o600); err != nil {
		return "", "", fmt.Errorf("write disposable Codex hook profile: %w", err)
	}
	return key, hash, nil
}

func verifyCodexReviewProbe(result json.RawMessage, key, hash string) error {
	var response struct {
		Data []struct {
			Hooks []struct {
				Key         string `json:"key"`
				CurrentHash string `json:"currentHash"`
				TrustStatus string `json:"trustStatus"`
				Enabled     bool   `json:"enabled"`
			} `json:"hooks"`
		} `json:"data"`
	}
	if err := json.Unmarshal(result, &response); err != nil {
		return fmt.Errorf("decode Codex hook discovery: %w", err)
	}
	matches := 0
	for _, entry := range response.Data {
		for _, hook := range entry.Hooks {
			if hook.Key != key {
				continue
			}
			if !hook.Enabled || hook.TrustStatus != "trusted" || hook.CurrentHash != hash {
				return ErrCodexNativeReviewUnsupported
			}
			matches++
		}
	}
	if matches != 1 {
		return ErrCodexNativeReviewUnsupported
	}
	return nil
}
