// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/codesig"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

const codexDesktopCLI = "Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"

func prepareCodexNativeReviewSetup(team string, opts connector.SetupOpts) (*codexNativeReviewPreparation, error) {
	if runtime.GOOS != "darwin" || opts.ManagedEnterprise || opts.SecureClientHookDelivery ||
		opts.HookContractID != "codex-hooks-v4" || !opts.HookAPITokenScoped {
		return nil, errors.New("native review requires a per-user macOS Codex v4 hook with a scoped gateway credential")
	}
	launcher := connector.NativeHookExecutable()
	command, err := connector.BuildCodexNativeReviewHookCommand(launcher, team, opts.DataDir, opts.APIAddr)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	clients, err := installedCodexReviewClients(opts.AgentExecutable)
	if err != nil {
		return nil, err
	}
	files := append(append([]string{launcher}, hookexec.CodexNativeReviewAppFiles()...), clients...)
	identities, err := codexNativeReviewFileIdentities(files)
	if err != nil {
		return nil, err
	}
	if err := hookexec.VerifyCodexNativeReviewApp(ctx, team); err != nil {
		return nil, err
	}
	for _, path := range clients {
		// OpenAI signs the stock embedded CLI with the identifier `codex`.
		// Discovery will execute the client, so an unverified launcher leaves
		// the ordinary shared registration in place.
		if !codesig.VerifyDarwin(ctx, path, codesig.Darwin{TeamID: "2DC432GLL2", Identifier: "codex"},
			codesig.DarwinOptions{Pin: []string{path}}).Verified {
			return nil, fmt.Errorf("could not verify the installed Codex launcher at %s", path)
		}
		if err := connector.CheckCodexNativeReviewClient(ctx, path); err != nil {
			return nil, fmt.Errorf("the installed Codex launcher at %s cannot use native review: %w", path, err)
		}
	}
	if !codexNativeReviewFilesMatch(identities) {
		return nil, errors.New("the DefenseClaw app or a Codex launcher changed during setup")
	}
	return &codexNativeReviewPreparation{
		options: connector.SetupOpts{
			DataDir: opts.DataDir, APIAddr: opts.APIAddr, HookContractID: opts.HookContractID,
			CodexNativeReview: &connector.CodexNativeReviewSetup{TeamID: team, HookCommand: command},
		},
		clients: clients, selected: opts.AgentExecutable,
		files: identities, profile: connector.CodexUserConfigPath(),
	}, nil
}

func installedCodexReviewClients(selected string) ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	desktops := []string{
		filepath.Join("/Applications", "Codex.app", codexDesktopCLI),
		filepath.Join("/Applications", "ChatGPT.app", codexDesktopCLI),
		filepath.Join(home, "Applications", "Codex.app", codexDesktopCLI),
		filepath.Join(home, "Applications", "ChatGPT.app", codexDesktopCLI),
	}
	if strings.HasSuffix(selected, "/"+codexDesktopCLI) {
		desktops = append(desktops, selected)
	}
	seen := make(map[string]bool)
	clients := make([]string, 0, len(desktops)+3)
	add := func(path string) error {
		if path == "" {
			return nil
		}
		if !filepath.IsAbs(path) {
			return errors.New("found a relative Codex launcher path")
		}
		resolved, err := winpath.EvalLinks(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		resolved, err = nativeCodexReviewExecutable(resolved)
		if err != nil {
			return err
		}
		if !seen[resolved] {
			seen[resolved] = true
			clients = append(clients, resolved)
		}
		return nil
	}
	for _, path := range desktops {
		if err := add(path); err != nil {
			return nil, err
		}
	}
	if len(clients) == 0 {
		return nil, errors.New("could not find the installed Codex Desktop launcher")
	}
	pathCLI, _ := exec.LookPath("codex")
	for _, path := range []string{selected, pathCLI, "/opt/homebrew/bin/codex", "/usr/local/bin/codex"} {
		if err := add(path); err != nil {
			return nil, err
		}
	}
	return clients, nil
}

func nativeCodexReviewExecutable(path string) (string, error) {
	binDir := filepath.Dir(path)
	packageDir := filepath.Dir(binDir)
	if filepath.Base(path) != "codex.js" || filepath.Base(binDir) != "bin" ||
		filepath.Base(packageDir) != "codex" || filepath.Base(filepath.Dir(packageDir)) != "@openai" {
		return path, nil
	}
	// Follow the official npm launcher's platform package layout without
	// running its JavaScript wrapper. The selected Mach-O is then verified.
	arch, triple := "arm64", "aarch64-apple-darwin"
	if runtime.GOARCH == "amd64" {
		arch, triple = "x64", "x86_64-apple-darwin"
	}
	platform := filepath.Join("@openai", "codex-darwin-"+arch)
	rel := filepath.Join("vendor", triple, "bin", "codex")
	scopeDir := filepath.Dir(packageDir)
	for _, candidate := range []string{
		filepath.Join(packageDir, "node_modules", platform, rel),
		filepath.Join(scopeDir, "node_modules", platform, rel),
		filepath.Join(filepath.Dir(scopeDir), platform, rel),
		filepath.Join(packageDir, rel),
	} {
		executable, err := winpath.EvalLinks(candidate)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		return executable, nil
	}
	return "", errors.New("could not find the native executable of an installed Codex npm launcher")
}
