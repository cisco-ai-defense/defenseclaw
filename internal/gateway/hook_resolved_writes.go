// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"maps"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

type resolvedWritesContextKey struct{}

type shellStartupContextKey struct{}

// shellStartupFromContext is the agent's shell startup the hook client sent
// (nil: no header).
func shellStartupFromContext(ctx context.Context) *hookpaths.ShellStartup {
	startup, _ := ctx.Value(shellStartupContextKey{}).(*hookpaths.ShellStartup)
	return startup
}

func resolvedWritesFromContext(ctx context.Context) map[string]string {
	targets, _ := ctx.Value(resolvedWritesContextKey{}).(map[string]string)
	return targets
}

// commandHookResolvedWrites is the client's write-target evidence for a
// Claude Code or Codex command-hook tool call. On a managed host outside
// Secure Client, both the native hook and the shell hooks resolve every
// shell call as the user and send the header. A shell call from a verified
// managed hook peer without it means the client resolver failed, so no
// operand is described: the evidence is incomplete, and a write the gateway
// cannot place itself fails closed (GAP-0280). In-agent plugin connectors
// send no header and never reach this path.
//
// The client keys its evidence by the folder the agent reported (CWDKey),
// while the gateway judges the call in that folder's physical spelling
// (sanitizeHookCWD). The map is read in the gateway's spelling
// (evidenceInCWDSpelling).
func commandHookResolvedWrites(ctx context.Context, cfg *config.Config, input actionfacts.Input) map[string]string {
	targets := resolvedWritesFromContext(ctx)
	if targets != nil {
		return evidenceInCWDSpelling(targets, input.CWD)
	}
	if runtime.GOOS == "windows" || isSandboxHookRequest(ctx) ||
		cfg != nil && cfg.SecureClientIntegration() {
		return targets
	}
	if _, managed := managedHookPeerFromContext(ctx); !managed ||
		!trustedBashExecutionTool(input.Tool) || len(bytes.TrimSpace(input.Args)) == 0 {
		return targets
	}
	return map[string]string{hookpaths.TruncatedKey: "1"}
}

// evidenceInCWDSpelling is the hook client's write-target map read in the
// spelling of the folder this gateway judges the call in. The client keys
// every operand by the folder the agent reported (CWDKey, /tmp/x) and records
// that folder's physical form (DirectoryFactPrefix, /private/tmp/x); the
// gateway resolves the same folder to its physical form and asks by that
// spelling, so no answer matched and a managed copy in a symlinked folder
// (macOS /tmp, a linked project root) was a write the client "did not
// describe": a fail-closed authorized-keys block (rel-1-0-10:GAP-2392). The
// two spellings name the same files (the only link between them is the
// folder's own, which the client resolved), so each answer under the
// reported folder is also listed under the physical one. An answer the map
// already holds for a physical spelling is kept; nothing is removed.
func evidenceInCWDSpelling(targets map[string]string, cwd string) map[string]string {
	logical := targets[hookpaths.CWDKey]
	if cwd == "" || logical == "" || !filepath.IsAbs(cwd) || !filepath.IsAbs(logical) {
		return targets
	}
	cwd, logical = filepath.Clean(cwd), filepath.Clean(logical)
	physical := targets[hookpaths.DirectoryFactPrefix+logical]
	if logical == cwd || !filepath.IsAbs(physical) || filepath.Clean(physical) != cwd {
		return targets
	}
	respell := func(path string) (string, bool) {
		if path == logical {
			return cwd, true
		}
		if rest, below := strings.CutPrefix(path, logical+string(filepath.Separator)); below {
			// Only a clean rest is respelled: the client keeps a .. step
			// that crossed a link unclean, and joining it would clean it
			// into a different file than the answer describes.
			if rest == "" || filepath.Clean(rest) != rest {
				return "", false
			}
			return filepath.Join(cwd, rest), true
		}
		return "", false
	}
	var added map[string]string
	for key, value := range targets {
		prefix, path := "", key
		if strings.HasPrefix(key, "\x00") {
			colon := strings.IndexByte(key[1:], ':')
			if colon < 0 {
				continue
			}
			prefix, path = key[:colon+2], key[colon+2:]
		}
		physicalPath, ok := respell(path)
		if !ok {
			continue
		}
		alias := prefix + physicalPath
		if _, present := targets[alias]; present {
			continue
		}
		if added == nil {
			added = make(map[string]string)
		}
		added[alias] = value
	}
	if len(added) == 0 {
		return targets
	}
	out := maps.Clone(targets)
	maps.Copy(out, added)
	return out
}
