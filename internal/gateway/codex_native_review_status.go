// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"errors"
	"net/http"
	"os"
	"runtime"
	"slices"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

const codexNativeReviewStatusPath = "/api/v1/codex/native-review/status"

type codexNativeReviewStatus struct {
	State   string `json:"state"`
	Message string `json:"message"`
}

type codexNativeReviewPreparation struct {
	options  connector.SetupOpts
	clients  []string
	selected string
	files    []codexNativeReviewFileIdentity
	profile  string
}

type codexNativeReviewFileIdentity struct {
	path string
	info os.FileInfo
}

func codexNativeReviewFileIdentities(paths []string) ([]codexNativeReviewFileIdentity, error) {
	files := make([]codexNativeReviewFileIdentity, 0, len(paths))
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, errors.New("native review found a launcher that is not a regular file")
		}
		files = append(files, codexNativeReviewFileIdentity{path, info})
	}
	return files, nil
}

func codexNativeReviewFilesMatch(files []codexNativeReviewFileIdentity) bool {
	for _, expected := range files {
		current, err := os.Stat(expected.path)
		if err != nil || !os.SameFile(expected.info, current) || expected.info.Mode() != current.Mode() ||
			expected.info.Size() != current.Size() || !expected.info.ModTime().Equal(current.ModTime()) {
			return false
		}
	}
	return len(files) > 0
}

type codexNativeReviewCheck struct {
	team, dataDir, apiAddr string
	prepared               *codexNativeReviewPreparation
}

func (s *Sidecar) currentCodexNativeReviewStatus() codexNativeReviewStatus {
	cfg := s.currentConfig()
	if cfg == nil {
		return codexNativeReviewStatus{"off", "Codex review is off."}
	}
	registration := connector.LoadHookContractLockEntry(cfg.DataDir, "codex")
	if cfg.Connectors.Codex.NativeReviewTeamID == "" {
		if registration.RegistrationPosture != nil && registration.RegistrationPosture.CodexNativeReviewTeamID != "" {
			return codexNativeReviewStatus{"pending", "Waiting for the gateway to remove the Codex review hook."}
		}
		return codexNativeReviewStatus{"off", "Codex review is off."}
	}
	if runtime.GOOS != "darwin" || managed.IsManagedEnterprise(cfg.DeploymentMode) || cfg.SecureClientIntegration() ||
		!cfg.Guardrail.Enabled || !slices.Contains(cfg.ActiveConnectors(), "codex") {
		return codexNativeReviewStatus{"unavailable", "Codex review requires an enabled per-user macOS Codex connector."}
	}
	pending := codexNativeReviewStatus{"pending", "Waiting for the gateway to verify and register the Codex review hook."}
	if s.health != nil {
		_, admission := s.health.connectorHookAdmission("codex")
		if admission == connectorHookPending {
			return pending
		}
		if admission == connectorHookFailed || admission == connectorHookSkipped {
			return codexNativeReviewStatus{"unavailable", "Codex connector setup did not finish. See Logs for the reason."}
		}
	}
	check := s.codexNativeReview.Load()
	if check == nil || check.team != cfg.Connectors.Codex.NativeReviewTeamID ||
		check.dataDir != cfg.DataDir || check.apiAddr != apiListenAddr(cfg) {
		return pending
	}
	prepared := check.prepared
	if prepared == nil {
		return codexNativeReviewStatus{"unavailable", "The DefenseClaw app or a detected Codex client could not be verified. See Logs for the reason."}
	}
	clients, err := installedCodexReviewClients(prepared.selected)
	if err != nil || !slices.Equal(clients, prepared.clients) || !codexNativeReviewFilesMatch(prepared.files) ||
		connector.CodexUserConfigPath() != prepared.profile {
		return codexNativeReviewStatus{"unavailable", "The Codex profile or an installed executable changed since verification. Restart the gateway to check again."}
	}
	if registration.Connector == "" || !slices.Contains(connector.LoadActiveConnectors(cfg.DataDir), "codex") {
		return pending
	}
	if s.health != nil && !s.health.HasConnector("codex") {
		return codexNativeReviewStatus{"unavailable", "The Codex connector is inactive. See Logs for the reason."}
	}
	if !connector.CodexNativeReviewPostureMatches(registration.RegistrationPosture, prepared.options.CodexNativeReview) ||
		connector.VerifyCodexNativeReviewRegistration(prepared.options) != nil {
		return codexNativeReviewStatus{"unavailable", "The saved Codex review hook could not be verified. See Logs for the reason."}
	}
	return codexNativeReviewStatus{"registered", "The review hook is registered. Relaunch Codex Desktop to use it in new sessions."}
}

func (a *APIServer) handleCodexNativeReviewStatus(w http.ResponseWriter, r *http.Request) {
	if !connector.IsLoopback(r) || a.codexNativeReviewStatus == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSONRefusal(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	a.writeJSON(w, http.StatusOK, a.codexNativeReviewStatus())
}
