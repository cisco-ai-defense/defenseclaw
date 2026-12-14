// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/defenseclaw/defenseclaw/internal/enterprisepolicy"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/spf13/cobra"
)

var darwinSecureClientCoworkPolicyMu sync.Mutex

func init() {
	enterpriseHookUnixPlatformPrepare = reconcileDarwinSecureClientCoworkPolicy
	var exactRenderOnly bool
	removeCmd := &cobra.Command{
		Use:    "remove-secure-client-cowork-policy",
		Short:  "Internal: remove Secure Client's Claude Cowork machine hook policy",
		Hidden: true,
		Args:   cobra.NoArgs,
		// Cleanup works from the ownership record even if config is missing.
		PersistentPreRunE: func(*cobra.Command, []string) error {
			if os.Geteuid() != 0 {
				return errors.New("removing Secure Client Cowork machine policy requires root")
			}
			return nil
		},
		RunE: func(*cobra.Command, []string) error {
			if exactRenderOnly {
				_, err := enterprisepolicy.RemoveDarwinSecureClientCoworkExact(enterprisepolicy.Options{GOOS: "darwin"})
				return err
			}
			return publishDarwinSecureClientCoworkPolicy(false)
		},
	}
	removeCmd.Flags().BoolVar(&exactRenderOnly, "exact-render-only", false, "Remove an exact policy render without accessing the ownership record")
	enterpriseHooksCmd.AddCommand(removeCmd)
}

func reconcileDarwinSecureClientCoworkPolicy() error {
	if cfg == nil || !cfg.SecureClientIntegration() || os.Geteuid() != 0 {
		return nil
	}
	const name = enterprisepolicy.ConnectorClaudeCode
	enabled := cfg.ManualConnectorConfigured(name) && cfg.Guardrail.EffectiveEnabled(name)
	return publishDarwinSecureClientCoworkPolicy(enabled)
}

func publishDarwinSecureClientCoworkPolicy(enabled bool) error {
	darwinSecureClientCoworkPolicyMu.Lock()
	defer darwinSecureClientCoworkPolicyMu.Unlock()

	_, err := enterprisepolicy.PublishDarwinSecureClientCowork(enterprisepolicy.Options{
		GOOS:     "darwin",
		StateDir: filepath.Join(managed.DarwinManagedInstallRoot, "hook-guardian-state", "machine-policy"),
	}, enabled)
	return err
}
