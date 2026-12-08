// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package cli

import (
	"runtime"

	"github.com/spf13/cobra"

	"github.com/defenseclaw/defenseclaw/internal/enterpriseunix"
)

// newEnterpriseOwnerReselectCommand is `enterprise owner reselect`: the
// lifecycle ensure with reason owner_reselect, which decides the machine
// owner of the current bundle again and applies a changed owner through the
// transaction (enterpriseunix owner.go).
func newEnterpriseOwnerReselectCommand() *cobra.Command {
	opts := &unixLifecycleOptions{}
	cmd := &cobra.Command{
		Use:   "reselect",
		Short: "Decide the machine owner again and apply a changed owner",
		Long: `Decide the machine owner of the current signed bundle again, now, from the
accounts the hook guardian enrolls and their directory groups, and apply a
changed owner's machine settings through the lifecycle transaction (staged,
verified, rolled back on failure). It is enterprise linux|macos ensure with
--reason owner_reselect and prints the same lifecycle result. Run it as root.`,
		Args:         bundleNoArgs,
		SilenceUsage: true,
		Annotations:  map[string]string{"defenseclaw.skip-daemon-bootstrap": "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			opts.reason = enterpriseunix.OwnerReselectReason
			platform := "linux"
			if runtime.GOOS == "darwin" {
				platform = "macos"
			}
			return runUnixLifecycle(cmd, platform, enterpriseunix.ActionEnsure, opts)
		},
	}
	cmd.Flags().BoolVar(&opts.json, "json", false, "print the lifecycle result as JSON")
	cmd.Flags().DurationVar(&opts.lockWait, "lock-wait", 0, "wait up to this long for another lifecycle run to finish")
	return cmd
}
