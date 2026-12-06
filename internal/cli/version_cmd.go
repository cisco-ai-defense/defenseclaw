// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

// versionCmd prints what --version prints. `defenseclaw version` works, so
// `defenseclaw-gateway version` answers the same instead of "unknown command"
// (GAP-2379).
var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print the version",
	Long:  "Print the version, commit and build date, as --version does.",
	Args:  cobra.NoArgs,
	// It reads no configuration, so a managed computer, which has no per-user
	// configuration, still prints the version (GAP-2455).
	Annotations: map[string]string{"defenseclaw.skip-daemon-bootstrap": "true"},
	RunE: func(cmd *cobra.Command, _ []string) error {
		root := cmd.Root()
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s version %s (commit=%s, built=%s)\n",
			root.Name(), root.Version, appCommit, appBuildDate)
		return err
	},
}

func init() {
	rootCmd.AddCommand(versionCmd)
}
