// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package cli

import (
	"io"

	"github.com/spf13/cobra"

	"github.com/defenseclaw/defenseclaw/internal/enterprisebundle"
)

// newEnterpriseOwnerReselectCommand on Windows refuses: the Windows
// lifecycle decides the machine owner at bundle apply only (the enumerator
// trigger and reselect are Linux and macOS for now).
func newEnterpriseOwnerReselectCommand() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:          "reselect",
		Short:        "Decide the machine owner again (Linux and macOS)",
		Args:         bundleNoArgs,
		SilenceUsage: true,
		Annotations:  map[string]string{"defenseclaw.skip-daemon-bootstrap": "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			err := error(&enterprisebundle.Error{Code: enterprisebundle.CodeInvalidArguments,
				Detail: "owner reselect runs on Linux and macOS; on Windows the machine owner is decided when a signed bundle is applied"})
			res := &ownerStatusResult{SchemaVersion: bundleOutputSchemaVersion, Command: "owner reselect"}
			res.Errors, err = bundleRefusal(err)
			return printBundleResult(cmd, asJSON, res, err, func(io.Writer) {})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the result as JSON")
	return cmd
}
