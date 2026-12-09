// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/defenseclaw/defenseclaw/internal/enterprisebundle"
	"github.com/defenseclaw/defenseclaw/internal/hookcli"
)

// `enterprise owner` reports and re-decides the machine owner of a
// standalone managed device: the guardrail profile
// that ranks highest among the enrolled accounts, whose machine overlay the
// current signed bundle applies. status reads owner-state.json; reselect
// runs the lifecycle ensure that decides it again.

const enterpriseOwnerLong = `Report and re-decide the machine owner of a standalone managed device.
When the current signed bundle sets guardrail.profile_selection: priority and
lists enterprise.owner_selection overlays, the machine-level settings come from
the overlay of the highest-ranked profile among the accounts the hook guardian
enrolls. status prints the committed decision (profile, overlay, provisional
state, counts and decision time; never an account). reselect decides it again
now and applies a changed owner through the lifecycle transaction.
Run them as root or an administrator.`

func init() {
	enterpriseCmd.AddCommand(newEnterpriseOwnerCommand())
}

func newEnterpriseOwnerCommand() *cobra.Command {
	group := &cobra.Command{
		Use:          "owner",
		Short:        "Report and re-decide the machine owner (standalone enterprise)",
		Long:         enterpriseOwnerLong,
		Annotations:  map[string]string{hookcli.SecureClientAbsentAnnotation: "true"},
		SilenceUsage: true,
		// The verbs need no config, audit store or PID registration.
		PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
	}
	group.SetFlagErrorFunc(lifecycleFlagError)
	group.AddCommand(newEnterpriseOwnerStatusCommand(), newEnterpriseOwnerReselectCommand())
	return group
}

// ownerStatusResult is `enterprise owner status --json`.
type ownerStatusResult struct {
	SchemaVersion int                `json:"schema_version"`
	Command       string             `json:"command"`
	OK            bool               `json:"ok"`
	Owner         *bundleStatusOwner `json:"owner,omitempty"`
	Errors        []bundleError      `json:"errors"`
}

func newEnterpriseOwnerStatusCommand() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:          "status",
		Short:        "Show the machine owner decision",
		Args:         bundleNoArgs,
		SilenceUsage: true,
		Annotations:  map[string]string{"defenseclaw.skip-daemon-bootstrap": "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			res := &ownerStatusResult{SchemaVersion: bundleOutputSchemaVersion, Command: "owner status", Errors: []bundleError{}}
			err := ownerStatus(res)
			if err != nil {
				res.Errors, err = bundleRefusal(err)
			}
			res.OK = err == nil
			return printBundleResult(cmd, asJSON, res, err, func(w io.Writer) { printOwnerStatusText(w, res) })
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the result as JSON")
	return cmd
}

func ownerStatus(res *ownerStatusResult) error {
	if bundleSecureClient() {
		return secureClientBundleRefusal()
	}
	if err := bundlePrivilege(); err != nil {
		return err
	}
	if !bundleManagedDevice() {
		return &enterprisebundle.Error{Code: enterprisebundle.CodeNotManaged,
			Detail: "this computer is not a standalone managed device; owner status reports a device"}
	}
	store, err := bundleStore()
	if err != nil {
		return err
	}
	st, err := store.LoadState()
	if err != nil {
		return bundleStateError(err)
	}
	owner, pending, err := store.LoadOwnerStates()
	if err != nil {
		return bundleStateError(err)
	}
	if owner != nil || pending != nil {
		res.Owner = newBundleStatusOwner(owner, st.Current)
		if res.Owner == nil {
			res.Owner = &bundleStatusOwner{}
		}
		res.Owner.Pending = newBundleStatusOwner(pending, st.Current)
	}
	return nil
}

func printOwnerStatusText(w io.Writer, res *ownerStatusResult) {
	if !res.OK {
		return
	}
	o := res.Owner
	if o == nil || o.DecidedAt == "" {
		fmt.Fprintln(w, "Machine owner: none decided (no current bundle selects a machine owner)")
		return
	}
	printOwnerLine(w, o)
}
