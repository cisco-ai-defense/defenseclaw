// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/defenseclaw/defenseclaw/internal/cliusage"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway"
)

var rulePackSteeringCmd = &cobra.Command{
	Use:   "steering",
	Short: "Print the steering text a blocked agent gets (run by defenseclaw guardrail steer)",
	Long: `Load config.yaml as the gateway does and print, as JSON, each steering entry
the gateway composes for one connector and guardrail profile with the text a
blocked agent is told, and whether steering is on in every scope.
'defenseclaw guardrail steer' prints and checks its entries from this answer.
Nothing is changed.`,
	Hidden: true,
	Args:   cobra.NoArgs,
	RunE:   runRulePackSteering,
}

var (
	rulePackSteeringConfigPath string
	rulePackSteeringConnector  string
	rulePackSteeringProfile    string
	rulePackSteeringProposed   string
)

func init() {
	flags := rulePackSteeringCmd.Flags()
	flags.Bool("json", true, "print JSON, the only output")
	flags.StringVar(&rulePackSteeringConfigPath, "config", "", "config.yaml to read (default: the gateway's)")
	flags.StringVar(&rulePackSteeringConnector, "connector", "", "connector to report (default: every connector)")
	flags.StringVar(&rulePackSteeringProfile, "profile", "", "guardrail profile to report (default: none)")
	flags.StringVar(&rulePackSteeringProposed, "proposed", "",
		"JSON of one entry (id, finding_pattern, why, instead, preventive) to check as if it were saved in that scope")
	rulePackCmd.AddCommand(rulePackSteeringCmd)
}

func runRulePackSteering(cmd *cobra.Command, _ []string) error {
	var proposed *config.GuardrailSteeringEntry
	if rulePackSteeringProposed != "" {
		decoder := json.NewDecoder(strings.NewReader(rulePackSteeringProposed))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&proposed); err != nil || proposed == nil || decoder.Decode(&struct{}{}) != io.EOF {
			return cliusage.WithExitCode(errors.New("rulepack steering: --proposed is not the JSON of one steering entry"), 2)
		}
	}
	path := strings.TrimSpace(rulePackSteeringConfigPath)
	if path == "" {
		path = config.ConfigPath()
	}
	loaded, _, err := loadGatewayConfigV8(path)
	if err != nil {
		return fmt.Errorf("rulepack steering: %w", err)
	}
	report, err := gateway.ReportSteering(loaded, strings.TrimSpace(rulePackSteeringConnector),
		strings.TrimSpace(rulePackSteeringProfile), proposed)
	if err != nil {
		err = fmt.Errorf("rulepack steering: %w", err)
		if errors.Is(err, gateway.ErrUnknownSteeringScope) {
			err = cliusage.WithExitCode(err, 2)
		}
		return err
	}
	encoder := json.NewEncoder(cmd.OutOrStdout())
	encoder.SetEscapeHTML(false)
	return encoder.Encode(report)
}
