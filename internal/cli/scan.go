// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"github.com/defenseclaw/defenseclaw/internal/codeast"
	observabilityredaction "github.com/defenseclaw/defenseclaw/internal/observability/redaction"
	"github.com/defenseclaw/defenseclaw/internal/scanner"
	"github.com/defenseclaw/defenseclaw/internal/scanoutput"
)

var (
	scanOutputJSON  bool
	scanPrintSchema bool
	scanNoRedact    bool
)

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Run security scanners",
	Long:  "Run DefenseClaw security scanners against targets.",
}

var scanCodeCmd = &cobra.Command{
	Use:   "code <path>",
	Short: "Scan source code with CodeGuard and ClawShield",
	Long: `Scan a file or directory for security issues using the CodeGuard static scanner
and ClawShield code scanners.

Checks for hardcoded secrets, unsafe exec calls, SQL injection, weak crypto,
path traversal, and more across Python, JS/TS, Go, Java, Ruby, PHP, Shell,
YAML, JSON, XML, C/C++, and Rust files.`,
	Args: cobra.ExactArgs(1),
	// On a managed Linux or macOS host the scan runs in process without the audit store,
	// which the gateway service account owns: an administrator's scan
	// failed with "untrusted owner" (GAP-0052). Elsewhere it records its
	// result there as before.
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		if _, unix := managedHostUnixRecord(nil); unix {
			return policyConfigOnlyPreRunE(cmd, args)
		}
		return rootPersistentPreRunE(cmd, args)
	},
	RunE: runScanCode,
}

func init() {
	scanCodeCmd.Flags().BoolVar(&scanOutputJSON, "json", false, "Output results as JSON (v7 scan-result contract)")
	scanCodeCmd.Flags().BoolVar(&scanNoRedact, "no-redact", false, "Emit raw finding text to local JSON stdout (requires --json)")
	scanCodeCmd.Flags().BoolVar(&scanPrintSchema, "schema", false, "Print scan-result.json schema (for downstream validators) and exit")
	scanCmd.AddCommand(scanCodeCmd)
	rootCmd.AddCommand(scanCmd)
}

func runScanCode(cmd *cobra.Command, args []string) error {
	if scanNoRedact && !scanOutputJSON {
		return fmt.Errorf("--no-redact requires --json")
	}
	// Machine output goes through the command's writer (os.Stdout unless a
	// caller redirected it) so the JSON contract can be exercised in-process.
	var stdout io.Writer = os.Stdout
	if cmd != nil {
		stdout = cmd.OutOrStdout()
	}
	if scanPrintSchema {
		if _, err := stdout.Write(scanResultSchemaJSON); err != nil {
			return err
		}
		_, err := fmt.Fprintln(stdout)
		return err
	}

	target, err := filepath.Abs(args[0])
	if err != nil {
		return fmt.Errorf("resolve scan target: %w", err)
	}

	if _, err := os.Stat(target); err != nil {
		return fmt.Errorf("target not found: %w", err)
	}

	rulesDir := ""
	if cfg != nil {
		rulesDir = cfg.Scanners.CodeGuard
	}

	ensureCLICodeGuardASTRegistered()
	result, err := scanner.ScanCode(context.Background(), target, rulesDir)
	if errors.Is(err, scanner.ErrIncompleteScan) {
		return fmt.Errorf("code scan incomplete: part of %s could not be read, so nothing was reported as clean: %w", target, err)
	}
	if err != nil {
		return fmt.Errorf("code scan failed: %w", err)
	}

	var redactor *scanoutput.Redactor
	if scanNeedsRedactor(auditLog != nil) {
		dataDir := ""
		if cfg != nil {
			dataDir = strings.TrimSpace(cfg.DataDir)
		}
		if dataDir == "" || (auditLog == nil && managedStandaloneHost()) {
			// This administrator-only scan has no persistent result. Its local
			// projection must not open the service account's correlation key.
			redactor, err = scanoutput.NewEphemeralRedactor()
		} else {
			redactor, err = loadCodeScanRedactor(dataDir)
		}
		if err != nil {
			return fmt.Errorf("initialize scan output redaction: %w", err)
		}
	}

	if auditLog != nil {
		// Persistence sanitizes sensitive findings in place. Commit a detached
		// copy so --no-redact remains an explicit local-output choice while the
		// forensic database always receives the protected projection.
		persisted := scanoutput.Clone(result)
		if err := auditLog.PersistStandaloneScan(persisted, redactor); err != nil {
			return fmt.Errorf("persist code scan: %w", err)
		}
		result.ScanID = persisted.ScanID
	}

	if scanOutputJSON {
		options := scanResultV7Options{Raw: scanNoRedact, Redactor: redactor}
		if scanNoRedact {
			_, _ = fmt.Fprintln(os.Stderr, "WARNING: --no-redact exposes raw local scan paths and finding text")
		}
		b, err := marshalScanResultV7WithOptions(result, appVersion, options)
		if err != nil {
			return err
		}
		_, err = stdout.Write(b)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout)
		return err
	}

	printCodeScanResults(result)
	return nil
}

func loadCodeScanRedactor(dataDir string) (*scanoutput.Redactor, error) {
	// An administrator's in-process scan uses the service's existing key.
	// Its owner is trusted only through the installed runtime descriptor and
	// its fixed data directory; a per-user scan keeps the ordinary trust rule.
	if managedHostCallerUID() == 0 {
		layout, descriptor, err := managedStandaloneAdminDeployment()
		if layout.DataDir != "" && filepath.Clean(dataDir) == filepath.Clean(layout.DataDir) {
			if err != nil || descriptor == nil || descriptor.ServiceUID < 0 || uint64(descriptor.ServiceUID) > math.MaxUint32 {
				return nil, fmt.Errorf("managed redaction key owner is unproven; run sudo %s enterprise %s repair", managedHostGatewayCommand(), managedHostPlatform())
			}
			// The raw spelling can traverse a symlink before a trailing "..".
			// Open the verified layout path used by the identity comparison.
			key, err := observabilityredaction.LoadExistingCorrelationKeyForOwner(layout.DataDir, uint32(descriptor.ServiceUID))
			if err != nil {
				return nil, fmt.Errorf("%w; run sudo %s enterprise %s repair", err, managedHostGatewayCommand(), managedHostPlatform())
			}
			return scanoutput.NewRedactor(key), nil
		}
	}
	return scanoutput.LoadRedactor(dataDir)
}

func scanNeedsRedactor(persistProtectedCopy bool) bool {
	return persistProtectedCopy || (scanOutputJSON && !scanNoRedact)
}

func printCodeScanResults(result *scanner.ScanResult) {
	if len(result.Findings) == 0 {
		fmt.Printf("Code scan: %s\n", result.Target)
		fmt.Println("  No findings — clean")
		fmt.Printf("  Duration: %s\n", result.Duration)
		printCodeScanHint("Run full audit:  defenseclaw doctor")
		return
	}

	fmt.Printf("Code scan: %s — %d finding(s)\n", result.Target, len(result.Findings))
	fmt.Println()

	for _, f := range result.Findings {
		fmt.Printf("  [%s] %s: %s  (%s)\n", f.Severity, f.ID, f.Title, f.Location)
		if f.Remediation != "" {
			fmt.Printf("         Remediation: %s\n", f.Remediation)
		}
	}

	fmt.Println()
	fmt.Printf("  Duration: %s\n", result.Duration)
	printCodeScanHint("View alerts:  defenseclaw alerts")
}

// printCodeScanHint prints the per-user follow-up command after a code scan.
// A managed computer has no per-user doctor or alerts: there `scan code` is
// the administrator's check of a skill's files (GAP-1234), and the hint
// named a command its launcher refuses.
func printCodeScanHint(hint string) {
	if managedStandaloneHost() {
		return
	}
	printHint(hint)
}

var registerCLICodeGuardASTOnce sync.Once

func ensureCLICodeGuardASTRegistered() {
	registerCLICodeGuardASTOnce.Do(func() {
		scanner.RegisterCodeGuardASTAnalyzer(func(ext, content string) scanner.CodeGuardASTResult {
			res := codeast.AnalyzeCodeGuard(ext, content)
			if !res.Handled {
				return scanner.CodeGuardASTResult{}
			}
			var findings []scanner.CodeGuardASTFinding
			if len(res.Findings) > 0 {
				findings = make([]scanner.CodeGuardASTFinding, len(res.Findings))
				for i, f := range res.Findings {
					findings[i] = scanner.CodeGuardASTFinding{RuleID: f.RuleID, Line: f.Line, Description: f.Description}
				}
			}
			return scanner.CodeGuardASTResult{Handled: true, ASTBackedRules: res.ASTBackedRules, Findings: findings}
		})
	})
}
