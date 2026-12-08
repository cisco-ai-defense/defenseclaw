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
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/asciifold"
	"github.com/defenseclaw/defenseclaw/internal/enterprisestatus"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

// Recovery evidence and failure guidance for the standalone Windows
// lifecycle. The Windows-only wrapper feeds these the installer's report;
// the logic itself is platform-neutral so every platform tests it.

// windowsEnterpriseSetupCommand is the standalone Setup run with args, as a
// PowerShell command in backticks: `& '.\DefenseClawSetup-Enterprise-Standalone-x64.exe' ...`.
// Setup is not installed on a managed computer (cowork-1-0-8 GAP-0095), so
// the bare name a hint printed was not a command that runs there. A hint that
// names it ends with windowsEnterpriseSetupSourceNote, once; one that needs no
// payload names the installed CLI instead (windowsEnterpriseAdminCommand).
func windowsEnterpriseSetupCommand(args ...string) string {
	return "`" + managed.WindowsSetupCommand(args...) + "`"
}

// windowsEnterpriseSetupSourceNote ends a hint that names a Setup command: it
// says that Setup is not on the computer and where it comes from.
const windowsEnterpriseSetupSourceNote = " " + managed.WindowsSetupSource + "."

type windowsEnterpriseIgnoredDeploymentRecord struct {
	profile string
	path    string
	reason  string
}

// windowsEnterpriseConfigRecoveryGuidance names the recovery supported by a
// deployment with a confirmed policy bundle. Its config cannot be supplied
// through CONFIG=, even when the installed bytes were restored exactly.
func windowsEnterpriseConfigRecoveryGuidance(result *enterprisestatus.Result, bundleMode bool) {
	if !bundleMode || result == nil || result.Profile != "standalone" || result.Platform != "windows" {
		return
	}
	const ordinary = "; run ensure with the intended config to put the managed config back"
	// The installed CLI, not Setup: it re-applies the confirmed bundle from
	// the bundle store and records its generation again, which Setup /repair
	// refuses to do for a deployment that stored a bundle and names this
	// command instead.
	bundle := "; run " + windowsEnterpriseAdminCommand("repair", "--json") + " from an elevated PowerShell prompt to restore the confirmed policy bundle"
	for i := range result.Warnings {
		if result.Warnings[i].Code == "config_edited_outside_lifecycle" {
			result.Warnings[i].Message = strings.Replace(result.Warnings[i].Message, ordinary, bundle, 1)
		}
	}
	for i := range result.Errors {
		if result.Errors[i].Code == "lifecycle_error" &&
			strings.HasPrefix(result.Errors[i].Message, "config generation is unproven or records a hand edit;") {
			result.Errors[i].Message = "config generation is unproven or records a hand edit" + bundle
		}
	}
}

// An owner mismatch on the standalone record left under StateRoot can make a
// later ensure refuse its probe. A forced metadata-free purge may leave that
// record behind, so the owner has to be restored before the last resort.
func windowsEnterpriseDeploymentRecordOwnerNextStep() string {
	return " Next step: as an administrator, inspect the deployment record owner and restore its expected owner and group (BUILTIN\\Administrators) if this record belongs to the DefenseClaw deployment." +
		" If /ensure still refuses, as a last resort run " + windowsEnterpriseSetupCommand("/uninstall", "FORCE=1", "PURGE=1", "JSON=1") +
		" as LocalSystem, then run " + windowsEnterpriseSetupCommand("/ensure", "CONFIG=<config.yaml>", "JSON=1") +
		" with an administrator-only config." + windowsEnterpriseSetupSourceNote
}

func windowsEnterpriseUntrustedDeploymentRecordMessage(record windowsEnterpriseIgnoredDeploymentRecord) string {
	// The Secure Client warning must retain the original text, including the
	// validator's path, without sending its operator to Standalone Setup.
	if record.profile == "secure_client" {
		return "ignored a deployment record an administrator did not write: " + record.path + ": " + record.reason
	}
	detail := record.path + ": " + record.reason
	if strings.Contains(strings.ToLower(record.reason), strings.ToLower(record.path)) {
		detail = record.reason
	}
	if strings.HasPrefix(strings.ToLower(record.reason), strings.ToLower(record.path)+": owner ") &&
		strings.Contains(record.reason, " is not trusted") {
		return "ignored a deployment record an administrator did not write: " + detail +
			windowsEnterpriseDeploymentRecordOwnerNextStep()
	}
	return "ignored an untrusted deployment record: " + detail +
		" Next step: as an administrator, inspect the named trust failure. For this standalone deployment, remove the untrusted deployment record after confirming its origin, replace any reparse point with a regular path, and correct unsafe permissions on the named path and affected ancestors." +
		" A forced /uninstall FORCE=1 PURGE=1 can keep StateRoot and the bad record, so remove or fix those paths before running " +
		windowsEnterpriseSetupCommand("/ensure", "CONFIG=<config.yaml>", "JSON=1") + " with an administrator-only config." + windowsEnterpriseSetupSourceNote
}

func windowsEnterpriseRecordOwnerMismatchNextStep(message string) string {
	if strings.Contains(message, "managed path owner/group do not match the exact canonical descriptor after ACL replacement:") &&
		strings.Contains(strings.ToLower(message), `\install\deployment.json`) {
		return windowsEnterpriseDeploymentRecordOwnerNextStep()
	}
	return ""
}

// windowsEnterpriseRecoveryGatewayRun is one managed-hook lifecycle step
// that a pending transaction's recovery ran with the running Setup's
// verified gateway because the transaction's staged gateway failed it.
type windowsEnterpriseRecoveryGatewayRun struct {
	Action           string `json:"action"`
	Binary           string `json:"binary"`
	Source           string `json:"source"`
	SHA256           string `json:"sha256"`
	Trust            string `json:"trust"`
	SignerThumbprint string `json:"signer_thumbprint"`
	ProductVersion   string `json:"product_version"`
	Identity         string `json:"identity"`
	ReplacedSHA256   string `json:"replaced_sha256"`
	StagedVersion    string `json:"staged_version"`
	Reason           string `json:"reason"`
	StagedError      string `json:"staged_error"`
	Outcome          string `json:"outcome"`
	Error            string `json:"error"`
}

// windowsEnterpriseRecoveryGatewayRefusal says why a recovery did not fall
// back to the running Setup's gateway after the staged gateway failed.
type windowsEnterpriseRecoveryGatewayRefusal struct {
	Action  string `json:"action"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// decodeWindowsEnterpriseRecoveryGatewayRuns reads the installer's
// recovery_gateway_runs leniently: one object is one run, and a malformed
// value is ignored so it never hides the lifecycle's own report.
func decodeWindowsEnterpriseRecoveryGatewayRuns(raw json.RawMessage) []windowsEnterpriseRecoveryGatewayRun {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil
	}
	var runs []windowsEnterpriseRecoveryGatewayRun
	if err := json.Unmarshal(raw, &runs); err != nil {
		var single windowsEnterpriseRecoveryGatewayRun
		if json.Unmarshal(raw, &single) != nil {
			return nil
		}
		runs = []windowsEnterpriseRecoveryGatewayRun{single}
	}
	out := runs[:0]
	for _, run := range runs {
		if strings.TrimSpace(run.Action) != "" && strings.TrimSpace(run.Binary) != "" {
			out = append(out, run)
		}
	}
	return out
}

func decodeWindowsEnterpriseRecoveryGatewayRefusal(raw json.RawMessage) *windowsEnterpriseRecoveryGatewayRefusal {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil
	}
	var refusal windowsEnterpriseRecoveryGatewayRefusal
	if json.Unmarshal(raw, &refusal) != nil || strings.TrimSpace(refusal.Code) == "" {
		return nil
	}
	return &refusal
}

// windowsEnterpriseRecoveryStepLabel names a recovery step for the
// administrator: the target-runtime rollback cleanup, or a managed-hook
// lifecycle action (restore, retire).
func windowsEnterpriseRecoveryStepLabel(action string) string {
	action = strings.TrimSpace(action)
	switch action {
	case "target-runtime-cleanup":
		return "target-runtime rollback cleanup"
	case windowsEnterpriseRecoveryReactivationAction:
		return "service reactivation of the restored release"
	}
	return "managed-hook lifecycle " + action
}

// windowsEnterpriseRecoveryReactivationAction is the recovery record of a
// pending transaction whose restored release could not be reactivated and
// was left stopped for this Setup's own release to replace.
const windowsEnterpriseRecoveryReactivationAction = "service-reactivation"

// windowsEnterpriseRecoveryDeferredActivation reports whether an installer
// report's recovery_gateway_runs say the recovery left the restored release
// stopped (outcome "deferred").
func windowsEnterpriseRecoveryDeferredActivation(runs json.RawMessage) bool {
	for _, run := range decodeWindowsEnterpriseRecoveryGatewayRuns(runs) {
		if run.Action == windowsEnterpriseRecoveryReactivationAction && run.Outcome == "deferred" {
			return true
		}
	}
	return false
}

// windowsEnterpriseRecoveryGatewayWarnings records, for the result document
// and the lifecycle log, which gateway each recovery step ran and why, and
// why a recovery kept the staged gateway.
func windowsEnterpriseRecoveryGatewayWarnings(
	runs []windowsEnterpriseRecoveryGatewayRun,
	refusal *windowsEnterpriseRecoveryGatewayRefusal,
) []enterprisestatus.Message {
	var warnings []enterprisestatus.Message
	for _, run := range runs {
		staged, _ := windowsEnterpriseStandaloneErrorText(run.StagedError)
		if strings.TrimSpace(staged) == "" {
			staged = "no detail"
		}
		if run.Action == windowsEnterpriseRecoveryReactivationAction {
			message := fmt.Sprintf(
				"recovery left the restored release %s stopped because it could not be reactivated (%s); this Setup's verified release %s (%s, sha256 %s, trust %s) replaces it, as %s",
				run.StagedVersion, staged, run.ProductVersion, run.Source, run.SHA256, run.Trust, run.Identity,
			)
			warnings = append(warnings, enterprisestatus.Message{Code: "recovery_activation_deferred", Message: message})
			continue
		}
		message := fmt.Sprintf(
			"recovery ran the %s with this Setup's verified gateway because the staged gateway failed it (%s); binary %s (copied from %s), sha256 %s, trust %s",
			windowsEnterpriseRecoveryStepLabel(run.Action), staged, run.Binary, run.Source, run.SHA256, run.Trust,
		)
		if run.SignerThumbprint != "" {
			message += ", signer " + run.SignerThumbprint
		}
		if run.ProductVersion != "" {
			message += ", version " + run.ProductVersion
		}
		message += ", as " + run.Identity
		if run.ReplacedSHA256 != "" {
			message += ", replaced staged sha256 " + run.ReplacedSHA256
		}
		if run.StagedVersion != "" {
			message += ", staged version " + run.StagedVersion
		}
		message += "; outcome " + run.Outcome
		if run.Error != "" {
			failure, _ := windowsEnterpriseStandaloneErrorText(run.Error)
			message += ": " + failure
		}
		warnings = append(warnings, enterprisestatus.Message{Code: "recovery_gateway_fallback", Message: message})
	}
	if refusal != nil {
		warnings = append(warnings, enterprisestatus.Message{
			Code: "recovery_gateway_not_used",
			Message: fmt.Sprintf(
				"recovery kept the staged gateway for the %s (%s): %s",
				windowsEnterpriseRecoveryStepLabel(refusal.Action), refusal.Code, refusal.Message,
			),
		})
	}
	return warnings
}

var (
	// Internal security-descriptor detail that a failed lifecycle must not
	// hand the administrator as its error.
	// A word inside a file name or a path (codex-requirements-acl-backup.json)
	// is not detail: it took the rest of the message, and the icacls fix in
	// it, away (GAP-0602).
	windowsEnterpriseSecurityDetailPattern = lazyregexp.New(`(?i)(?:^|[^\w\\/.-])(DACLs?|ACEs?|ACLs?|SDDL|security descriptors?)(?:$|[^\w\\/-])`)
	windowsEnterpriseSecurityRewrites      = []struct {
		pattern *regexp.Regexp
		plain   string
	}{
		{
			regexp.MustCompile(`(?i)managed Windows DACL on (.+?) has \d+ ACEs?, expected \d+`),
			"the permissions on $1 are not the ones DefenseClaw set",
		},
		{
			regexp.MustCompile(`(?i)inspect Windows security descriptor for ([A-Za-z]:\\[^:;]*?): ([^:;]+)`),
			"DefenseClaw could not read the permissions on $1 ($2)",
		},
		{
			regexp.MustCompile(`(?i)([A-Za-z]:\\[^:;]*?): inspect Windows security descriptor: ([^:;]+)`),
			"DefenseClaw could not read the permissions on $1 ($2)",
		},
		{
			regexp.MustCompile(`(?i)(?:enterprise hooks: )?read DACL of ([A-Za-z]:\\[^:;]*?): ([^:;]+)`),
			"DefenseClaw could not read the permissions on $1 ($2)",
		},
	}
	windowsEnterpriseDrivePathPattern = lazyregexp.New(`[A-Za-z]:\\`)
)

// windowsEnterpriseStandaloneErrorText turns a lifecycle diagnostic into the
// text an administrator reads. Internal security-descriptor detail (ACE
// counts, DACL shapes, SDDL) becomes a plain statement about the path it
// concerns; internal reports whether anything was rewritten, in which case
// the caller keeps the original as a diagnostic.
func windowsEnterpriseStandaloneErrorText(message string) (text string, internal bool) {
	text = strings.TrimSpace(message)
	if !windowsEnterpriseSecurityDetailPattern.MatchString(text) {
		return text, false
	}
	for _, rewrite := range windowsEnterpriseSecurityRewrites {
		text = rewrite.pattern.ReplaceAllString(text, rewrite.plain)
	}
	if !windowsEnterpriseSecurityDetailPattern.MatchString(text) {
		return text, true
	}
	// Unknown internal detail: keep the context before the first clause that
	// carries it and state the finding plainly.
	segments := strings.Split(text, ": ")
	for index, segment := range segments {
		if !windowsEnterpriseSecurityDetailPattern.MatchString(segment) {
			continue
		}
		plain := "DefenseClaw could not verify or apply the permissions of a managed path"
		if path := windowsEnterpriseFirstWindowsPath(strings.Join(segments[index:], ": ")); path != "" {
			plain = "DefenseClaw could not verify or apply the permissions on " + path
		}
		if index == 0 {
			return plain, true
		}
		return strings.Join(segments[:index], ": ") + ": " + plain, true
	}
	return text, true
}

// windowsEnterprisePerUserDataDirNextStep names the next step when Setup
// refused a user's .defenseclaw folder it did not create: the data folder of
// a per-user install, which `defenseclaw uninstall --binaries` keeps. Setup
// never adopts it (that user controls it), so the folder has to go first.
func windowsEnterprisePerUserDataDirNextStep(original, text string) string {
	if !strings.Contains(original, "reject noncanonical managed runtime baseline") {
		return ""
	}
	folder := `that user's %USERPROFILE%\.defenseclaw`
	if path := windowsEnterpriseFirstWindowsPath(text); path != "" {
		if index := strings.Index(asciifold.Lower(path), `\.defenseclaw`); index >= 0 {
			folder = path[:index+len(`\.defenseclaw`)]
		}
	}
	return ". DefenseClaw's managed install did not create " + folder +
		"; a per-user DefenseClaw install leaves it, also after `defenseclaw uninstall --binaries`." +
		" Next step: have that user run `defenseclaw uninstall --all --binaries --yes`, or move " + folder +
		" out of the profile, then run the same command again."
}

// windowsEnterpriseCommittedJournalNextStep says what an install, upgrade or
// repair that committed but could not retire its managed-hook lifecycle
// journal leaves, and how it converges. The result failed with 1603 while
// DefenseClaw was installed and running, and named no remedy (GAP-0741). A
// per-user .defenseclaw folder named in the error is the usual cause.
func windowsEnterpriseCommittedJournalNextStep(original string, installed bool) string {
	if !installed || !strings.Contains(original, "committed, but its protected managed-hook lifecycle journal could not be retired") {
		return ""
	}
	step := ". The change is committed and DefenseClaw is installed and running; only the clean-up of its lifecycle journal failed."
	if path := windowsEnterpriseFirstWindowsPath(original); path != "" {
		if index := strings.Index(asciifold.Lower(path), `\.defenseclaw`); index >= 0 {
			folder := path[:index+len(`\.defenseclaw`)]
			step += " " + folder + " was left by a per-user DefenseClaw install, whose permissions the managed install does not change:" +
				" have that user run `defenseclaw uninstall --all --binaries --yes`, or move the folder out of the profile."
		}
	}
	return step + " Next step: run " + windowsEnterpriseAdminCommand("ensure") + " from an elevated PowerShell prompt again; it removes the stale journal and converges."
}

// windowsEnterpriseANSIPattern matches the color sequences PowerShell may
// write around an error record.
var windowsEnterpriseANSIPattern = lazyregexp.New(`\x1b\[[0-9;]*m`)

// windowsEnterpriseExecutionPolicyRefusal explains a lifecycle that
// PowerShell refused to start because of the machine execution policy. A
// Group Policy scope (MachinePolicy or UserPolicy, for example AllSigned)
// overrides the -ExecutionPolicy Bypass the lifecycle passes, so the script
// never ran and printed no result; every action failed with only "exited
// with code 1" (GAP-0770). It returns "" when stderr carries no such
// refusal.
func windowsEnterpriseExecutionPolicyRefusal(stderr []byte) string {
	for _, line := range strings.Split(windowsEnterpriseANSIPattern.ReplaceAllString(string(stderr), ""), "\n") {
		line = strings.TrimSpace(line)
		lower := strings.ToLower(line)
		if !strings.Contains(lower, "cannot be loaded") ||
			(!strings.Contains(lower, "digitally signed") && !strings.Contains(lower, "execution polic") && !strings.Contains(lower, "not trusted")) {
			continue
		}
		if len(line) > 1024 {
			line = line[:1024]
		}
		return "powershell_execution_policy: PowerShell refused to run the DefenseClaw lifecycle script (" + strings.TrimRight(line, ".") + ")." +
			" A machine PowerShell execution policy set by Group Policy (MachinePolicy or UserPolicy, for example AllSigned) overrides the -ExecutionPolicy Bypass DefenseClaw passes, so nothing was changed." +
			" Add the certificate that signs DefenseClaw to the Trusted Publishers store of the computer, or set that policy to RemoteSigned or Unrestricted, then run it again"
	}
	return ""
}

// windowsEnterpriseRolledBackMessage is the ensure warning after a pending
// transaction was rolled back and nothing newer was asked for: the services
// run again on the restored release, and the change the transaction made
// (typically an upgrade cut off by a restart or a power loss) did not finish.
func windowsEnterpriseRolledBackMessage(version string) string {
	restored := "the restored release"
	if version = strings.TrimSpace(version); version != "" {
		restored = "DefenseClaw " + version
	}
	return "ensure rolled back an interrupted lifecycle change (for example an upgrade cut off by a restart or a power loss), and " +
		restored + " runs again. The interrupted change did not finish: run the Setup that started it again with /ensure " +
		"(the Setup of that release from your MDM package or the release download, or let the MDM retry its app assignment)"
}

// windowsEnterpriseInvalidRuntimeBundleNextStep names the next step when a
// lifecycle refused to collect a managed runtime bundle it cannot confirm
// belongs to this deployment (GAP-1419): the error named no file, no reason
// and no way forward. DefenseClaw keeps such a file rather than delete what
// it cannot attribute, so support has to look at it.
func windowsEnterpriseInvalidRuntimeBundleNextStep(original string) string {
	if !strings.Contains(original, "refusing to collect") || !strings.Contains(original, "managed runtime bundle") {
		return ""
	}
	file := "the managed runtime bundle named above"
	if path := windowsEnterpriseFirstWindowsPath(original[strings.Index(original, "refusing to collect"):]); path != "" {
		file = path
	}
	return ". DefenseClaw does not delete a managed runtime bundle it cannot attribute to this deployment, so the lifecycle stopped." +
		" Next step: leave " + file + " in place and send it with the lifecycle log (" + windowsEnterpriseLifecycleLogPath +
		") to DefenseClaw support"
}

// windowsEnterpriseMissingArtifactNextStep names the next step when a
// lifecycle found a recorded DefenseClaw binary missing (an antivirus
// quarantine, for example) and had no payload to restore it from: the
// installed CLI carries none, and the Intune Fix script printed only "still
// failing (lifecycle_error)" (GAP-0935).
func windowsEnterpriseMissingArtifactNextStep(original string, hasPayload bool) string {
	if !strings.Contains(original, "recorded managed artifact is missing") || hasPayload {
		return ""
	}
	return ". The installed CLI carries no payload to restore it from. Next step: run DefenseClaw Setup of the installed release as LocalSystem: " +
		windowsEnterpriseSetupCommand("/repair", "JSON=1") + " (or " + windowsEnterpriseSetupCommand("/ensure", "CONFIG=<config.yaml>", "JSON=1") +
		"); it restores the file from its own payload. " + managed.WindowsSetupSource
}

// windowsEnterpriseLifecycleLogPath is the lifecycle log Setup and the CLI
// write, as an administrator finds it.
const windowsEnterpriseLifecycleLogPath = `C:\Windows\Logs\DefenseClaw\enterprise-lifecycle.log`

// windowsEnterpriseInstallerBuildMismatchText rewrites the installer's
// refusal of a module whose SHA-256 is not the one the installed deployment
// recorded: the CLI that ran carries the installer of another DefenseClaw
// build (GAP-1658). ok is false for any other message.
func windowsEnterpriseInstallerBuildMismatchText(message, action string, purge bool) (text string, ok bool) {
	if !strings.Contains(message, "installer module SHA-256 does not match the pinned payload manifest") {
		return "", false
	}
	var flags []string
	if action == "uninstall" && purge {
		flags = append(flags, "--purge")
	}
	return "this CLI does not match the installed DefenseClaw: the enterprise installer module it carries is not the one the installed deployment recorded" +
		" (a CLI from another DefenseClaw build, or a changed module file), so the " + action + " stopped before it changed anything." +
		" Next step: from an elevated PowerShell prompt run the installed CLI, " + windowsEnterpriseAdminCommand(action, flags...) +
		", or the DefenseClaw Setup of the installed release; to move to another release, run that release's Setup", true
}

// windowsEnterprisePerUserGatewayHolder reports a listener that is a
// per-user install's DefenseClaw gateway: the gateway binary running as an
// account. A managed gateway runs as a service identity (NT SERVICE or NT
// AUTHORITY), for example another deployment's while this one's service
// process is unknown.
func windowsEnterprisePerUserGatewayHolder(image, account string) bool {
	base := image[strings.LastIndexAny(image, `\/`)+1:]
	if !strings.EqualFold(base, "defenseclaw-gateway.exe") {
		return false
	}
	domain, _, found := strings.Cut(strings.TrimSpace(account), `\`)
	if !found {
		return false
	}
	return !strings.EqualFold(domain, "NT SERVICE") && !strings.EqualFold(domain, "NT AUTHORITY")
}

// windowsEnterpriseFirstWindowsPath returns the first drive-letter path in
// text, ending at the first delimiter that cannot be part of it here.
func windowsEnterpriseFirstWindowsPath(text string) string {
	location := windowsEnterpriseDrivePathPattern.FindStringIndex(text)
	if location == nil {
		return ""
	}
	rest := text[location[0]:]
	end := len(rest)
	for _, delimiter := range []string{": ", " has ", " is ", " for ", ";", ",", ")", "\"", "'"} {
		if index := strings.Index(rest[3:], delimiter); index >= 0 && index+3 < end {
			end = index + 3
		}
	}
	return strings.TrimRight(strings.TrimSpace(rest[:end]), ".")
}

// windowsEnterpriseStandaloneSetupCommand is the Setup command line that
// recovers a pending transaction for action. A purge keeps PURGE=1, so the
// re-run finishes the uninstall the administrator asked for.
func windowsEnterpriseStandaloneSetupCommand(action, configPath string, purge bool) string {
	if action == "uninstall" {
		if purge {
			return windowsEnterpriseSetupCommand("/uninstall", "PURGE=1", "JSON=1")
		}
		return windowsEnterpriseSetupCommand("/uninstall", "JSON=1")
	}
	config := strings.TrimSpace(configPath)
	switch {
	case config == "":
		config = "<config.yaml>"
	case strings.ContainsAny(config, " \t"):
		config = `"` + config + `"`
	}
	// CONFIG= stays one bare word: the MDM wrapper swaps its staging copy of
	// the config for the administrator's own path in this text
	// (ConvertTo-WrapperPublicText), and PowerShell passes the word on.
	return "`" + managed.WindowsSetupCommand("/ensure") + " CONFIG=" + config + " JSON=1`"
}

// windowsEnterprisePendingInspectionStep is what status and verify say about
// a pending transaction. Its service states are reported separately: an
// in-flight ensure can have all four services running. A failed Setup names
// this same recovery command.
func windowsEnterprisePendingInspectionStep(configPath string) string {
	return "A lifecycle transaction is pending; check the reported service states until it finishes or is recovered. " +
		"If no DefenseClaw Setup or lifecycle command is running now, run DefenseClaw Setup (this release or a newer one) as LocalSystem: " +
		windowsEnterpriseStandaloneSetupCommand("ensure", configPath, false) + "; as LocalSystem, Setup recovers the transaction with its own verified gateway." +
		windowsEnterpriseSetupSourceNote
}

// windowsEnterprisePendingLead says what a pending transaction means for the
// DefenseClaw services, from their states when the result is written. It said
// "the DefenseClaw services stay stopped" also after a rollback had restarted
// every one of them (GAP-0029). It says they keep enforcing only when every
// service of the standalone roster is listed and running: services omits
// the ones the service manager does not have, and a gateway a pending
// transaction left absent beside a running guardian read as enforcing.
func windowsEnterprisePendingLead(services []enterprisestatus.Service) string {
	switch stopped := windowsEnterpriseStoppedRequiredServices(services); {
	case len(stopped) == 1:
		return "The transaction is still pending: the " + stopped[0] + " service stays stopped until it is recovered."
	case len(stopped) > 1:
		return "The transaction is still pending: the " + strings.Join(stopped, ", ") + " services stay stopped until it is recovered."
	}
	if windowsEnterpriseStandaloneRosterRunning(services) {
		return "The transaction is still pending: the DefenseClaw services are running and keep enforcing, but the deployment cannot be changed until the transaction is recovered."
	}
	return "The transaction is still pending, so the deployment cannot be changed until it is recovered."
}

// windowsEnterprisePendingUnsettledLead is the lead for a rollback that a Codex
// writer which never settles left pending (GAP-0999). The services run, but
// the rollback did not finish, so it does not say they keep enforcing: what is
// covered is what verify says once /repair has finished it.
func windowsEnterprisePendingUnsettledLead(services []enterprisestatus.Service) string {
	switch stopped := windowsEnterpriseStoppedRequiredServices(services); {
	case len(stopped) == 1:
		return "The transaction is still pending: the " + stopped[0] + " service stays stopped until it is recovered."
	case len(stopped) > 1:
		return "The transaction is still pending: the " + strings.Join(stopped, ", ") + " services stay stopped until it is recovered."
	}
	return "The transaction is still pending and the rollback is not finished: the DefenseClaw services are running, but protection may be incomplete until /repair finishes it (verify says what is not covered), and the deployment cannot be changed until the transaction is recovered."
}

// windowsEnterpriseStandaloneRosterRunning reports whether services lists
// every service of the standalone roster as running. A service it does not
// list (absent) counts as not running.
func windowsEnterpriseStandaloneRosterRunning(services []enterprisestatus.Service) bool {
	for _, required := range winpath.EnterpriseStandaloneServices {
		running := false
		for _, service := range services {
			if strings.EqualFold(strings.TrimSpace(service.Name), required.Name) &&
				strings.EqualFold(strings.TrimSpace(service.State), "running") {
				running = true
				break
			}
		}
		if !running {
			return false
		}
	}
	return true
}

// windowsEnterpriseStandaloneNextStep names what the administrator runs
// after a failed lifecycle left its transaction pending: the exact Setup
// command, and when the recovery could not use this Setup's gateway, why.
// busy is a run refused lifecycle_busy. force is a FORCE=1 uninstall.
// services are the DefenseClaw services as the service manager reports them
// now. It is empty when nothing is pending and the run was not busy.
func windowsEnterpriseStandaloneNextStep(
	action string,
	configPath string,
	purge bool,
	busy bool,
	force bool,
	pending bool,
	runs []windowsEnterpriseRecoveryGatewayRun,
	refusal *windowsEnterpriseRecoveryGatewayRefusal,
	services []enterprisestatus.Service,
) string {
	step := windowsEnterpriseStandaloneNextStepText(action, configPath, purge, busy, force, pending, runs, refusal, services)
	if step == "" {
		return ""
	}
	// Every branch runs Setup, which a managed computer does not keep.
	return step + windowsEnterpriseSetupSourceNote
}

func windowsEnterpriseStandaloneNextStepText(
	action string,
	configPath string,
	purge bool,
	busy bool,
	force bool,
	pending bool,
	runs []windowsEnterpriseRecoveryGatewayRun,
	refusal *windowsEnterpriseRecoveryGatewayRefusal,
	services []enterprisestatus.Service,
) string {
	command := windowsEnterpriseStandaloneSetupCommand(action, configPath, purge)
	if busy {
		// The lock is held by a live lifecycle run, and a pending
		// transaction is that run's: it finishes or rolls back on its own.
		// This run did not recover anything, so the FORCE=1 last resort
		// would remove a deployment an upgrade is still changing (GAP-0622).
		return "Another DefenseClaw lifecycle run (an install, upgrade, repair or uninstall) is in progress and holds the lock; this run changed nothing." +
			" Next step: wait for that run to finish, then run " + command + " again (an MDM retries exit 1618 on its own)."
	}
	if !pending {
		return ""
	}
	lead := windowsEnterprisePendingLead(services)
	if force && action == "uninstall" {
		// The forced uninstall is the last resort the other steps name, so
		// it is never told to run itself "otherwise" (GAP-0848). What stops
		// it is a program that keeps a DefenseClaw file open, which the
		// error names; a restart closes every such program.
		forced := windowsEnterpriseSetupCommand("/uninstall", "FORCE=1", "JSON=1")
		return lead + " The forced uninstall did not finish." +
			" Next step: end or close each program the error above says holds a DefenseClaw file (or fix what else it names), then run " + forced + " again as LocalSystem." +
			" If the error names no program, or the program cannot be ended, restart Windows and run " + forced + " as LocalSystem before any other DefenseClaw Setup;" +
			" a restart closes every program that holds a DefenseClaw file. If it still fails, send the lifecycle log (" +
			windowsEnterpriseLifecycleLogPath + ") to DefenseClaw support."
	}
	const recovers = "; as LocalSystem, Setup recovers the transaction with its own verified gateway."
	// The last resort when no recovery finishes: it removes the deployment
	// without recovering the transaction (GAP-0920, GAP-1041).
	lastResort := " If you cannot wait for that, remove the deployment without recovering the transaction, as LocalSystem: " +
		windowsEnterpriseSetupCommand("/uninstall", "FORCE=1", "JSON=1") + ", then install again with /ensure."
	if len(runs) != 0 {
		return lead + " Recovery ran with this Setup's verified gateway and still did not finish." +
			" Next step: leave DefenseClaw files and permissions as they are, send the lifecycle log to DefenseClaw support," +
			" and run a DefenseClaw Setup that fixes this failure as LocalSystem: " + command + "." + lastResort
	}
	code := ""
	detail := ""
	if refusal != nil {
		code = refusal.Code
		detail = strings.TrimSpace(refusal.Message)
	}
	switch code {
	case "not_local_system":
		return lead + " This run was not LocalSystem, so it could not recover with its own gateway." +
			" Next step: run the same Setup as LocalSystem (the MDM System context, or a one-time scheduled task that runs as SYSTEM): " +
			command + recovers
	case "same_binary":
		return lead + " This Setup's gateway is the one that failed." +
			" Next step: run a newer DefenseClaw Setup that fixes this failure as LocalSystem: " + command + recovers
	case "untrusted", "unsigned_scope":
		if detail != "" {
			detail = " (" + detail + ")"
		}
		return lead + " This Setup's gateway did not pass the payload trust check" + detail + "." +
			" Next step: run a DefenseClaw Setup whose payload passes the deployment's trust mode, as LocalSystem: " + command + recovers
	case "older_release":
		if detail != "" {
			detail = " (" + detail + ")"
		}
		return lead + " This Setup is an older release than the one that staged the transaction" + detail + "." +
			" Next step: run a DefenseClaw Setup of that release or a newer one as LocalSystem: " + command + recovers
	case "version_unknown":
		if detail != "" {
			detail = " (" + detail + ")"
		}
		return lead + " The release of this Setup's gateway or of the staged gateway could not be read" + detail + "." +
			" Next step: leave DefenseClaw files and permissions as they are, send the lifecycle log to DefenseClaw support," +
			" and run a DefenseClaw Setup whose gateway carries its release version as LocalSystem: " + command + recovers
	default:
		if windowsEnterpriseRunningAsLocalSystem() {
			// This run was the LocalSystem recovery the default step names;
			// repeating it unchanged fails the same way (GAP-0920). The
			// error does not always name a path or an account to correct
			// (GAP-1041), so the step does not say it does.
			return lead + " This run was LocalSystem and its recovery did not finish, so running it again unchanged fails the same way." +
				" Next step: if the error above names something to fix (a path, an account or an icacls command), fix it and run " + command +
				". Otherwise, or if it fails the same way, remove the deployment without recovering the transaction, as LocalSystem: " +
				windowsEnterpriseSetupCommand("/uninstall", "FORCE=1", "JSON=1") + ", then install again with /ensure, and send the lifecycle log (" +
				windowsEnterpriseLifecycleLogPath + ") to DefenseClaw support."
		}
		return lead + " Next step: run DefenseClaw Setup (this release or a newer one) as LocalSystem: " + command + recovers
	}
}

// windowsEnterpriseHeldRollbackNextStep is the next step of a rollback or
// recovery that a program holding a Codex file open stopped (GAP-0803): the
// error already says to close that program and run Setup again, and that the
// same command then finishes the rollback, so the standard recovery steps
// ("it fails the same way", the forced uninstall) are not added. Only the
// pending transaction and the stopped services are named. Without a pending
// transaction (the gate before the run) it adds nothing, as before.
func windowsEnterpriseHeldRollbackNextStep(pending bool, services []enterprisestatus.Service) string {
	if !pending {
		return ""
	}
	return windowsEnterprisePendingLead(services)
}

// windowsEnterpriseRunningAsLocalSystem reports a lifecycle running as
// LocalSystem; set on Windows, replaceable in tests.
var windowsEnterpriseRunningAsLocalSystem = func() bool { return false }

// windowsEnterpriseStoppedServiceNextStep names what starts the stopped
// DefenseClaw services again when status or verify fails on them
// (GAP-1072: verify named the stopped guardian but no next step). It is
// empty when every required service runs.
func windowsEnterpriseStoppedServiceNextStep(services []enterprisestatus.Service) string {
	stopped := windowsEnterpriseStoppedRequiredServices(services)
	if len(stopped) == 0 {
		return ""
	}
	return ". Next step: from an elevated PowerShell prompt run " + windowsEnterpriseAdminCommand("repair") +
		" to start " + strings.Join(stopped, ", ") + " again"
}

// windowsEnterpriseAdminCommand is an `enterprise windows <action>` command
// for the standalone profile as an administrator types it. Setup puts no
// DefenseClaw command on PATH, so a bare `defenseclaw ...` hint was "not
// recognized"; the installed CLI is named by its path (GAP-1183, GAP-1338).
// flags come before --profile.
func windowsEnterpriseAdminCommand(action string, flags ...string) string {
	args := append([]string{"enterprise", "windows", action}, flags...)
	return managedWindowsCommand(append(args, "--profile", "standalone")...)
}

// windowsEnterpriseStandaloneLifecycleAction reports whether a standalone
// result is a lifecycle mutation whose failure gets administrator guidance.
// Status and verify report deployment state and keep their full detail.
func windowsEnterpriseStandaloneLifecycleAction(action string) bool {
	switch action {
	case "install", "upgrade", "repair", "reconcile", "ensure", "uninstall":
		return true
	}
	return false
}

// windowsEnterpriseStoppedRequiredServices names the required DefenseClaw
// services that are stopped.
func windowsEnterpriseStoppedRequiredServices(services []enterprisestatus.Service) []string {
	var stopped []string
	for _, service := range services {
		if service.Required && strings.EqualFold(strings.TrimSpace(service.State), "stopped") {
			stopped = append(stopped, service.Name)
		}
	}
	return stopped
}

// windowsEnterpriseNotHealthyMessage says what is unhealthy when the
// installer reported no error of its own. It said only "not healthy
// (installer exit 1)" for a stopped gateway service (GAP-1184); the stopped
// services are named instead, and the next step follows.
func windowsEnterpriseNotHealthyMessage(services []enterprisestatus.Service, exitCode int) string {
	stopped := windowsEnterpriseStoppedRequiredServices(services)
	switch len(stopped) {
	case 0:
		return fmt.Sprintf("the standalone deployment is not healthy (its health check exited %d); "+
			"from an elevated PowerShell prompt run "+windowsEnterpriseAdminCommand("verify")+" for the failing checks", exitCode)
	case 1:
		return "the standalone deployment is not healthy: the " + stopped[0] + " service is stopped"
	default:
		return "the standalone deployment is not healthy: the " + strings.Join(stopped, ", ") + " services are stopped"
	}
}

// windowsEnterpriseEnumeratorFailurePrefix starts the module's report of a
// failed synchronous `enterprise windows enumerate` run, which carries the
// enumerator's whole output.
const windowsEnterpriseEnumeratorFailurePrefix = "synchronous target enumeration failed with exit "

// windowsEnterpriseEnumeratorFailureText returns the enumerator's own error
// from that report, without its log line and command prefixes, and a
// dedicated code for a rule pack the gateway service cannot read. The
// actionable icacls advice was buried after "[hook-enumerator] windows:
// manifest=... interval=5m0s once=true initial_delay=30s Error: ..."
// (GAP-1276). ok is false for any other message.
func windowsEnterpriseEnumeratorFailureText(message string) (text, code string, ok bool) {
	start := strings.Index(message, windowsEnterpriseEnumeratorFailurePrefix)
	if start < 0 {
		return message, "", false
	}
	index := strings.LastIndex(message, "Error: ")
	if index < start {
		return message, "", false
	}
	text = strings.TrimSpace(message[index+len("Error: "):])
	for _, prefix := range []string{"enterprise windows enumerate: ", "load config: ", "config: "} {
		text = strings.TrimPrefix(text, prefix)
	}
	if rest, found := strings.CutPrefix(text, "managed standalone "); found {
		text = "the managed config's " + rest
	}
	if text == "" {
		return message, "", false
	}
	if label, detail, found := strings.Cut(strings.TrimPrefix(text, "the managed config's "), " "); found &&
		windowsEnterpriseRulePackServiceReadRefusal(label, detail) {
		code = "rule_pack_unreadable"
	}
	return text, code, true
}

// windowsEnterpriseRulePackUnreadable reports whether message refuses a rule
// pack the gateway service account cannot read: Setup's preflight text for a
// selected pack, or the config check's "managed standalone <setting> <dir>:
// the gateway service account ... cannot read" for any rule-pack setting.
// The config check refuses a guardrail.custom_packs path that no setting
// selects before the preflight reads the selected packs, and that refusal
// got invalid_arguments although troubleshooting.mdx documents
// rule_pack_unreadable for it (GAP-0314).
func windowsEnterpriseRulePackUnreadable(message string) bool {
	if strings.Contains(message, standaloneRulePackUnreadableText) {
		return true
	}
	_, rest, found := strings.Cut(message, "managed standalone ")
	if !found {
		return false
	}
	label, detail, found := strings.Cut(rest, " ")
	return found && windowsEnterpriseRulePackServiceReadRefusal(label, detail)
}

// windowsEnterpriseRulePackServiceReadRefusal reports whether detail, the
// text after a setting's label, says the gateway service account cannot read
// the pack or list a folder above it, and label is a rule-pack setting.
func windowsEnterpriseRulePackServiceReadRefusal(label, detail string) bool {
	return windowsEnterpriseRulePackLabel(label) &&
		strings.Contains(detail, "the gateway service account ") &&
		(strings.Contains(detail, " cannot read ") || strings.Contains(detail, " cannot list or read "))
}

// windowsEnterpriseRulePackLabel reports whether label is a rule-pack
// setting config.ReferencedRulePackDirs names: a rule_pack (v9) or
// rule_pack_dir, global, per connector or per profile, or a custom_packs
// path.
func windowsEnterpriseRulePackLabel(label string) bool {
	return strings.HasSuffix(label, ".rule_pack") || strings.HasSuffix(label, ".rule_pack_dir") ||
		(strings.HasPrefix(label, "guardrail.custom_packs.") && strings.HasSuffix(label, ".path"))
}
