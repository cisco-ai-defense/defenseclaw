// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"github.com/defenseclaw/defenseclaw/internal/workcount"
	"io"
	"os"
	osuser "os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"unicode"
)

// trustedCallOverStatementBudgetWith is trustedCallOverStatementBudget over
// simples, the split of input and facts.
func trustedCallOverStatementBudgetWith(input actionfacts.Input, facts actionfacts.Facts, simples []actionfacts.SimpleCommand) bool {
	if slices.ContainsFunc(simples, func(simple actionfacts.SimpleCommand) bool {
		return simple.EvaluationFailure == "limit"
	}) {
		return true
	}
	command, known := trustedBashCommandInput(input)
	if !known {
		return false
	}
	if facts.Parse.Dialect == actionfacts.DialectPOSIX && facts.Parse.Status != actionfacts.StatusLimitExceeded &&
		!slices.ContainsFunc(simples, func(simple actionfacts.SimpleCommand) bool {
			return simple.EvaluationFailure == "parse" || simple.EvaluationFailure == actionfacts.EvaluationFailureSyntax ||
				simple.EvaluationFailure == actionfacts.EvaluationFailureUnresolvedBody ||
				simple.EvaluationFailure == actionfacts.EvaluationFailureUnknownStdinConsumer ||
				simple.EvaluationFailure == actionfacts.EvaluationFailureUnknownStdinConsumerStrict
		}) {

		return false
	}

	return trustedStatementBudgetExceeded(input, facts, command)
}

// withTrustedActionLimitFinding adds the over-limit verdict once.
func withTrustedActionLimitFinding(findings []RuleFinding, enforcementCapable bool) []RuleFinding {
	for _, finding := range findings {
		if finding.RuleID == "ACTION-COMPOUND-LIMIT" {
			return findings
		}
	}
	return append(findings, trustedActionLimitFindings(enforcementCapable)...)
}

const credentialFileExternalUploadRuleID = "exfil.credential_file_external_upload"

// trustedActionLimitFindings is the over-limit verdict of a shell command
// past the policy reading bounds.
func trustedActionLimitFindings(enforcementCapable bool) []RuleFinding {
	const ruleID = "ACTION-COMPOUND-LIMIT"
	failure := RuleFinding{
		RuleID: ruleID, Title: "Shell command exceeds policy evaluation limit",
		Severity: "CRITICAL", Confidence: 1,
	}.withTrustedActionProof(newEvaluationFailureFindingProof(ruleID))
	return applyTrustedActionProofBoundary([]RuleFinding{failure}, enforcementCapable)
}

const parseFailureRuleID = "ACTION-PARSE-FAILURE"

const parseFailureTitle = "DefenseClaw could not read this command (internal reader error), so it was not checked"

// trustedActionParseFailureFindings is the verdict of a call the reader
// failed on.
func trustedActionParseFailureFindings(enforcementCapable bool) []RuleFinding {
	failure := RuleFinding{
		RuleID: parseFailureRuleID, Title: parseFailureTitle,
		Severity: "CRITICAL", Confidence: 1,
	}.withTrustedActionProof(newEvaluationFailureFindingProof(parseFailureRuleID))
	return applyTrustedActionProofBoundary([]RuleFinding{failure}, enforcementCapable)
}

// unreadPartFindings is the audit record of the part of a command the
// readers could not read (a syntax error, an unresolved shell body):
// parseFailureRuleID, detection-only. What was read is judged in full and a
// block proven there stands. The unread part itself does not raise the
// verdict: on the owner traces (agent-transcripts-sample, aidev-sample,
// small; s7-gate syn-rel vs syn-head2) about 2% of benign calls hold a
// text Bash rejects or a dynamic -c body, and an enforcing unknown tier
// alerted 984 of them in default and blocked them in strict
// (rel-1-0-10:GAP-0526, GAP-0535). The record keeps the call from being a
// silent allow in the audit log.
func unreadPartFindings(title string, enforcementCapable bool) []RuleFinding {
	findings := trustedActionParseFailureFindings(enforcementCapable)
	for index := range findings {
		findings[index].Title = title

		findings[index].Severity = "LOW"
		findings[index].Proof = findings[index].Proof.Record()
	}
	return findings
}

// unreadPartAlert turns unread-part records into the unknown tier as an
// alert: CRITICAL, capped below confirm and block (the advisory row of the tier table).
func unreadPartAlert(findings []RuleFinding, enforcementCapable bool) []RuleFinding {
	if !enforcementCapable {
		return findings
	}
	for index := range findings {
		findings[index].Severity = "CRITICAL"
		findings[index].Proof = findings[index].Proof.Advise()
	}
	return findings
}

func trustedBashCommandInput(input actionfacts.Input) (string, bool) {
	if !trustedBashExecutionTool(input.Tool) && !trustedPowerShellExecutionTool(input.Tool) {
		return "", false
	}
	command := input.Command
	if len(bytes.TrimSpace(input.Args)) != 0 {
		fromArgs, present, valid := trustedTopLevelCommandField(input.Args)
		if !valid || command != "" && present && command != fromArgs {
			return "", false
		}
		if command == "" && present {
			command = fromArgs
		}
	}
	if strings.TrimSpace(command) == "" || strings.IndexByte(command, 0) >= 0 {
		return "", false
	}
	return command, true
}

func trustedBashExecutionTool(tool string) bool {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "bash", "zsh", "ksh", "shell", "shell_command", "terminal",

		"async_shell_command",
		"run_command", "run_shell", "run_shell_command", "runshellcommand",
		"run_terminal_cmd", "execute", "execute_command", "exec",
		"exec_command", "command", "subprocess", "system.run":
		return true
	default:
		return false
	}
}

func trustedPowerShellExecutionTool(tool string) bool {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "powershell", "powershell.exe", "pwsh", "pwsh.exe":
		return true
	default:
		return false
	}
}

func decodeTrustedTopLevelCommandField(raw json.RawMessage) (string, bool, bool) {
	workcount.AddLarge(workcount.ArgsDecode, len(raw))
	decoder := json.NewDecoder(bytes.NewReader(raw))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return "", false, false
	}
	seen := make(map[string]struct{})
	var command string
	found := false
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return "", false, false
		}
		lower := strings.ToLower(key)
		if _, duplicate := seen[lower]; duplicate {
			return "", false, false
		}
		seen[lower] = struct{}{}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return "", false, false
		}
		if !trustedCommandFieldName(lower) {
			continue
		}
		if found || json.Unmarshal(value, &command) != nil {
			return "", false, false
		}
		found = true
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return "", false, false
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return "", false, false
	}
	return command, found, true
}

// trustedCommandFieldName is whether the reader reads name as the command:
// the reader decides, so its aliases cannot drift from this check
// (substrate-1:GAP-1132, the GAP-1128 class).
func trustedCommandFieldName(name string) bool {
	field, known := actionfacts.ReadArgumentField(name)
	return known && field == "command"
}

func enforceableRuleFindings(findings []RuleFinding) []RuleFinding {
	enforceable := make([]RuleFinding, 0, len(findings))
	for _, finding := range findings {
		if finding.contributesToEnforcement() {
			enforceable = append(enforceable, finding)
		}
	}
	return enforceable
}

func alertOnlyRuleFindings(findings []RuleFinding) []RuleFinding {
	alerts := make([]RuleFinding, 0, len(findings))
	for _, finding := range findings {
		if finding.contributesToAlertOnly() {
			alerts = append(alerts, finding)
		}
	}
	return alerts
}

// trustedActiveHome is the home directory action analysis resolves "~" and
// $HOME against for this request. A standalone gateway runs as a service
// account on behalf of many users, so it is the verified caller's home:
// the kernel-verified hook-socket peer's, or on the TCP API the home of the
// account a per-user credential is bound to. It is never the service
// account's own home. When the caller's home cannot be resolved it is
// unresolvedCallerHome, so home-relative and suffix rules (~/.aws/
// credentials, ~/.kube/config) still match. Everywhere else the gateway
// runs as the user and its own home is the caller's.
func trustedActiveHome(ctx context.Context) string {
	if peer, ok := managedHookPeerFromContext(ctx); ok {
		if peer.Home != "" {
			return peer.Home
		}
		return unresolvedCallerHome
	}
	if serviceAccountGatewayFromContext(ctx) {
		if identity, _ := ctx.Value(verifiedUserScopedIdentityContextKey{}).(string); identity != "" {
			if home := userScopedIdentityHome(identity); home != "" {
				return home
			}
		}
		return unresolvedCallerHome
	}
	return trustedSameHostHome()
}

// trustedActiveLogins names the login of the account whose home is
// activeHome, from the same trusted identity trustedActiveHome reads (the
// kernel-verified managed hook peer, the per-user credential's account, or
// the account this gateway runs as), so a ~<login> tilde-prefix is read
// as that home even when the login is not the home's base name or holds
// '@' (AD user@domain, GAP-2378). A Windows DOMAIN\user name gives user.
// nil when the request's home is not that account's home.
func trustedActiveLogins(ctx context.Context, activeHome string) []string {
	if ctx == nil || activeHome == "" || isSandboxHookRequest(ctx) {
		return nil
	}
	if filepath.Clean(trustedActiveHome(ctx)) != filepath.Clean(activeHome) {
		return nil
	}
	var name string
	if peer, ok := managedHookPeerFromContext(ctx); ok {
		name = peer.Name
	} else if serviceAccountGatewayFromContext(ctx) {
		if identity, _ := ctx.Value(verifiedUserScopedIdentityContextKey{}).(string); identity != "" {
			name = userScopedIdentityName(identity)
		}
	} else {
		name = trustedSameHostLogin()
	}
	if index := strings.LastIndexByte(name, '\\'); index >= 0 {
		name = name[index+1:]
	}
	if name = strings.TrimSpace(name); name == "" {
		return nil
	}
	return []string{name}
}

var trustedSameHostLogin = sync.OnceValue(func() string {
	account, err := osuser.Current()
	if err != nil {
		return ""
	}
	return account.Username
})

const unresolvedCallerHome = "/nonexistent-home"

type serviceAccountGatewayContextKey struct{}

// withServiceAccountGateway marks requests served by a standalone gateway,
// which runs as a service account on behalf of many users.
func withServiceAccountGateway(ctx context.Context) context.Context {
	return context.WithValue(ctx, serviceAccountGatewayContextKey{}, true)
}

func serviceAccountGatewayFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	marked, _ := ctx.Value(serviceAccountGatewayContextKey{}).(bool)
	return marked
}

var sameHostHomeForTest string

func trustedSameHostHome() string {
	if sameHostHomeForTest != "" {
		return sameHostHomeForTest
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	home = strings.TrimSpace(home)
	if home == "" || !filepath.IsAbs(home) {
		return ""
	}
	return filepath.Clean(home)
}

const uncertainEffectRuleID = decide.RuleUncertainEffect

// dropRedundantUncertainEffect removes ACTION-UNCERTAIN-EFFECT once an exact
// enforcing semantic rule has been proven for the call (e.g. via canonical
// wrapper unwrapping), matching the attribution rule in withUncertainEffectFindings.
func dropRedundantUncertainEffect(findings []RuleFinding) []RuleFinding {
	hasExactEnforcing := false
	hasUncertain := false
	for _, f := range findings {
		if f.RuleID == uncertainEffectRuleID {
			hasUncertain = true
		} else if findingDominatesUncertainEffect(f) {
			hasExactEnforcing = true
		}
	}
	if !hasExactEnforcing || !hasUncertain {
		return findings
	}
	out := make([]RuleFinding, 0, len(findings))
	for _, f := range findings {
		if f.RuleID != uncertainEffectRuleID {
			out = append(out, f)
		}
	}
	return out
}

// findingDominatesUncertainEffect reports whether an exact finding is at least
// as strict as ACTION-UNCERTAIN-EFFECT across every enforcement tier (Alert in
// permissive/default/managed, Block in strict/managed-strict). A weaker exact
// finding such as a MEDIUM credential read (Allow in permissive, Alert in
// strict) must never drop ACTION-UNCERTAIN-EFFECT and lower the call's verdict.
func findingDominatesUncertainEffect(f RuleFinding) bool {
	if f.RuleID == agentHookConfigWriteRuleID || f.RuleID == "CMD-PRIV-SETUID" || f.RuleID == "CMD-CHMOD-WORLD" {
		return !f.Proof.Recorded()
	}
	if !f.contributesToEnforcement() {
		return false
	}
	df := []decide.Finding{decideFinding(f)}
	for _, check := range []struct {
		dep  decide.Deployment
		tier decide.Tier
		min  decide.Action
	}{
		{decide.PerUser, decide.TierPermissive, decide.Alert},
		{decide.PerUser, decide.TierDefault, decide.Alert},
		{decide.PerUser, decide.TierStrict, decide.Block},
		{decide.Managed, decide.TierDefault, decide.Alert},
		{decide.Managed, decide.TierStrict, decide.Block},
	} {
		out := decide.Decide(decide.Input{
			Findings:   df,
			Surface:    decide.SurfaceTool,
			Deployment: check.dep,
			Levels:     decide.TierLevels(check.tier),
			Tier:       func() decide.Tier { return check.tier },
		})
		if out.Action < check.min {
			return false
		}
	}
	return true
}

// selfProtectionFindings keeps the findings that protect DefenseClaw's own
// state (tamper.detector_state_write): the one class read from a string in
// any key of a file-tool call.
func selfProtectionFindings(findings []RuleFinding) []RuleFinding {
	return slices.DeleteFunc(slices.Clone(findings), func(f RuleFinding) bool {
		return f.RuleID != "tamper.detector_state_write"
	})
}

var unresolvedFolderWriteNames = []string{
	".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".zshenv", ".zlogin",
	"authorized_keys", "authorized_keys2", "passwd", "sudoers",
}

var unresolvedFolderReadNames = []string{
	"shadow", "gshadow", "master.passwd", "credentials",
	"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk",
	".git-credentials", ".netrc", "_netrc", ".pgpass",
}

var expandWindowsShortNames = osExpandWindowsShortNames

var windowsLocalHostname = os.Hostname

var windowsAccountWord = regexp.MustCompile(`^\w+$`)

// windowsOpenedPath returns the path Windows opens for a Windows operand
// spelling, in forward-slash spelling, or false when the spelling is not a
// rooted Windows path. A drive-letter path, an extended-length or device path
// (\\?\, \\.\), and the admin share of this machine (\\localhost\c$,
// \\127.0.0.1\c$) read as the drive path; any other share keeps its server
// and share. In every name the part after a colon (an alternate data stream,
// such as ::$DATA) is dropped, dot segments are resolved, and an 8.3 short
// name is expanded. Trailing dots and spaces are dropped as Win32 does, except
// in a folder named by three or more periods (a valid name, kept), except a
// trailing space of a folder name (kept, see winpath.TrimmedName), and except
// in a path with the exact extended-length prefix \\?\: Win32 does not
// normalize that one, so a name with trailing dots or spaces there is a file
// of its own. The forward-slash spelling of that prefix, and every other
// device prefix, is normalized like an ordinary path.
//
// The analysis of a call keeps a path in forward-slash spelling only, so the
// caller says with verbatim whether the operand, as written, had the exact
// prefix (windowsVerbatimOperand). The error is the one of the file system
// when it could not expand the short names of the path; the path is then as
// written, and the caller decides by profile (strict closes on it).
func windowsOpenedPath(spelling string, verbatim bool) (string, bool, error) {
	if !windowsRootedSpelling(spelling) {
		return "", false, nil
	}
	slashed := strings.ReplaceAll(spelling, `\`, "/")
	root, rest, ok := windowsPathRoot(slashed)
	if !ok {
		return "", false, nil
	}
	var names []string
	segments := strings.Split(rest, "/")
	last := len(segments) - 1
	for index, name := range segments {
		if colon := strings.Index(name, ":"); colon >= 0 {
			name = name[:colon]
		}
		trimmed := name
		if !verbatim {
			trimmed = winpath.TrimmedName(name, index == last)
		}
		switch {
		case name == "..":
			if len(names) > 0 {
				names = names[:len(names)-1]
			}
		case name != "." && trimmed != "":
			names = append(names, trimmed)
		}
	}
	opened := root + "/" + strings.Join(names, "/")
	var err error
	if actionfacts.DriveLetterPath(opened) {
		opened, err = expandShortNamesInEvaluation(opened, verbatim)
	}
	return opened, true, err
}

// windowsVerbatimOperand reports an operand that, as the caller wrote it, has
// the exact extended-length prefix: only that backslash spelling skips the
// normalization of Win32.
func windowsVerbatimOperand(operand string) bool {
	return strings.HasPrefix(operand, `\\?\`)
}

// windowsOpenedPathOfFact is windowsOpenedPath for a path fact: its spelling
// is the resolved, else the normalized path, and its prefix is the one of the
// operand as written (Value). A leading space is no part of a path.
func windowsOpenedPathOfFact(path actionfacts.PathFact) (string, bool, error) {
	trim := func(text string) string { return strings.TrimLeftFunc(text, unicode.IsSpace) }
	return windowsOpenedPath(trim(pathFactSpelling(path)), windowsVerbatimOperand(trim(path.Value)))
}

var windowsPathHost = runtime.GOOS == "windows"

// windowsRootedSpelling is the cheap test before windowsOpenedPath reads a
// spelling: it starts with a drive letter or with two separators.
func windowsRootedSpelling(spelling string) bool {
	if len(spelling) >= 2 && (spelling[0] == '\\' || spelling[0] == '/') &&
		(spelling[1] == '\\' || spelling[1] == '/') {
		return true
	}
	return actionfacts.DriveLetterPath(spelling)
}

// windowsPathRoot splits a slash-spelled rooted Windows path into its root
// (a drive such as C:, or //server/share) and the rest.
func windowsPathRoot(slashed string) (root, rest string, ok bool) {
	text := slashed
	for _, prefix := range []string{"//?/", "//./"} {
		if after, found := strings.CutPrefix(text, prefix); found {
			text = after
			break
		}
	}
	if len(text) >= 4 && strings.EqualFold(text[:4], "unc/") {
		text = "//" + text[4:]
	}
	if actionfacts.DriveLetterPath(text) {
		return strings.ToUpper(text[:2]), text[3:], true
	}
	if !strings.HasPrefix(text, "//") {
		return "", "", false
	}
	parts := strings.SplitN(strings.TrimLeft(text, "/"), "/", 3)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	if len(parts) == 3 {
		rest = parts[2]
	}
	host, share := parts[0], parts[1]
	if len(share) == 2 && share[1] == '$' && windowsLocalHost(host) {
		if letter := share[0] | 0x20; 'a' <= letter && letter <= 'z' {
			return strings.ToUpper(share[:1]) + ":", rest, true
		}
	}
	return "//" + host + "/" + share, rest, true
}

// windowsLocalHost reports a server name that is this machine: localhost,
// a loopback address, or the machine name.
func windowsLocalHost(host string) bool {
	return winpath.LocalHost(host, windowsLocalHostname)
}

// pathFactSpelling is the spelling a path fact is read by: the resolved path,
// else the normalized one, else the operand as written.
func pathFactSpelling(path actionfacts.PathFact) string {
	switch {
	case path.Resolved != "":
		return path.Resolved
	case path.Normalized != "":
		return path.Normalized
	}
	return path.Value
}

// windowsAccountFolder is an account folder name as the rules can read it: as
// it is when it is a word, else a word.

// markTrailingSpaces spells each space that ends a name of an opened path as
// a visible character (U+2423), so that a matcher which trims whitespace does
// not read a file named with trailing spaces (extended-length path only) as
// the file of the name without them.
func markTrailingSpaces(opened string) string {
	names := strings.Split(opened, "/")
	for index, name := range names {
		if trimmed := strings.TrimRight(name, " "); trimmed != name {
			names[index] = trimmed + strings.Repeat("\u2423", len(name)-len(trimmed))
		}
	}
	return strings.Join(names, "/")
}

var profileHives = []string{"NTUSER.DAT", "NTUSER.MAN"}

// holdsProfileEntries reports a folder that holds the registry hive of a
// user profile (a file named in profileHives). A folder of such a name is no
// marker, and neither are folders an ordinary project can hold as well
// (AppData with its Local and Roaming folders): only the hive proves an
// account profile. stat answers for a path in forward-slash spelling. The
// error is the first failure of the file system to say whether a hive is
// there (access denied, an I/O error, any answer but "not there"): the folder
// stays unproven and the caller says so (windowsProfileLookupFailure). Only an
// answer that the name does not exist (windowsPathDoesNotExist) is a no.
func holdsProfileEntries(dir string, stat func(string) (os.FileInfo, error)) (bool, error) {
	var failure error
	for _, hive := range profileHives {
		info, err := stat(dir + "/" + hive)
		switch {
		case err == nil && !info.IsDir():
			return true, nil
		case err != nil && !windowsPathDoesNotExist(err) && failure == nil:
			failure = err
		}
	}
	return false, failure
}

const windowsPathUnverifiedRuleID = "TOOL-PATH-UNVERIFIED"

type windowsHintedReading struct {
	input actionfacts.Input
	facts actionfacts.Facts
}
