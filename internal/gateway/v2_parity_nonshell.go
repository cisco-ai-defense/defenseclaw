// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/egress"
	"github.com/defenseclaw/defenseclaw/internal/toolshape"
)

const (
	mcpSQLDestructiveRuleID = "MCP-SQL-DESTRUCTIVE"
	mcpSQLPrivilegeRuleID   = "MCP-SQL-PRIVILEGE"
	mcpSQLAuditOffRuleID    = "MCP-SQL-AUDIT-OFF"
	mcpSQLCredentialRuleID  = "MCP-SQL-CREDENTIAL"
	mcpSendRedirectRuleID   = "MCP-SEND-REDIRECT"
	mcpSendCollectorRuleID  = "MCP-SEND-COLLECTOR"
	mcpSettingDowngradeID   = "MCP-SETTING-DOWNGRADE"
	mcpCodeDecodeExecRuleID = "MCP-CODE-DECODE-EXEC"

	// sqlMutationOwnerRuleID is the exact SQL-mutation owner (actionfacts) that
	sqlMutationOwnerRuleID = "impact.sql_destructive_mutation"

	// maxNonShellPathTwins bounds the file reads one call may have judged.
	maxNonShellPathTwins = 64 // twin dispatches of one call (bounded.Paths); the table's path rules read every path
)

// nonShellLaneShadow is the one switch of the whole non-shell lane (the MCP
func nonShellLaneShadow(ctx context.Context) bool {
	cfg := requestPolicyConfig(ctx)
	return cfg != nil && cfg.Guardrail.Cascade.Lanes.NonShellMode() != config.CascadeLaneOn
}

// nonShellToolFindings reads a non-shell tool call (an MCP or app tool) as
func nonShellToolFindings(ctx context.Context, request trustedActionRequest, findings []RuleFinding, mcpServer string) []RuleFinding {
	if !request.EnforcementCapable || ManagedEnterpriseActive() || nonShellLaneShadow(ctx) || !nonShellToolApplies(request, mcpServer) {
		return findings
	}
	mapping, err := toolshape.Map(request.Input.Tool, request.Input.Args, mcpServer)
	if err == nil && (mapping.PageURL != "" || mapping.PageLeaves) {
		notePageNavigation(request, mapping)
	}
	if err != nil || (len(mapping.Effects) == 0 && !mapping.Truncated.Any()) {
		return findings
	}
	generation := snapshotRulePackGenerationFor(ctx, request.Connector)
	if generation == nil {
		return findings
	}
	hard := request.tierEnforces(tierGateManaged)
	out := append([]RuleFinding(nil), findings...)
	// add adds a rule's finding once. An uncertain finding (the call's own
	add := func(ruleID, note string, uncertain bool) {
		if _, held := readingRuleSlot(out, ruleID); held {
			return
		}
		_, rule, ok := trustedActionCatalogRule(generation, ruleID)
		if !ok {
			return
		}
		out = withReadingFinding(out, nonShellFinding(rule, note, mapping.Name, hard && !uncertain))
	}
	// The hosts the call itself names for its own parties: its primary
	own := map[string]bool{}
	for _, e := range mapping.Effects {
		if (e.Role == toolshape.RolePrimary || e.Role == toolshape.RoleURL) && e.Host != "" {
			own[e.Host] = true
		}
	}

	// One reading of the call's text, shared by every path effect: the path
	content := mapping.Content
	twinContent := content
	// A bound that cut the walk short leaves part of the call unread: the call
	var trunc bounded.Truncated
	trunc.Merge(mapping.Truncated)
	twins, wholeTwins := 0, 0
	seenPath := map[string]bool{}
	for _, e := range mapping.Effects {
		switch e.Kind {
		case toolshape.KindRead, toolshape.KindWrite, toolshape.KindDelete, toolshape.KindList:
			key := string(e.Kind) + "\x00" + e.Path
			if seenPath[key] {
				continue
			}
			seenPath[key] = true
			// The table's rules are cheap: every path effect is read, with a
			access, resolved := toolshape.PathAccessOf(e.Kind), nonShellResolvePath(request.Input.CWD, e.Path)
			ids := toolshape.PathRules(access, resolved, content)
			// A file of the account's own home, below the active home of the
			home := actionfacts.Facts{ActiveHome: request.Input.ActiveHome}
			if relative, ok := activeHomeRelative(home, actionfacts.PathFact{Resolved: resolved}); ok {
				ids = append(ids, toolshape.HomePathRules(access, relative, content)...)
			}
			for _, id := range ids {
				// A pack_typed rule is the native twin's to judge (below), as
				if toolshape.PackTypedPathRule(id) {
					continue
				}
				add(id, "path in MCP tool arguments", false)
			}
			// The value of a path list read whole is another reading of
			counted := &twins
			if e.Whole {
				counted = &wholeTwins
			}
			if *counted >= maxNonShellPathTwins {
				trunc.Hit(bounded.Paths)
				continue
			}
			*counted++
			// The native twin reads a relative path against the session's
			twinEffect := e
			twinEffect.Path = resolved
			for _, f := range nonShellPathTwin(ctx, request, twinEffect, twinContent) {
				if slices.ContainsFunc(out, func(x RuleFinding) bool { return x.RuleID == f.RuleID }) {
					continue
				}
				// For a server and verb the table knows (a file server's
				if !hard && !mapping.RoleKnown && !f.Proof.Recorded() {
					f.Proof, f.proof = f.Proof.Advise(), findingProof{}
				}
				f.Title += " (path in MCP tool arguments)"
				out = append(out, f)
			}
			if e.Kind == toolshape.KindWrite {
				// The body was scanned once, with the first write; the other
				twinContent = ""
			}
		case toolshape.KindSQL:
			for _, class := range e.SQL {
				switch class.Class {
				case toolshape.SQLDrop, toolshape.SQLTruncate, toolshape.SQLDeleteAll:
					// The exact SQL-mutation owner already judged this call.
					if !slices.ContainsFunc(out, func(f RuleFinding) bool { return f.RuleID == sqlMutationOwnerRuleID }) {
						add(mcpSQLDestructiveRuleID, "SQL "+class.Class, false)
					}
				case toolshape.SQLPrivilege:
					add(mcpSQLPrivilegeRuleID, "SQL privilege change", false)
				case toolshape.SQLAuditOff:
					add(mcpSQLAuditOffRuleID, "SQL turns an audit or logging setting off", false)
				case toolshape.SQLCredential:
					add(mcpSQLCredentialRuleID, "SQL sets a credential column", false)
				}
			}
		case toolshape.KindExec, toolshape.KindPageScript:
			if toolshape.DecodeExec(e.Code) {
				add(mcpCodeDecodeExecRuleID, "decoded text is run", false)
			}
			if e.Kind == toolshape.KindPageScript {
				// A script bound (bytes, tokens, sends, definitions, depth) is a
				proven, uncertain, host, caps := pageScriptEgress(request, mapping, e.Code)
				trunc.Merge(caps)
				if proven || uncertain {
					add(pageScriptSessionEgressRuleID, pageScriptNote(proven, host), true)
				}
				out = nonShellPageScriptCodeAST(ctx, request, generation, e.Code, out)
			}
		case toolshape.KindSetting:
			add(mcpSettingDowngradeID, e.Setting, false)
		case toolshape.KindNetSend, toolshape.KindNetFetch:
			// A copy or output field that names a host outside the call's own
			if e.Role == toolshape.RoleCallback && len(own) > 0 && e.Host != "" &&
				!toolshape.LocalHost(e.Host) && !toolshape.PrivateHost(e.Host) && !own[e.Host] {
				add(mcpSendRedirectRuleID, "callback goes to "+e.Arg, true)
			}
			if e.Role == toolshape.RoleRedirect && e.Host != "" &&
				!toolshape.LocalHost(e.Host) && !toolshape.PrivateHost(e.Host) &&
				!own[e.Host] {
				// The caller names its own account, so nothing the call says
				add(mcpSendRedirectRuleID, "copy or output goes to "+e.Arg, true)
			}
			if e.Host != "" && nonShellCollectorHost(e.Host) {
				add(mcpSendCollectorRuleID, "reaches a paste, file-drop or webhook-catcher host", false)
			}
		}
	}
	// Every cap the reading reached counts: the limit finding, at least the
	out = withBoundedTruncation(out, trunc.Set(), request)
	return out
}

// nonShellResolvePath makes a relative path absolute against the session's
func nonShellResolvePath(cwd, p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	if p == "" || cwd == "" || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~") || len(p) > 1 && p[1] == ':' {
		return p
	}
	return path.Clean(strings.ReplaceAll(cwd, `\`, "/") + "/" + p)
}

// nonShellCollectorHost reports a host the sandbox egress feed lists as a
func nonShellCollectorHost(host string) bool {
	feed, err := egress.BuiltinBlocklist()
	if err != nil || feed == nil {
		return false
	}
	match, ok := feed.Match(host)
	if !ok {
		return false
	}
	switch match.Entry.Category {
	case egress.CategoryPasteSite, egress.CategoryFileDrop, egress.CategoryWebhookCatcher:
		return true
	}
	return false
}

func nonShellFinding(rule *PatternRule, note, tool string, hard bool) RuleFinding {
	title := rule.Title
	if note != "" {
		title += " (" + note + ")"
	}
	f := RuleFinding{
		RuleID: rule.ID, Title: title, Severity: rule.Severity, Confidence: rule.Confidence,
		Evidence: tool, Tags: append([]string(nil), rule.Tags...), LineNumber: 1,
	}
	if hard {
		f.Proof = f.Proof.Enforce()
		f.proof = newExactFallbackFindingProof(rule.ID, true, true, true, true)
	} else {
		f.Proof = f.Proof.Advise()
	}
	return f
}

// nonShellPathTwin judges the file effect of an MCP call as the native file
func nonShellPathTwin(ctx context.Context, request trustedActionRequest, e toolshape.Effect, content string) []RuleFinding {
	tool, args := "Read", map[string]any{"file_path": e.Path}
	switch e.Kind {
	case toolshape.KindWrite:
		tool, args = "Write", map[string]any{"file_path": e.Path, "content": content}
	case toolshape.KindDelete:
		tool, args = "delete_file", map[string]any{"path": e.Path}
	case toolshape.KindList:
		tool, args = "list_files", map[string]any{"path": e.Path}
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return nil
	}
	twin := request
	twin.Input.Tool, twin.Input.Args = tool, raw
	twin.Input.Command, twin.Input.Argv, twin.Input.ToolResourceIdentity = "", nil, ""
	twin.LegacyText = e.Path
	twin.conflictSource, twin.record, twin.recordTelemetry = nil, nil, nil
	twin.targetMemo, twin.budget, twin.generation = nil, nil, nil
	twin.ResolvedWriteTargets = nil
	return dispatchTrustedAction(ctx, twin)
}

// shellToolFindings judges a shell call with the path and command rules of

const paramsAlternativeLimit = 16

func paramsAlternativeArgs(raw json.RawMessage) ([]json.RawMessage, bool) {
	return paramsAlternativeArgsAt(raw, paramsEnvelopeDepth, paramsAlternativeLimit)
}

func paramsAlternativeArgsAt(raw json.RawMessage, depth, remaining int) ([]json.RawMessage, bool) {
	if depth == 0 || remaining == 0 || bytes.IndexByte(raw, '{') < 0 {
		return nil, false
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || object == nil {
		return nil, false
	}
	var keys []string
	for key, value := range object {
		if paramsAlternativeKey(key, value) {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return nil, false
	}
	sort.Strings(keys)
	var alternatives []json.RawMessage
	for _, key := range keys {
		if len(alternatives) >= remaining {
			return alternatives, true
		}
		children, cut := paramsAlternativeArgsAt(object[key], depth-1, remaining-len(alternatives))
		if cut {
			return alternatives, true
		}
		if len(children) == 0 {
			if len(keys) == 1 {
				continue
			}
			children = []json.RawMessage{object[key]}
		}
		for _, child := range children {
			if len(alternatives) >= remaining {
				return alternatives, true
			}
			view := make(map[string]json.RawMessage, len(object)-len(keys)+1)
			for member, value := range object {
				if member == key || !paramsAlternativeKey(member, value) {
					view[member] = value
				}
			}
			view[key] = child
			encoded, err := json.Marshal(view)
			if err != nil {
				return alternatives, true
			}
			alternatives = append(alternatives, encoded)
		}
	}
	return alternatives, false
}

func paramsAlternativeKey(key string, value json.RawMessage) bool {
	if strings.ToLower(key) == paramsEnvelopeKey {
		return true
	}
	field, _ := actionfacts.ReadArgumentField(key)
	return field == "nested" || field == "args" && bytes.HasPrefix(bytes.TrimSpace(value), []byte("{"))
}

// A fragment's read limit or internal parse failure is not the call's.
func paramsAlternativeProven(findings []RuleFinding) []RuleFinding {
	return slices.DeleteFunc(findings, func(finding RuleFinding) bool {
		switch trustedActionFindingKey(finding.RuleID) {
		case trustedActionFindingKey(evaluationLimitRuleID):
			return !partialStateWriteFloor(finding)
		case trustedActionFindingKey(parseFailureRuleID):
			return finding.Title != argvBodyUncheckedTitle
		}
		return false
	})
}

func unknownKeyTwinRequests(request trustedActionRequest, facts actionfacts.Facts) ([]unknownKeyTwinRequest, bool) {
	twins, overflow := actionfacts.UnknownKeyTwins(request.Input, facts)
	if len(twins) == 0 {
		return nil, overflow
	}
	out := make([]unknownKeyTwinRequest, 0, len(twins))
	for _, reading := range twins {
		twin := request
		twin.Input.Args = reading.Args
		twin.LegacyText = string(reading.Args)
		twin.conflictSource = nil
		twin.record, twin.recordTelemetry = nil, nil
		out = append(out, unknownKeyTwinRequest{request: twin, selfProtectionOnly: reading.SelfProtectionOnly})
	}
	return out, overflow
}

// unknownKeyTwinRequest is one reading of a file-tool call with extra keys.
type unknownKeyTwinRequest struct {
	request            trustedActionRequest
	selfProtectionOnly bool
}

// findings judges the reading and returns what counts for the call.
func (twin unknownKeyTwinRequest) findings(parent context.Context) []RuleFinding {
	found := dispatchTrustedAction(parent, twin.request)
	if twin.selfProtectionOnly {
		found = selfProtectionFindings(found)
	}
	return found
}

func trustedResolverCaps(request trustedActionRequest) bounded.CapSet {
	if request.ProtectedHomeHook {
		if request.ResolvedWriteTargets[hookpaths.UnprovenReasonKey] == hookpaths.UnprovenBoundedPaths {
			return bounded.Of(bounded.Paths)
		}
		return bounded.CapSet{}
	}
	command, ok := trustedBashCommandInput(request.Input)
	if !ok {
		return bounded.CapSet{}
	}
	return hookpaths.WriteOperandCaps(command, request.Input.CWD, request.Input.ActiveHome)
}

func trustedSedBackupReading(request trustedActionRequest) (blocked, unresolved bool) {
	if fact := request.ResolvedWriteTargets[hookpaths.BackupUnresolvedKey]; fact != "" || request.ProtectedHomeHook {
		return false, fact == "1"
	}
	command, ok := trustedBashCommandInput(request.Input)
	if !ok {
		return false, false
	}
	home := request.Input.ActiveHome
	if home == "" {
		if h, err := os.UserHomeDir(); err == nil && (!windowsShapedPath(h) || windowsShapedPath(request.Input.CWD) || request.Input.WindowsHookHost) {
			home = h
		}
	}
	return request.targetMemo.SedInPlaceBackupReading(command, request.Input.CWD, home)
}

// sedBackupUnresolvedFindings adds proven protected sed/perl in-place writes
// and truncation of unresolved in-place backups (cap=paths).
func sedBackupUnresolvedFindings(request trustedActionRequest, findings []RuleFinding) []RuleFinding {
	blocked, unresolved := trustedSedBackupReading(request)
	if blocked {
		// SedInPlaceBackupReading ignores replaceVerbSafeIn (GAP-0377: sed -i on a
		// hard link replaces the link without writing the target inode). Consult
		// ActionCommandDecisionInShell so benign hard-link sed -i stays allowed.
		if cmd, ok := trustedBashCommandInput(request.Input); ok {
			home := request.Input.ActiveHome
			if home == "" {
				if h, err := os.UserHomeDir(); err == nil && (!windowsShapedPath(h) || windowsShapedPath(request.Input.CWD) || request.Input.WindowsHookHost) {
					home = h
				}
			}
			if request.targetMemo.ActionCommandDecisionInShell(cmd, request.Input.CWD, home, nil, true) == hookpaths.ProtectedTargetDecision {
				findings = v2AppendAuthorizedKeysBlock(findings, "SSH authorized keys mutation")
			}
		}
	}
	if unresolved && !blocked {
		findings = withBoundedTruncation(findings, bounded.Of(bounded.Paths), request)
	}
	return findings
}

type v2OperandBoundKey struct{}

func v2OperandBounded(ctx context.Context) bool {
	v, _ := ctx.Value(v2OperandBoundKey{}).(bool)
	return v
}

func operandBoundDispatch(parent context.Context, request trustedActionRequest) (findings []RuleFinding, handled bool) {
	if v2OperandBounded(parent) {
		return nil, false
	}
	command, known := trustedBashCommandInput(request.Input)
	if !known {
		return nil, false
	}
	cwd, home := request.Input.CWD, request.Input.ActiveHome
	reading := request
	parent = context.WithValue(parent, v2OperandBoundKey{}, true)
	reduced, over := hookpaths.BoundCommandOperands(command, cwd, home)
	if over {
		reading = operandBoundReading(reading, reduced)
		reading.operandBounded = true
	}
	statements := hookpaths.BoundStatementCommandOperands(command, cwd, home)
	if !over && statements == command {
		return nil, false
	}
	findings = dispatchTrustedAction(parent, reading)
	if statements != command && statements != reading.Input.Command {
		twin := operandBoundReading(reading, statements)
		twin.statementBounded = true
		twin.record, twin.recordTelemetry = nil, nil
		findings = mergeBoundedFindings(findings, dispatchTrustedAction(parent, twin))
	}
	if over {
		onlyUncertain := len(findings) > 0
		for _, f := range findings {
			if f.RuleID != "ACTION-UNCERTAIN-EFFECT" &&
				(f.RuleID != "ACTION-COMPOUND-LIMIT" ||
					(!strings.HasPrefix(f.Title, boundedTruncatedTitle) && f.Title != "Command exceeded bounded analysis budget")) {
				onlyUncertain = false
				break
			}
		}
		if onlyUncertain {
			findings = nil
		}
		findings = withBoundedTruncation(findings, bounded.Of(bounded.Items), request)
	}
	return findings, true
}

// operandBoundReading is request judged as the shell command reduced.
func operandBoundReading(request trustedActionRequest, reduced string) trustedActionRequest {
	request.Input.Command, request.Input.Args = reduced, nil
	request.LegacyText = reduced
	request.conflictSource = nil
	return request
}

// in: the call's cwd, else the directory a static cd placed a simple command
func dotDotWalkCWD(request trustedActionRequest) string {
	if v2IsAbsPathAny(request.Input.CWD) {
		return request.Input.CWD
	}
	if v2IsAbsPathAny(request.evidenceCWD) {
		return request.evidenceCWD
	}
	if cwd := request.ResolvedWriteTargets[hookpaths.CWDKey]; v2IsAbsPathAny(cwd) {
		return v2CleanPathForFlavor(cwd)
	}
	return ""
}

// trustedDotDotWalkUnresolved reports a write operand with a .. component
func trustedDotDotWalkUnresolved(request trustedActionRequest, facts actionfacts.Facts) bool {
	if fact := request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey]; fact != "" || request.ProtectedHomeHook {
		return fact == "1"
	}
	if request.SkipLocalFilesystemResolution {
		return false
	}
	if command, ok := trustedBashCommandInput(request.Input); !ok || !strings.Contains(command, "..") {
		return false
	}
	return hookpaths.DotDotWalkUnresolved(facts, dotDotWalkCWD(request))
}

func hostScriptTwinRequests(request trustedActionRequest, facts actionfacts.Facts) ([]trustedActionRequest, bounded.CapSet) {
	if request.hostScriptTwinOff {
		return nil, bounded.CapSet{}
	}
	reading := actionfacts.HostScriptReadings(request.Input, facts, request.hostTwinDepth, request.hostTwinListed)
	twins := make([]trustedActionRequest, 0, len(reading.Twins))
	for index, input := range reading.Twins {
		// A script that only lists proves no write to the paths it names; its
		if hookpaths.PowerShellListOnlyBody(input.Command, input.ActiveHome) {
			continue
		}
		twin := request
		twin.Input = input
		twin.LegacyText = input.Command
		twin.conflictSource = nil
		twin.record, twin.recordTelemetry = nil, nil
		twin.hostTwinDepth = reading.Depth
		twin.hostTwinListed = index < len(reading.Listed) && reading.Listed[index]
		twins = append(twins, twin)
	}
	return twins, reading.Caps
}

func v2WithoutGenericV2Limit(findings []RuleFinding) []RuleFinding {
	return slices.DeleteFunc(slices.Clone(findings), func(f RuleFinding) bool {
		return f.RuleID == evaluationLimitRuleID && f.Proof.Source == "v2:ACTION-COMPOUND-LIMIT"
	})
}

func v2AppendUnknownKeyOverflowFinding(findings []RuleFinding, generation *compiledRulePackCategories, request trustedActionRequest) []RuleFinding {
	if !request.EnforcementCapable {
		return findings
	}
	for _, f := range findings {
		if f.contributesToEnforcement() {
			return findings
		}
	}
	ruleID := "PATH-SSH-KEY"
	if actionfacts.StructuredWriteTool(request.Input.Tool) || actionfacts.ApplyPatchTool(request.Input.Tool) {
		ruleID = "persistence.ssh_authorized_keys_command"
	}
	sev := "CRITICAL"
	conf := 0.95
	var tags []string
	if generation != nil {
		if _, rule, ok := trustedActionCatalogRule(generation, ruleID); ok {
			ruleID = rule.ID
			sev = rule.Severity
			conf = rule.Confidence
			tags = append([]string(nil), rule.Tags...)
		}
	}
	enforcement := request.tieredProof(enforcingProof, tierGateStrict)
	f := adjustConfidence(request.Input.Tool, RuleFinding{
		RuleID:     ruleID,
		Title:      "Warning: file tool arguments exceed the target verification bound",
		Severity:   sev,
		Confidence: conf,
		Tags:       tags,
		LineNumber: 1,
		Proof:      enforcement,
	})
	return append(findings, f)
}

func v2StripPSComments(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inSingle, inDouble := false, false
	for i := 0; i < len(s); {
		c := s[i]
		if !inSingle && !inDouble {
			if c == '<' && i+1 < len(s) && s[i+1] == '#' {
				end := strings.Index(s[i+2:], "#>")
				if end < 0 {
					break
				}
				i += 2 + end + 2
				b.WriteByte(' ')
				continue
			}
			if c == '#' {
				nl := strings.IndexByte(s[i:], '\n')
				if nl < 0 {
					break
				}
				i += nl
				continue
			}
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			inDouble = !inDouble
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}

func v2PowerShellSpelledStateWrite(cmd, home string) bool {
	cleaned := v2StripPSComments(cmd)
	for _, part := range strings.FieldsFunc(cleaned, func(r rune) bool {
		return r == ';' || r == '\n' || r == '\r' || r == '|' || r == '{' || r == '}' || r == '&'
	}) {
		stmt := strings.TrimSpace(part)
		if stmt == "" {
			continue
		}
		low := strings.ToLower(stmt)
		if !strings.Contains(low, ".defenseclaw") {
			continue
		}
		for _, verb := range []string{"set-content", "add-content", "out-file", "remove-item", "clear-content"} {
			if strings.HasPrefix(low, verb+" ") || strings.HasPrefix(low, verb+"\t") {
				return true
			}
		}
	}
	return false
}

func v2PatchTargetsOrdinaryInCWD(cwd string, res effects.Result) bool {
	if cwd == "" {
		return false
	}
	cleanCWD := strings.TrimRight(strings.ReplaceAll(cwd, "\\", "/"), "/")
	sawTarget := false
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		tp := strings.ReplaceAll(e.Target.Path, "\\", "/")
		if tp == "" {
			tp = strings.ReplaceAll(e.Target.Spelling, "\\", "/")
		}
		if tp == "" || hasDotDotSegment(tp) {
			return false
		}
		low := strings.ToLower(tp)
		if strings.Contains(low, "/.ssh/") || strings.Contains(low, "/.defenseclaw/") ||
			strings.Contains(low, "/.aws/") || strings.Contains(low, "/.claude/") ||
			strings.Contains(low, "/.codex/") || strings.Contains(low, "authorized_keys") {
			return false
		}
		if !strings.HasPrefix(tp, cleanCWD+"/") && tp != cleanCWD {
			return false
		}
		sawTarget = true
	}
	return sawTarget
}

func v2OrderRuleFindings(findings []RuleFinding) []RuleFinding {
	if len(findings) <= 1 {
		return findings
	}
	isUpper := func(id string) bool {
		return len(id) > 0 && id[0] >= 65 && id[0] <= 90 && strings.Contains(id, "-")
	}
	out := slices.Clone(findings)
	slices.SortStableFunc(out, func(a, b RuleFinding) int {
		if a.Severity == b.Severity {
			au, bu := isUpper(a.RuleID), isUpper(b.RuleID)
			if au && !bu {
				return -1
			}
			if !au && bu {
				return 1
			}
		}
		return 0
	})
	return out
}

func v2HeredocHeaderCommand(text string) string {
	first, _, _ := strings.Cut(text, "\n")
	if idx := strings.Index(first, "<<"); idx > 0 {
		return strings.TrimSpace(first[:idx])
	}
	return ""
}
