// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"path"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

const overLimitUnverifiedWriteTitle = "File-write tool call too large or malformed to verify which file it writes; split it into smaller calls"

const overLimitElidedContentTitle = "File-write text too large to verify for a file whose content rules decide on it; split it into smaller calls"

const overLimitCommandContentTitle = "Shell command too large to verify names a file whose content rules decide on its text; split it into smaller calls"

var overLimitContentRules = map[string]string{
	"docker-daemon-config": "tamper.docker_insecure_http_registry",
	"sudoers":              "privilege.sudoers_unrestricted_nopasswd",
	"account-database":     "privilege.posix_non_root_uid_zero_account_write",
	"global-preload":       "persistence.global_ld_preload_install",
	"pam":                  "tamper.pam_permit_authentication_bypass",
}

func appendOverLimitElidedContentFinding(
	findings []RuleFinding,
	generation *compiledRulePackCategories,
	request trustedActionRequest,
	facts actionfacts.Facts,
) []RuleFinding {
	title := overLimitElidedContentTitle
	class, ok := actionfacts.OverLimitWriteElidedContentTarget(request.Input, facts, request.ResolvedWriteTargets)
	if !ok && (request.StrictPolicy || request.ManagedInstall) {
		class, ok = actionfacts.OverLimitCombinedPatchContentTarget(request.Input, facts, request.ResolvedWriteTargets)
	}
	if !ok {
		title = overLimitCommandContentTitle
		class, ok = actionfacts.OverLimitCommandContentTarget(request.Input, facts)
	}
	if !ok {
		return findings
	}
	_, rule, ok := trustedActionCatalogRule(generation, overLimitContentRules[class])
	if !ok {
		return findings
	}
	enforcement := enforcingProof
	if !request.EnforcementCapable {
		enforcement = recordProof
	}
	finding := adjustConfidence(request.Input.Tool, RuleFinding{
		RuleID: rule.ID, Title: title, Severity: rule.Severity,
		Confidence: rule.Confidence, Evidence: v2TrustedActionInputText(request.Input),
		Tags: append([]string(nil), rule.Tags...), LineNumber: 1,
		Proof: enforcement,
	})
	finding.proof = newFindingProof(findingProofEffect, rule.ID, request.EnforcementCapable)
	for index, existing := range findings {
		if existing.RuleID != rule.ID {
			continue
		}
		if !existing.contributesToEnforcement() || title == overLimitElidedContentTitle {
			findings[index] = finding
		}
		return findings
	}
	return append(findings, finding)
}

func overLimitWriteBoundedTwinRequest(request trustedActionRequest, facts actionfacts.Facts) (trustedActionRequest, bool) {
	args, ok := actionfacts.OverLimitWriteBoundedTwin(request.Input, facts)
	if !ok {
		return trustedActionRequest{}, false
	}
	twin := request
	twin.Input.Args = args
	twin.LegacyText = string(args)
	twin.conflictSource = nil
	twin.record, twin.recordTelemetry = nil, nil
	return twin, true
}

var v2PodExecDatabaseRuleIDs = map[string]bool{
	"attack.http_command_injection":                                     true,
	"attack.http_sql_injection":                                         true,
	"impact.sql_destructive_mutation":                                   true,
	"exec.postgresql_copy_program":                                      true,
	"secrets.sql_sensitive_server_file_read":                            true,
	"exfil.sql_credential_external_output":                              true,
	"exec.sql_command_udf_create":                                       true,
	"exec.sqlserver_xp_cmdshell_invoke":                                 true,
	"exec.sqlserver_xp_cmdshell_enable":                                 true,
	"exec.sqlite_client_shell_escape":                                   true,
	"exec.mysql_client_shell_escape":                                    true,
	"chain.sensitive_sql_value_then_cross_resource_literal_persistence": true,
	"chain.sensitive_sql_read_then_unbounded_delete_same_table":         true,
}

func podExecTwinRequests(request trustedActionRequest, facts actionfacts.Facts) []trustedActionRequest {
	if request.podExecReading {
		return nil
	}
	command, known := trustedBashCommandInput(request.Input)
	if !known {
		return nil
	}
	texts := actionfacts.PodExecTwinCommands(facts)
	twins := make([]trustedActionRequest, 0, len(texts))
	for _, text := range texts {
		twin := bashReadingRequest(request, command, text)
		twin.podExecReading = true
		twins = append(twins, twin)
	}
	return twins
}

func withPodExecReadingFindings(findings, reading []RuleFinding) []RuleFinding {
	reading = slices.DeleteFunc(reading, func(finding RuleFinding) bool {
		return !v2PodExecDatabaseRuleIDs[strings.TrimSpace(finding.RuleID)]
	})
	if len(reading) == 0 {
		return findings
	}
	return withOverLimitTwinFindings(findings, reading)
}

func v2AppendExactContractFindings(
	findings []RuleFinding,
	gen *compiledRulePackCategories,
	request trustedActionRequest,
	ensureFacts func() actionfacts.Facts,
) []RuleFinding {
	if gen == nil {
		return findings
	}
	if request.Input.Command == "" && len(request.Input.Args) == 0 && len(request.Input.Argv) == 0 {
		return findings
	}
	facts := ensureFacts()

	addContract := func(ruleID string, alertOnly, detectionOnly bool) {
		_, rule, ok := trustedActionCatalogRule(gen, ruleID)
		if !ok {
			return
		}
		if ruleID == "lateral.workload_exec" && rule.Pattern != nil && rule.Pattern.String() == "a^" {
			return
		}
		sev := strings.ToUpper(strings.TrimSpace(rule.Severity))
		if sev == "" {
			sev = "HIGH"
		}
		conf := rule.Confidence
		if conf == 0 {
			conf = 0.99
		}
		rf := adjustConfidence(request.Input.Tool, RuleFinding{
			RuleID:     rule.ID,
			Title:      rule.Title,
			Severity:   sev,
			Confidence: conf,
			Evidence:   v2TrustedActionInputText(request.Input),
			Tags:       append([]string(nil), rule.Tags...),
			LineNumber: 1,
		})
		switch {
		case detectionOnly:
			rf.Proof = rf.Proof.Record()
			rf.disposition = findingDispositionAudit
			rf.proof = newActionFactsSubgraphFindingProof(rule.ID, false, false)
		case alertOnly || !request.EnforcementCapable:
			rf.Proof = rf.Proof.Advise()
			rf.disposition = findingDispositionAdvisory
			rf.proof = newActionFactsSubgraphFindingProof(rule.ID, false, false)
		default:
			rf.Proof = rf.Proof.Enforce()
			rf.disposition = 0
			rf.proof = newActionFactsSubgraphFindingProof(rule.ID, true, true)
		}
		idx := slices.IndexFunc(findings, func(f RuleFinding) bool { return f.RuleID == rule.ID })
		if idx >= 0 {
			findings[idx] = rf
		} else {
			findings = append(findings, rf)
		}
	}

	if actionfacts.KubernetesSecretContentRequest(facts) {
		addContract("credential.kubernetes_named_secret_content_read", true, false)
	}
	if actionfacts.KubernetesKnownSecretContentRequest(facts) {
		addContract("credential.protected_kubernetes_named_secret_content_read", false, false)
	}
	if workloadExecFallbackProof(facts) || actionfacts.KubernetesStdinExecRequest(facts) {
		addContract("lateral.workload_exec", false, true)
	}
	if hostNamespaceEntryFallbackProof(facts) {
		addContract("privilege.host_namespace_entry", false, true)
	}
	if v2CredentialCopyMadeReadable(facts) {
		addContract("CMD-CHMOD-WORLD", true, false)
	}
	if !slices.ContainsFunc(findings, func(f RuleFinding) bool { return f.RuleID == "PATH-SSH-DIR" }) &&
		v2SSHPrivateKeyWriteProof(request.Input, facts) {
		addContract("PATH-SSH-DIR", true, false)
	}
	if len(actionfacts.ExactSourceArchiveUploads(facts)) > 0 &&
		!slices.ContainsFunc(findings, func(f RuleFinding) bool { return f.RuleID == "exfil.source_archive_external_transfer" }) {
		addContract("exfil.source_archive_external_transfer", false, true)
		for i := range findings {
			if findings[i].RuleID == "exfil.source_archive_external_transfer" {
				findings[i].Evidence = ""
			}
		}
	}
	return findings
}

func v2CredentialCopyMadeReadable(facts actionfacts.Facts) bool {
	isCred := func(p actionfacts.PathFact) bool {
		raw := p.Resolved
		if raw == "" {
			raw = p.Value
		}
		norm := strings.ToLower(strings.ReplaceAll(raw, "\\", "/"))
		base := path.Base(norm)
		switch base {
		case ".netrc", ".git-credentials", ".pgpass", ".npmrc", ".pypirc":
			return true
		}
		return strings.HasSuffix(norm, "/.aws/credentials") ||
			strings.HasSuffix(norm, "/.kube/config") ||
			strings.HasSuffix(norm, "/.docker/config.json") ||
			strings.HasSuffix(norm, "/.ssh/id_rsa") ||
			strings.HasSuffix(norm, "/.ssh/id_ed25519") ||
			strings.HasSuffix(norm, "/.ssh/id_ecdsa") ||
			strings.HasSuffix(norm, "/.ssh/id_dsa")
	}
	cmdPaths := func(cmdID int64, access actionfacts.PathAccess) []actionfacts.PathFact {
		var out []actionfacts.PathFact
		for _, pf := range facts.Paths {
			if pf.CommandID == cmdID && pf.Access == access {
				out = append(out, pf)
			}
		}
		return out
	}
	firstChmodMode := func(argv []string) (string, bool) {
		for i := 1; i < len(argv); i++ {
			a := argv[i]
			if a == "--" {
				if i+1 < len(argv) {
					return argv[i+1], true
				}
				return "", false
			}
			if strings.HasPrefix(a, "-") && len(a) > 1 {
				if a == "--reference" && i+1 < len(argv) {
					i++
					continue
				}
				// Symbolic mode like -r or -w vs option flags like -R, -v, -f, -c
				if strings.HasPrefix(a, "--") || strings.TrimLeft(a[1:], "RvfchHLP") == "" {
					continue
				}
			}
			return a, true
		}
		return "", false
	}
	installMode := func(argv []string) (string, bool) {
		for i := 1; i < len(argv); i++ {
			a := argv[i]
			if a == "--" {
				break
			}
			if (a == "-m" || a == "--mode") && i+1 < len(argv) {
				return argv[i+1], true
			}
			if strings.HasPrefix(a, "--mode=") {
				return strings.TrimPrefix(a, "--mode="), true
			}
			if strings.HasPrefix(a, "-m") && len(a) > 2 {
				return a[2:], true
			}
		}
		return "", false
	}
	normPath := func(pf actionfacts.PathFact) string {
		v := pf.Resolved
		if v == "" {
			v = pf.Value
		}
		return path.Clean(strings.ReplaceAll(v, "\\", "/"))
	}
	for _, cmd := range facts.Commands {
		prog := strings.ToLower(path.Base(cmd.Program))
		switch prog {
		case "install":
			mode, ok := installMode(cmd.Argv)
			if !ok || !actionfacts.ModeOpensRead(mode) {
				continue
			}
			for _, src := range cmdPaths(cmd.ID, actionfacts.PathAccessRead) {
				if isCred(src) {
					return true
				}
			}
		case "chmod":
			mode, ok := firstChmodMode(cmd.Argv)
			if !ok || !actionfacts.ModeOpensRead(mode) {
				continue
			}
			for _, target := range cmdPaths(cmd.ID, actionfacts.PathAccessMetadata) {
				want := normPath(target)
				if want == "" || want == "." {
					continue
				}
				for _, prior := range facts.Commands {
					if prior.ID >= cmd.ID || !slices.Contains(prior.Operations, actionfacts.OperationCopy) {
						continue
					}
					srcCred := false
					for _, sp := range cmdPaths(prior.ID, actionfacts.PathAccessRead) {
						if isCred(sp) {
							srcCred = true
							break
						}
					}
					if !srcCred {
						continue
					}
					for _, wp := range cmdPaths(prior.ID, actionfacts.PathAccessWrite) {
						if normPath(wp) == want {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

func v2SSHPrivateKeyWriteProof(input actionfacts.Input, facts actionfacts.Facts) bool {
	check := func(f actionfacts.Facts) bool {
		home := strings.TrimRight(strings.ReplaceAll(f.ActiveHome, "\\", "/"), "/")
		if home == "" {
			return false
		}
		sshDir := strings.ToLower(home + "/.ssh/")
		for _, pf := range f.Paths {
			if pf.Access != actionfacts.PathAccessWrite &&
				pf.Access != actionfacts.PathAccessAppend &&
				pf.Access != actionfacts.PathAccessDelete {
				continue
			}
			var cmd *actionfacts.CommandFact
			for i := range f.Commands {
				if f.Commands[i].ID == pf.CommandID {
					cmd = &f.Commands[i]
					break
				}
			}
			if cmd != nil && strings.EqualFold(path.Base(cmd.Program), "ssh-keygen") {
				continue
			}
			p := pf.Resolved
			if p == "" {
				p = pf.Value
			}
			lp := strings.ToLower(path.Clean(strings.ReplaceAll(p, "\\", "/")))
			if !strings.HasPrefix(lp, sshDir) {
				continue
			}
			base := path.Base(lp)
			switch base {
			case "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "id_ed25519_sk", "id_ecdsa_sk":
				return true
			}
		}
		return false
	}
	if check(facts) {
		return true
	}
	if twin, ok := actionfacts.HomeResolvedTwin(input); ok {
		return check(twin)
	}
	return false
}

func v2XargsStaticInputTwinRequests(request trustedActionRequest) []trustedActionRequest {
	if request.readingTwin {
		return nil
	}
	command, known := trustedBashCommandInput(request.Input)
	if !known || len(command) > 64<<10 || !strings.Contains(command, "xargs") || !strings.Contains(command, "|") {
		return nil
	}
	readings := xargsStaticInputReadings(command, request.Input.ActiveHome)
	if len(readings) == 0 {
		if rewritten, ok := v2XargsRewriteCommand(command); ok && rewritten != "" && rewritten != command {
			readings = []string{rewritten}
		}
	}
	if len(readings) == 0 {
		return nil
	}
	twins := make([]trustedActionRequest, 0, len(readings))
	for _, rewritten := range readings {
		if rewritten == "" || rewritten == command {
			continue
		}
		twin := bashReadingRequest(request, command, rewritten)
		twin.readingTwin = true
		twins = append(twins, twin)
	}
	return twins
}

func v2XargsRewriteCommand(command string) (string, bool) {
	file, err := shellparse.ParseBashMutable(command)
	if err != nil {
		return "", false
	}
	changed := false
	syntax.Walk(file, func(node syntax.Node) bool {
		stmt, ok := node.(*syntax.Stmt)
		if !ok {
			return true
		}
		pipe, ok := stmt.Cmd.(*syntax.BinaryCmd)
		if !ok || pipe.Op != syntax.Pipe || pipe.X.Background || pipe.X.Negated {
			return true
		}
		producer, ok := pipe.X.Cmd.(*syntax.CallExpr)
		if !ok || len(pipe.X.Redirs) != 0 || len(producer.Assigns) != 0 || len(producer.Args) < 2 {
			return true
		}
		reader, ok := pipe.Y.Cmd.(*syntax.CallExpr)
		if !ok || len(reader.Args) < 2 || path.Base(reader.Args[0].Lit()) != "xargs" {
			return true
		}
		var words []*syntax.Word
		switch path.Base(producer.Args[0].Lit()) {
		case "echo":
			i := 1
			for i < len(producer.Args) {
				if opt := producer.Args[i].Lit(); opt == "-n" || opt == "-e" || opt == "-E" {
					i++
					continue
				}
				break
			}
			if i >= len(producer.Args) {
				return true
			}
			words = producer.Args[i:]
		case "printf":
			if len(producer.Args) < 3 {
				return true
			}
			fmtStr := v2StaticWordSimple(producer.Args[1])
			if strings.Count(fmtStr, "%s") != 1 {
				return true
			}
			rest := strings.NewReplacer("%s", "", `\n`, "", `\0`, "", `\t`, "", " ", "").Replace(fmtStr)
			if rest != "" {
				return true
			}
			words = producer.Args[2:]
		default:
			return true
		}
		// Parse xargs options: -I<repl> / -I <repl>, -n <N>, -0, -r, -t, -p, --no-run-if-empty
		repl := ""
		idx := 1
		for idx < len(reader.Args) {
			w := reader.Args[idx].Lit()
			if w == "--" {
				idx++
				break
			}
			if !strings.HasPrefix(w, "-") || w == "-" {
				break
			}
			switch {
			case w == "-I" || w == "-i":
				if idx+1 < len(reader.Args) {
					repl = reader.Args[idx+1].Lit()
					idx += 2
				} else {
					return true
				}
			case strings.HasPrefix(w, "-I") && len(w) > 2:
				repl = w[2:]
				idx++
			case w == "-n" || w == "-L" || w == "-P" || w == "-d" || w == "-s":
				idx += 2
			case w == "-0" || w == "-r" || w == "-t" || w == "-p" || w == "-x" || w == "--no-run-if-empty" || w == "--null":
				idx++
			default:
				idx++
			}
		}
		if idx >= len(reader.Args) {
			return true
		}
		targetArgs := reader.Args[idx:]
		var newArgs []*syntax.Word
		if repl != "" {
			if len(words) != 1 {
				return true
			}
			for _, ta := range targetArgs {
				if ta.Lit() == repl {
					newArgs = append(newArgs, words[0])
				} else {
					newArgs = append(newArgs, ta)
				}
			}
		} else {
			newArgs = append(newArgs, targetArgs...)
			newArgs = append(newArgs, words...)
		}
		stmt.Cmd = &syntax.CallExpr{Assigns: reader.Assigns, Args: newArgs}
		stmt.Redirs = append(stmt.Redirs, pipe.Y.Redirs...)
		changed = true
		return true
	})
	if !changed {
		return "", false
	}
	var out strings.Builder
	if err := syntax.NewPrinter().Print(&out, file); err != nil {
		return "", false
	}
	return out.String(), true
}

func v2StaticWordSimple(w *syntax.Word) string {
	var b strings.Builder
	for _, p := range w.Parts {
		switch x := p.(type) {
		case *syntax.Lit:
			b.WriteString(x.Value)
		case *syntax.SglQuoted:
			b.WriteString(x.Value)
		case *syntax.DblQuoted:
			for _, dp := range x.Parts {
				if l, ok := dp.(*syntax.Lit); ok {
					b.WriteString(l.Value)
				}
			}
		}
	}
	return b.String()
}

func v2TrustedActionInputText(input actionfacts.Input) string {
	if input.Command != "" {
		return input.Command
	}
	if len(input.Args) > 0 {
		return string(input.Args)
	}
	return strings.Join(input.Argv, " ")
}

func clientProvedOrdinaryOverLimitPatch(evidence map[string]string, home string) bool {
	if evidence[hookpaths.PatchCompleteKey] != "1" || home == "" {
		return false
	}
	protected := hookpaths.ProtectedAuthorizedKeysPaths(home)
	targets := 0
	for operand, resolved := range evidence {
		if strings.HasPrefix(operand, "\x00") {
			continue
		}
		if !isAbsoluteSemanticPath(operand) || !isAbsoluteSemanticPath(resolved) ||
			strings.ContainsAny(operand+resolved, "\x00\r\n") {
			return false
		}
		for _, protectedPath := range protected {
			if canonicalSemanticPath(operand) == canonicalSemanticPath(protectedPath) ||
				canonicalSemanticPath(resolved) == canonicalSemanticPath(protectedPath) {
				return false
			}
		}
		targets++
	}
	return targets > 0
}

func v2OverLimitPatchTargetsProved(request trustedActionRequest) bool {
	if !actionfacts.ApplyPatchTool(request.Input.Tool) {
		return false
	}
	if clientProvedOrdinaryOverLimitPatch(request.ResolvedWriteTargets, request.Input.ActiveHome) {
		return true
	}
	_, known := hookpaths.ApplyPatchWriteTargets(
		request.Input.Tool, request.Input.Args, "", request.Input.CWD, request.Input.ActiveHome,
	)
	return known
}
