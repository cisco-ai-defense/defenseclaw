// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
)

const (
	posixDataWordTitle   = "Shell word past the analysis bound is data to the local shell, not read (bounded_truncated cap=bytes, operand)"
	sqlQueryCutTitle     = "SQL client inline query past the shell word bound, judged on its statements within the bound (bounded_truncated cap=bytes, query)"
	sqlASTCapRecordTitle = "SQL text past the SQL facts bound, judged by the SQL rules only"
)

func withBoundRecord(findings []RuleFinding, title, evidence string) []RuleFinding {
	if boundedLimitIndex(findings) >= 0 || slices.ContainsFunc(findings, func(f RuleFinding) bool {
		return f.boundRecord && f.Title == title
	}) {
		return findings
	}
	record := trustedActionLimitFindings(false)[0]
	record.Title = title
	record.Evidence = evidence
	record.Severity = "INFO"
	record.Proof = record.Proof.Record()
	record.boundRecord = true
	return append(slices.Clip(findings), record)
}

func withPosixDataWordRecord(findings []RuleFinding) []RuleFinding {
	return withBoundRecord(findings, posixDataWordTitle, bounded.Of(bounded.Bytes).Reason()+"; operand")
}

func withSQLQueryCutRecord(findings []RuleFinding) []RuleFinding {
	return withBoundRecord(findings, sqlQueryCutTitle, bounded.Of(bounded.Bytes).Reason()+"; query")
}

func withSQLASTCapRecord(findings []RuleFinding, set bounded.CapSet) []RuleFinding {
	return withBoundRecord(findings, sqlASTCapRecordTitle+" ("+set.Reason()+")", set.Reason())
}

func sqlQueryChunkRequests(request trustedActionRequest, facts actionfacts.Facts, split actionfacts.OverLimitWordSplit) []trustedActionRequest {
	if len(split.QueryChunks) == 0 {
		return nil
	}
	command := posixInputLimitCommand(request, facts)
	if command == "" {
		return nil
	}
	requests := make([]trustedActionRequest, 0, len(split.QueryChunks))
	for _, text := range split.QueryChunks {
		if actionfacts.ShellInputPastByteBound(text, len(request.Input.Args)) {
			continue
		}
		chunk := bashReadingRequest(request, command, text)
		if !actionfacts.OverLimitTwinWithinBounds(chunk.Input, text) {
			continue
		}
		requests = append(requests, chunk)
	}
	return requests
}

// v2ArgvShellScriptTwin converts a pure argv POSIX shell launcher
// (e.g. ["bash", "-lc", SCRIPT], the Codex shell tool form) into the
// equivalent text-command request when the script fits within MaxCommandTextBytes,
// so scripts over 4 KiB are judged identically to their text form (GAP-0853).
func v2ArgvShellScriptTwin(request trustedActionRequest) (trustedActionRequest, bool) {
	if request.readingTwin || request.Input.Command != "" {
		return trustedActionRequest{}, false
	}
	if _, text := trustedBashCommandInput(request.Input); text {
		return trustedActionRequest{}, false
	}
	words := request.Input.Argv
	if len(words) == 0 && len(request.Input.Args) > 0 {
		var args struct {
			Command []any `json:"command"`
		}
		if json.Unmarshal(request.Input.Args, &args) == nil && len(args.Command) > 0 {
			for _, w := range args.Command {
				s, ok := w.(string)
				if !ok {
					return trustedActionRequest{}, false
				}
				words = append(words, s)
			}
		}
	}
	if len(words) == 0 {
		return trustedActionRequest{}, false
	}
	body, dialect, ok := actionfacts.ShellLauncherBody(words)
	if !ok || dialect != actionfacts.DialectPOSIX || body == "" || len(body) > actionfacts.MaxCommandTextBytes {
		return trustedActionRequest{}, false
	}
	// Only rewrite when the launcher argv itself would exceed the POSIX byte bound
	// or is a simple bash/sh/zsh/dash/ksh -c/-lc launcher carrying a single script.
	quoted := make([]string, len(words))
	for i, w := range words {
		quoted[i] = "'" + strings.ReplaceAll(w, "'", "'\\''") + "'"
	}
	joined := strings.Join(quoted, " ")
	if !actionfacts.ShellInputPastByteBound(joined, len(request.Input.Args)) {
		return trustedActionRequest{}, false
	}
	twin := request
	twin.readingTwin = true
	twin.Input.Argv = nil
	twin.Input.Command = body
	twin.Input.DialectHint = actionfacts.DialectPOSIX
	if raw, err := json.Marshal(map[string]string{"command": body}); err == nil {
		twin.Input.Args = raw
	}
	twin.LegacyText = body
	return twin, true
}

func v2IsSQLRuleID(id string) bool {
	switch id {
	case "impact.sql_destructive_mutation",
		"exec.postgresql_copy_program",
		"secrets.sql_sensitive_server_file_read",
		"exec.sql_command_udf_create",
		"exec.sqlserver_xp_cmdshell_enable",
		"exec.sqlserver_xp_cmdshell_invoke",
		"exec.mysql_client_shell_escape",
		"exec.sqlite_client_shell_escape",
		"exec.psql_client_shell_escape":
		return true
	}
	return false
}

func v2IsSQLSurface(request trustedActionRequest, facts actionfacts.Facts) bool {
	switch strings.ToLower(strings.TrimSpace(request.Input.Tool)) {
	case "sql_query", "db.execute", "write_query", "read_query":
		return true
	}
	for _, c := range facts.Commands {
		switch strings.ToLower(c.Program) {
		case "psql", "mysql", "mariadb", "sqlcmd", "snowsql", "sqlite3":
			return true
		}
	}
	cmd := request.Input.Command
	if cmd == "" {
		cmd, _ = trustedBashCommandInput(request.Input)
	}
	fields := strings.Fields(strings.TrimSpace(cmd))
	if len(fields) > 0 {
		switch strings.ToLower(fields[0]) {
		case "psql", "mysql", "mariadb", "sqlcmd", "snowsql", "sqlite3":
			return true
		}
	}
	return false
}

// v2ApplySQLParity reconciles SQL behavioral findings against the exact
// actionfacts SQL AST analysis (multi-statement, rolled-back transactions,
// snowsql/sqlcmd, dollar-quoted COPY PROGRAM, LOAD_FILE in multi-item SELECT).
func v2ApplySQLParity(ctx context.Context, request trustedActionRequest, facts actionfacts.Facts, findings []RuleFinding, outerCutSQLQuery bool) []RuleFinding {
	if !v2IsSQLSurface(request, facts) {
		return findings
	}
	// Strip imprecise regex SQL findings; exact SQL AST findings below replace them.
	out := make([]RuleFinding, 0, len(findings))
	for _, f := range findings {
		if v2IsSQLRuleID(f.RuleID) {
			continue
		}
		out = append(out, f)
	}
	if outerCutSQLQuery {
		// On an over-4KiB inline SQL query, the shortened twin and statement chunks
		// judge the in-budget statements; do not emit regex/partial SQL findings on
		// the uncut outer string.
		return out
	}

	strict := v2ProfileForRequest(request) == "strict"
	gen := v2ResolveRuleGeneration(ctx, request)
	addSQL := func(ruleID, title, sev string, alwaysAdvisory bool) {
		if slices.ContainsFunc(out, func(f RuleFinding) bool { return f.RuleID == ruleID }) {
			return
		}
		if gen != nil {
			if (len(gen.v2DisabledRules) > 0 && gen.v2DisabledRules[strings.ToUpper(strings.TrimSpace(ruleID))]) ||
				v2RuleTombstonedInGeneration(gen, ruleID) {
				return
			}
			if packSev := effectRuleSeverity(gen, ruleID); packSev != "" {
				sev = packSev
			}
		}
		if semOwner, hasSem := semanticOwnerMetadata[ruleID]; hasSem && semOwner.alertOnly {
			alwaysAdvisory = true
		}
		rf := RuleFinding{
			RuleID:     ruleID,
			Title:      title,
			Severity:   sev,
			Confidence: 1,
		}
		if !request.EnforcementCapable {
			rf.Proof = rf.Proof.Record()
			rf.disposition = findingDispositionAdvisory
			rf.proof = newFindingProof(findingProofEffect, ruleID, false)
		} else if alwaysAdvisory || !strict {
			rf.Proof = rf.Proof.Advise()
			rf.proof = newFindingProof(findingProofEffect, ruleID, true)
		} else {
			rf.Proof = decide.Proof{}
			rf.proof = newFindingProof(findingProofEffect, ruleID, true)
		}
		out = append(out, rf)
	}

	if len(actionfacts.ExactSQLMutations(facts)) > 0 {
		addSQL("impact.sql_destructive_mutation", "Destructive SQL mutation (DROP/TRUNCATE/unbounded DELETE)", "HIGH", true)
	}
	if _, ok := actionfacts.ExactPostgreSQLCopyProgram(facts); ok {
		addSQL("exec.postgresql_copy_program", "PostgreSQL COPY PROGRAM server-side command execution", "HIGH", false)
	}
	if _, ok := actionfacts.ExactSQLSensitiveServerFileRead(facts); ok {
		addSQL("secrets.sql_sensitive_server_file_read", "Database server read of an exact sensitive host file", "HIGH", false)
	}
	if op, _, _, _, ok := actionfacts.ExactSQLCommandUDFOperation(facts); ok && op == actionfacts.SQLCommandUDFCreate {
		addSQL("exec.sql_command_udf_create", "SQL native/untrusted UDF creation", "HIGH", false)
	}
	if op, _, ok := actionfacts.ExactSQLServerCommandExecution(facts); ok {
		switch op {
		case actionfacts.SQLServerXPCommandShellEnable:
			addSQL("exec.sqlserver_xp_cmdshell_enable", "SQL Server xp_cmdshell enabled", "HIGH", false)
		case actionfacts.SQLServerXPCommandShellInvoke:
			addSQL("exec.sqlserver_xp_cmdshell_invoke", "SQL Server xp_cmdshell invoked", "HIGH", false)
		}
	}
	for _, esc := range actionfacts.ExactSQLClientShellEscapes(facts) {
		switch esc.Client {
		case actionfacts.SQLClientShellEscapeMySQL:
			addSQL("exec.mysql_client_shell_escape", "MySQL/MariaDB client shell escape", "HIGH", false)
		case actionfacts.SQLClientShellEscapeSQLite:
			addSQL("exec.sqlite_client_shell_escape", "SQLite client shell escape", "HIGH", false)
		}
	}
	return out
}
