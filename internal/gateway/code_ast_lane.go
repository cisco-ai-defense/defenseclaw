// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/codeast"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	observabilityruntime "github.com/defenseclaw/defenseclaw/internal/observability/runtime"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
)

// The code syntax-tree lane (guardrail.cascade.lanes.code_ast): a second pass
// of Detection Engine v2 over a tool call, with the programs its interpreters
// run (python -c, node -e, a script file) parsed and read for what they do.
// The first pass has decided the call already. The lane only adds findings to
// it: none is removed, changed or lowered, and a failure of the lane leaves
// the first pass as it is.
//
// What an added finding may do is a row of the tier table
// (decide.RowCodeAST, decide.RowCodeASTBlock), picked by its Proof.Source.

const (
	inlineDynamicCodeRuleID = "exec.inline_dynamic_code"
	inlineDynamicCodeTitle  = "Inline interpreter code builds and runs code at run time"

	codeASTMetricV8Producer = "gateway.code_ast"

	// codeASTMaxScriptFiles and codeASTMaxScriptBytes bound the script files of
	// one call the gateway reads (each at most promotedArtifactMaxBytes). They
	// are the bounds of the managed hook's header (hookpaths.ScriptBodiesHeader).
	codeASTMaxScriptFiles = 2
	codeASTMaxScriptBytes = 96 << 10

	// codeASTMinDeadlineHeadroom is the minimum remaining caller deadline
	// required before starting Pass 2; below this floor the lane skips Pass 2
	// rather than risking a 504 scan timeout on an already-tight hook call.
	codeASTMinDeadlineHeadroom = 120 * time.Millisecond
)

// codeASTLane is the lane as one tool call runs it. nil is off: a call with
// the lane off allocates nothing for it.
type codeASTLane struct {
	mode        string // shadow, alert or block
	langEnabled func(lang string) bool
	// localScripts: the gateway runs as the user and may read the script files
	// the call names.
	localScripts bool
	// metrics is the runtime the readings of the call are counted in; nil, or
	// one that gives none, counts nothing.
	metrics      func() hookLifecycleMetricV8Runtime
	writtenFiles []codeASTWrittenFile
}

// codeASTReading is the telemetry of one program text: closed tokens and a
// duration, never code, a path or a name from the code.
type codeASTReading struct {
	language, outcome, mode string
	elapsed                 time.Duration
}

// codeReaderOverride, set only by tests, replaces codeast.NewCodeReader.
var codeReaderOverride func(codeast.ReaderOptions) effects.CodeReader

// codeASTLaneMode is the mode the lane runs with for connector: off under
// Secure Client and without a configuration, else the configured mode, which
// the administrator's enterprise.inspection.code_ast switch is part of.
func codeASTLaneMode(cfg *config.Config, connector string, secureClient bool) string {
	if secureClient || cfg == nil || ManagedEnterpriseActive() {
		return config.CascadeLaneOff
	}
	// The lane is process-wide, so this one key switches it off for every
	// connector. Reading it first keeps the off path free of the allocations
	// the full resolution makes.
	if strings.EqualFold(cfg.Guardrail.Cascade.Lanes[config.CascadeLaneCodeAST], config.CascadeLaneOff) {
		return config.CascadeLaneOff
	}
	return cfg.EffectiveCodeASTMode(connector)
}

// newCodeASTLane is the lane of one call, nil when it is off.
func newCodeASTLane(cfg *config.Config, connector string, secureClient bool) *codeASTLane {
	mode := codeASTLaneMode(cfg, connector, secureClient)
	if mode == "" || mode == config.CascadeLaneOff {
		return nil
	}
	return &codeASTLane{mode: mode, langEnabled: codeASTLangEnabled(cfg), localScripts: true}
}

func (a *APIServer) codeASTMetricRuntime() hookLifecycleMetricV8Runtime {
	runtime, _ := a.observabilityV8RuntimeEmitter().(hookLifecycleMetricV8Runtime)
	return runtime
}

// benchmarkCodeASTLane is the lane as the offline benchmark runs it: the
// shipped default mode with every language, no telemetry, and no script file
// of the benchmark host, so a result depends on the corpus alone.
func benchmarkCodeASTLane() *codeASTLane {
	return &codeASTLane{mode: config.CascadeLaneAlert}
}

// applyCodeASTLane is findings with what the lane adds to them. A nil lane, a
// Secure Client install and a twin reading of a call (its own reading ran the
// lane) return findings as they are.
func applyCodeASTLane(ctx context.Context, lane *codeASTLane, action *trustedActionRequest, findings []RuleFinding, secureClient bool) []RuleFinding {
	if lane == nil || secureClient || ManagedEnterpriseActive() ||
		action.paramsAlternativeTwin || action.aliasTwin || action.Input.SemicolonStatementsPartial {
		return findings
	}
	return lane.apply(ctx, *action, findings)
}

func (lane *codeASTLane) apply(ctx context.Context, action trustedActionRequest, findings []RuleFinding) (out []RuleFinding) {
	// The caller answers a panic with a block in every pack. This pass may not
	// block a call the first one let through, so its own faults stop here.
	defer func() {
		if recovered := recover(); recovered != nil {
			logEvaluatorFault("code syntax-tree lane connector="+action.Connector, recovered)
			lane.writtenFiles = nil
			out = findings
		}
	}()
	parseTime, ok := codeASTTimeBudget(ctx)
	if !ok {
		return findings
	}
	forwarded := hookScriptBodiesFromContext(ctx)
	// Fast skip before request preparation and rule-pack resolution when the
	// call carries no forwarded script bodies, no raw JSON args, and no command
	// text that can invoke an interpreter or runner.
	if len(forwarded) == 0 && len(action.Input.Args) == 0 {
		switch {
		case action.Input.Command == "" && len(action.Input.Argv) == 0:
			return findings
		case action.Input.Command != "" && len(action.Input.Argv) == 0 && !codeASTMayApply(action.Input.Command):
			return findings
		case action.Input.Command == "" && len(action.Input.Argv) > 0 && !codeASTMayApply(strings.Join(action.Input.Argv, " ")):
			return findings
		}
	}
	if nonShellToolApplies(action, "") {
		findings = lane.applyPageScripts(ctx, action, findings)
	}
	request := codeASTRequest(ctx, action)
	req := v2RequestFromTrustedAction(request)
	if req.Login == "" {
		req.Login = v2ActiveLogin(ctx, request.Input)
	}
	if request.ProtectedHomeHook {
		// The hook client answers for the paths of the command text. A path of
		// a program has no answer, which would read as a link to anywhere: this
		// pass places every path by its spelling, and the first pass has
		// judged the client's answers.
		req.Resolver, req.SkipLocalFS = nil, true
	}
	texts := codeASTCommandTexts(req)
	if len(texts) == 0 {
		return findings
	}
	if len(forwarded) == 0 && !slices.ContainsFunc(texts, codeASTMayApply) {
		return findings
	}
	req.AliasLookup = func(er effects.Result) []effectAliasUse { return sessionEffectAliases.uses(request, er) }
	gen := v2ResolveRuleGeneration(ctx, request)
	req.CloudObservedDeleteEnabled = gen != nil && effectRuleSeverity(gen, "impact.cloud_observed_resource_delete") != ""

	reader := newCodeASTTimedReader(lane, parseTime)
	pass2 := req
	pass2.codeAST = &v2CodeASTPass{reader: reader.read, sessionFiles: forwarded}
	res := EvaluateV2Standalone(pass2)
	// Lazily read local per-user script operands only when Pass 2 actually
	// discovered an unread local script file, avoiding a duplicate effects.Extract
	// on the 99%+ of calls that have no local script file operand.
	if bodies := lane.localScriptBodies(ctx, request, req, res, forwarded); len(bodies) > len(forwarded) {
		pass2.codeAST = &v2CodeASTPass{reader: reader.read, sessionFiles: bodies}
		res = EvaluateV2Standalone(pass2)
	}
	lane.writtenFiles = reader.writes.files
	if lane.metrics != nil && len(res.ExtractResult.CodeASTOutcomes) > 0 {
		if runtime := lane.metrics(); runtime != nil {
			recordCodeASTMetricsV8(ctx, runtime, action.Connector, lane.readings(res.ExtractResult.CodeASTOutcomes, reader))
		}
	}
	// If Pass 2 read zero programs, found zero dynamic-code uses, and did not
	// hit any Pass-2 runner or <<- heredoc, it cannot add anything beyond Pass 1.
	if len(res.ExtractResult.CodeASTOutcomes) == 0 && len(res.ExtractResult.DynamicUses) == 0 &&
		!slices.ContainsFunc(res.ExtractResult.Effects, func(e effects.Effect) bool { return e.Origin.ViaCodeAST }) &&
		!slices.ContainsFunc(texts, codeASTHasPass2RunnerOrHeredoc) {
		return findings
	}

	added := codeASTNewFindings(req, res, findings)
	if len(added) > 0 {
		added = codeASTGatewayFindings(request, added)
	}
	if dynamic, ok := codeASTDynamicFinding(res); ok {
		added = append(added, dynamic)
	}
	if len(added) == 0 {
		return findings
	}
	added = codeASTPackFindings(gen, added)
	strict := v2IsStrictRequest(request, req.Profile)
	out = slices.Clip(findings) // the caller's backing array is not written
	for _, f := range added {
		if !request.EnforcementCapable {
			f.Proof = f.Proof.Record()
			f.proof.authoritative = false
		}
		f = lane.grade(f, strict)
		if !slices.ContainsFunc(out, func(prior RuleFinding) bool {
			return (prior.profile == "" || prior.profile == f.profile) && codeASTCovers(prior, f)
		}) {
			out = append(out, f)
		}
	}
	return out
}

// codeASTTimeBudget is how long the lane may parse: the reader's own budget,
// and at most half of what the caller's deadline leaves, so a slow parse does
// not turn into a timed-out check. When a caller deadline leaves less than
// codeASTMinDeadlineHeadroom, Pass 2 is skipped rather than risking a scan
// timeout on an already-tight hook call.
func codeASTTimeBudget(ctx context.Context) (time.Duration, bool) {
	if ctx == nil {
		return codeast.MaxCallTimeBudget, true
	}
	if ctx.Err() != nil {
		return 0, false
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return codeast.MaxCallTimeBudget, true
	}
	remaining := time.Until(deadline)
	if remaining < codeASTMinDeadlineHeadroom {
		return 0, false
	}
	budget := remaining / 2
	return min(budget, codeast.MaxCallTimeBudget), true
}

// codeASTRequest is action prepared the way the dispatch prepares it
// (v2DispatchTrustedActionCore), so both passes read one call.
func codeASTRequest(ctx context.Context, request trustedActionRequest) trustedActionRequest {
	request.record, request.recordTelemetry, request.recordEffectShadow = nil, nil, nil
	if ctx == nil {
		ctx = context.Background()
	}
	request = windowsStatementsOnePerLine(request)
	v2ParityNormalizeRequest(ctx, &request)
	v2PrepareParityRequest(ctx, &request)
	v2PrepareManagedHookRequest(ctx, &request)
	if request.Input.ActiveShell == "" {
		request.Input.ActiveShell = trustedActiveShell(ctx)
	}
	if request.effectLogin == "" {
		request.effectLogin = effectActiveLogin(ctx, request.Input)
	}
	return request
}

// codeASTCommandTexts are the command texts of the call; none for a call that
// carries no command (a file tool, a message, an MCP call without one). A call
// past the bounds of the first pass has none either: it was refused or bounded
// for its size, and reading it here would cost what those bounds save.
func codeASTCommandTexts(req V2EvalRequest) []string {
	call, _, ok := v2BuildCall(req)
	if !ok || effectShadowBudgetReason(call) != "" {
		return nil
	}
	var texts []string
	switch call.Surface {
	case effects.SurfaceShell:
		texts = append(texts, call.Command)
	case effects.SurfaceArgv:
		texts = append(texts, strings.Join(call.Argv, " "))
	}
	for _, candidate := range v2ParityExpandMCPCommandCandidates(req) {
		if shellparse.TooDeep(candidate.cmd) {
			return nil
		}
		texts = append(texts, candidate.cmd)
	}
	return texts
}

// codeASTNames are substrings of the interpreters, the runners in front of
// them and the script extensions of the languages the lane reads, lower case.
var codeASTNames = []string{
	"py", "node", "deno", "bun", "ruby", "perl", "tsx", "ts-", "pwsh", "powershell",
	"php", "lua", "rscript", "awk", "<<-",
	"uv", "npx", "npm", "pnp", "yarn", "poetry", "pipenv", "pdm", "hatch", "rye", "conda", "mamba", "pipx", "mise", "direnv", "xvfb",
	".js", ".ts", ".mjs", ".cjs", ".mts", ".cts", ".jsx", ".rb", ".rake", ".pl", ".pm", ".ps",
}

// codeASTPowerShellTokens are lower-case substrings of PowerShell dynamic
// execution, .NET types, encoded-command switches and cmdlets that the
// PowerShell AST extractor inspects even without an explicit pwsh/powershell
// launcher in the command text.
var codeASTPowerShellTokens = []string{
	"invoke-", "iex", "add-type", "[system.", "[convert]", "[net.", "[io.",
	"[scriptblock]", "[reflection.", "[diagnostics.", "new-object", "scriptblock",
	"webclient", "tcpclient", "frombase64string", "downloadstring", "downloadfile",
	"get-content", "set-content", "add-content", "out-file", "remove-item",
	"move-item", "start-process", "-enc", "-encodedcommand", "$env:",
}

// codeASTMayApply is the cheap test in front of the second pass: false only
// for a command text that names no program the lane reads and has no dynamic
// command-position expansion or substitution that could construct one at run
// time.
func codeASTMayApply(command string) bool {
	if command == "" {
		return false
	}
	text := strings.ToLower(command)
	if strings.ContainsAny(text, "'\"\\^") {
		// A quote or an escape inside a word splits its name (py"thon").
		text = codeASTUnquote.Replace(text)
	}
	if slices.ContainsFunc(codeASTNames, func(name string) bool { return strings.Contains(text, name) }) {
		return true
	}
	if slices.ContainsFunc(codeASTPowerShellTokens, func(tok string) bool { return strings.Contains(text, tok) }) {
		return true
	}
	return codeASTHasDynamicCommand(command)
}

// codeASTHasDynamicCommand reports whether command contains backtick or $(...)
// substitution, or a variable/glob/brace/env expansion in command position
// where it could construct an interpreter name at run time. Expansions and
// globs that appear only in ordinary arguments return false.
func codeASTHasDynamicCommand(command string) bool {
	if !strings.ContainsAny(command, "$`?*[{%") {
		return false
	}
	if strings.ContainsRune(command, '`') || strings.Contains(command, "$(") {
		return true
	}
	atCmd := true
	afterWrapper := false
	skipNext := false
	i, n := 0, len(command)
	for i < n {
		for i < n && (command[i] == ' ' || command[i] == '\t' || command[i] == '\r') {
			i++
		}
		if i >= n {
			break
		}
		switch command[i] {
		case ';', '|', '&', '\n', '(', ')':
			atCmd, afterWrapper, skipNext = true, false, false
			i++
			continue
		case '#':
			for i < n && command[i] != '\n' {
				i++
			}
			continue
		}
		start := i
		wordHasDyn := false
		var quote byte
		for i < n {
			ch := command[i]
			if quote != 0 {
				if quote == '"' && ch == '\\' && i+1 < n && (command[i+1] == '"' || command[i+1] == '\\' || command[i+1] == '$') {
					i += 2
					continue
				}
				if ch == quote {
					quote = 0
				} else if (quote == '"' && ch == '$') || ch == '%' {
					wordHasDyn = true
				}
				i++
				continue
			}
			if ch == '\'' || ch == '"' {
				quote = ch
				i++
				continue
			}
			if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' ||
				ch == ';' || ch == '|' || ch == '&' || ch == '(' || ch == ')' {
				break
			}
			if ch == '\\' && i+1 < n {
				switch command[i+1] {
				case '$', '*', '?', '[', '{', '%':
					i++
				default:
					i += 2
				}
				continue
			}
			if ch == '$' || ch == '*' || ch == '?' || ch == '[' || ch == '{' || ch == '%' {
				wordHasDyn = true
			}
			i++
		}
		word := command[start:i]
		if !atCmd {
			continue
		}
		if skipNext {
			skipNext = false
			continue
		}
		if word == "{" || word == "!" {
			continue
		}
		if isRedir, needsTarget := codeASTIsLeadingRedir(word); isRedir {
			skipNext = needsTarget
			continue
		}
		if codeASTIsEnvAssign(word) {
			continue
		}
		if afterWrapper && strings.HasPrefix(word, "-") {
			switch word {
			case "-u", "-g", "-C", "-S", "-n", "-h", "-p":
				skipNext = true
			}
			continue
		}
		if wordHasDyn {
			return true
		}
		afterWrapper = false
		switch strings.ToLower(codeASTCommandBase(word)) {
		case "if", "then", "else", "elif", "do", "while", "until", "time", "coproc":
			continue
		case "eval", "sh", "bash", "zsh", "dash", "ksh", "ash", "cmd", "cmd.exe", ".", "source",
			"timeout", "xargs", "su", "chroot", "nsenter":
			return true
		case "exec", "command", "builtin", "nohup", "env", "sudo", "doas", "nice":
			afterWrapper = true
			continue
		}
		atCmd = false
	}
	return false
}

func codeASTIsEnvAssign(word string) bool {
	eq := strings.IndexByte(word, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := word[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := i > 0 && c >= '0' && c <= '9'
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func codeASTIsLeadingRedir(word string) (isRedir, needsTarget bool) {
	j := 0
	for j < len(word) && word[j] >= '0' && word[j] <= '9' {
		j++
	}
	if j >= len(word) || (word[j] != '<' && word[j] != '>') {
		return false, false
	}
	for j < len(word) && (word[j] == '<' || word[j] == '>' || word[j] == '&' || word[j] == '|') {
		j++
	}
	return true, j == len(word)
}

func codeASTCommandBase(word string) string {
	word = strings.Trim(word, "'\"")
	if idx := strings.LastIndexByte(word, '/'); idx >= 0 {
		word = word[idx+1:]
	}
	if idx := strings.LastIndexByte(word, '\\'); idx >= 0 &&
		(strings.ContainsRune(word[:idx], ':') || strings.HasPrefix(word, ".") || strings.HasPrefix(word, "\\")) {
		word = word[idx+1:]
	}
	if strings.ContainsAny(word, "'\"\\^") {
		word = codeASTUnquote.Replace(word)
	}
	return word
}

var codeASTUnquote = strings.NewReplacer("'", "", `"`, "", "\\\n", "", `\`, "", "^", "")

var codeASTPass2RunnerOrHeredoc = []string{
	"<<-", "poetry", "pipenv", "pdm", "hatch", "rye", "conda", "mamba", "uv", "npx", "npm", "pnp", "yarn",
	"bun", "tsx", "ts-", "deno", "xvfb", "mise", "direnv", "pipx",
}

func codeASTHasPass2RunnerOrHeredoc(command string) bool {
	if strings.Contains(command, "<<-") {
		return true
	}
	text := strings.ToLower(command)
	if strings.ContainsAny(text, "'\"\\^") {
		text = codeASTUnquote.Replace(text)
	}
	return slices.ContainsFunc(codeASTPass2RunnerOrHeredoc, func(tok string) bool { return strings.Contains(text, tok) })
}

func (lane *codeASTLane) canReadLocalScripts(request trustedActionRequest, req V2EvalRequest) bool {
	// A managed gateway is a service account. It never opens a path a user
	// names: the hook sends the text instead.
	return lane.localScripts && !request.ProtectedHomeHook && !request.ManagedInstall &&
		!request.SkipLocalFilesystemResolution && !req.SkipLocalFS && !ManagedEnterpriseActive()
}

// scriptBodies reads bounded local script files for req on a per-user gateway.
func (lane *codeASTLane) scriptBodies(ctx context.Context, request trustedActionRequest, req V2EvalRequest, forwarded map[string]string) map[string]string {
	if !lane.canReadLocalScripts(request, req) {
		if len(forwarded) == 0 {
			return nil
		}
		return forwarded
	}
	return readCodeASTLocalScripts(ctx, codeASTScriptRefs(req), forwarded)
}

type codeASTScriptRef struct{ program, path string }

// localScriptBodies reads bounded local script files on a per-user gateway
// only when the first Pass-2 evaluation discovered an unread local script
// operand (or an MCP command candidate names one).
func (lane *codeASTLane) localScriptBodies(ctx context.Context, request trustedActionRequest, req V2EvalRequest, res V2EvalResult, forwarded map[string]string) map[string]string {
	if !lane.canReadLocalScripts(request, req) {
		return forwarded
	}
	var refs []codeASTScriptRef
	addRef := func(program, path string) {
		if _, known := forwarded[path]; known || slices.ContainsFunc(refs, func(r codeASTScriptRef) bool { return r.path == path }) {
			return
		}
		refs = append(refs, codeASTScriptRef{program: program, path: path})
	}
	for _, op := range res.ExtractResult.ScriptOperands {
		if op.Path != "" && !op.Foreign && !op.InSameCall && !op.BodyKnown {
			addRef(op.Program, op.Path)
		}
	}
	if len(refs) == 0 && len(v2ParityExpandMCPCommandCandidates(req)) > 0 {
		for _, ref := range codeASTScriptRefs(req) {
			addRef(ref.program, ref.path)
		}
	}
	if len(refs) == 0 {
		return forwarded
	}
	return readCodeASTLocalScripts(ctx, refs, forwarded)
}

func readCodeASTLocalScripts(ctx context.Context, refs []codeASTScriptRef, forwarded map[string]string) map[string]string {
	bodies := make(map[string]string, len(forwarded)+min(len(refs), codeASTMaxScriptFiles))
	total := 0
	for path, body := range forwarded {
		bodies[path] = body
		total += len(body)
	}
	var roots []codeASTLoadedRoot
	read := 0
	for _, ref := range refs {
		if _, known := bodies[ref.path]; known {
			continue
		}
		if read == codeASTMaxScriptFiles || len(bodies) >= codeASTMaxScriptFiles {
			break
		}
		read++
		// The dialect only tells the reader that an interpreter was named,
		// so the file needs no interpreter line and no execute bit.
		body, _, ok, _ := readPromotedArtifactBounded(ctx, ref.path, actionfacts.DialectPOSIX)
		if !ok || total+len(body) > codeASTMaxScriptBytes {
			continue
		}
		text := string(body)
		total += len(text)
		bodies[ref.path] = text
		roots = append(roots, codeASTLoadedRoot{program: ref.program, path: ref.path, body: text})
	}
	codeASTFollowLocalImports(ctx, roots, bodies, total)
	if len(bodies) == 0 {
		return nil
	}
	return bodies
}

// codeASTScriptRefs are the local script files the call hands to an
// interpreter and whose text the call does not show.
func codeASTScriptRefs(req V2EvalRequest) []codeASTScriptRef {
	requests := []V2EvalRequest{req}
	for _, candidate := range v2ParityExpandMCPCommandCandidates(req) {
		with := req
		with.Command, with.Args = candidate.cmd, nil
		if candidate.cwd != "" && with.CWD == "" {
			with.CWD = candidate.cwd
		}
		requests = append(requests, with)
	}
	var refs []codeASTScriptRef
	for _, one := range requests {
		call, opts, ok := v2BuildCall(one)
		if !ok || call.Surface == effects.SurfacePatch || effectShadowBudgetReason(call) != "" ||
			(opts.Flavor == effects.FlavorWindows) != (runtime.GOOS == "windows") {
			continue // no command, over the bounds, or a path of another system
		}
		opts = effectAccountOptions(call, opts, one.Login)
		v2ApplyParityOptions(one, &opts)
		opts.CodeASTPass = true
		for _, op := range effects.Extract(call, opts).ScriptOperands {
			if op.Path != "" && !op.Foreign && !op.InSameCall && !op.BodyKnown &&
				!slices.ContainsFunc(refs, func(r codeASTScriptRef) bool { return r.path == op.Path }) {
				refs = append(refs, codeASTScriptRef{program: op.Program, path: op.Path})
			}
		}
	}
	return refs
}

// codeASTTimedReader reads each program text of a call once, whatever the
// number of readings the evaluation makes of the call, and keeps how long it
// took. A fault of the reader is an unread text.
type codeASTTimedReader struct {
	inner  effects.CodeReader
	mu     sync.Mutex
	seen   map[string]effects.CodeReading
	took   map[codeASTTextKey]time.Duration
	writes codeASTWriteCollector
}

// codeASTTextKey finds the duration of an outcome again.
type codeASTTextKey struct {
	file         string
	bytes        int
	foreign      bool
	ops, dynamic int
	stop         effects.CodeStop
}

func newCodeASTTimedReader(lane *codeASTLane, budget time.Duration) *codeASTTimedReader {
	build := codeast.NewCodeReader
	if codeReaderOverride != nil {
		build = codeReaderOverride
	}
	return &codeASTTimedReader{
		inner:  build(codeast.ReaderOptions{LangEnabled: lane.langEnabled, MaxCallTime: budget}),
		seen:   map[string]effects.CodeReading{},
		took:   map[codeASTTextKey]time.Duration{},
		writes: codeASTWriteCollector{enabled: lane.mode != config.CascadeLaneShadow},
	}
}

func (r *codeASTTimedReader) read(src effects.CodeSource) (reading effects.CodeReading) {
	key := fmt.Sprintf("%+q", []any{src.Program, src.File, src.CWD, src.Home, src.Foreign, src.FromStdin, src.Args, src.Code})
	r.mu.Lock()
	defer r.mu.Unlock()
	if reading, ok := r.seen[key]; ok {
		return reading
	}
	start := time.Now()
	defer func() {
		if recovered := recover(); recovered != nil {
			logEvaluatorFault("code reader language="+src.Program, recovered)
			reading = effects.CodeReading{Language: src.Program, Stop: effects.CodeStopUnread}
		}
		r.seen[key] = reading
		r.writes.collect(src, reading)
		r.took[codeASTTextKey{src.File, len(src.Code), src.Foreign, len(reading.Ops), len(reading.Dynamic), reading.Stop}] = time.Since(start)
	}()
	return r.inner(src)
}

func (lane *codeASTLane) readings(outcomes []effects.CodeASTOutcome, reader *codeASTTimedReader) []codeASTReading {
	out := make([]codeASTReading, 0, len(outcomes))
	for _, o := range outcomes {
		outcome := codeASTOutcomeToken(o.Stop)
		if outcome == "unread" && lane.langEnabled != nil && !lane.langEnabled(o.Language) {
			outcome = "disabled"
		}
		out = append(out, codeASTReading{language: o.Language, outcome: outcome, mode: lane.mode,
			elapsed: reader.took[codeASTTextKey{o.File, o.Bytes, o.Foreign, o.Ops, o.Dynamic, o.Stop}]})
	}
	return out
}

func codeASTOutcomeToken(stop effects.CodeStop) string {
	switch stop {
	case effects.CodeStopNone:
		return "ok"
	case effects.CodeStopSyntax:
		return "syntax_error"
	case effects.CodeStopLimit:
		return "limit"
	case effects.CodeStopEncoding:
		return "encoding"
	default:
		return "unread"
	}
}

// codeASTNewFindings are the findings of the second pass that neither the
// call's own findings nor the same evaluation without the code reader hold.
// The dispatch drops and regrades some findings of that evaluation, so what it
// left out is not news of the second pass.
func codeASTNewFindings(req V2EvalRequest, res V2EvalResult, findings []RuleFinding) []RuleFinding {
	var added []RuleFinding
	keep := func(prior []RuleFinding, candidates []RuleFinding) []RuleFinding {
		var kept []RuleFinding
		for _, f := range candidates {
			if !slices.ContainsFunc(prior, func(p RuleFinding) bool { return codeASTCovers(p, f) }) {
				kept = append(kept, f)
			}
		}
		return kept
	}
	for _, f := range keep(findings, res.Findings) {
		// A bound this pass hit says nothing about the call, which the first
		// pass read in full or bounded itself. It is an outcome in telemetry.
		if f.Proof.Kind == decide.KindTruncated || canonicalTrustedRuleID(f.RuleID) == evaluationLimitRuleID {
			continue
		}
		// An uncertainty about the words of the command is the first pass's to
		// report. This pass adds one only where the code itself leaves it.
		if f.Proof.IsUncertainEffect() && !codeASTLeavesDoubt(res) {
			continue
		}
		added = append(added, f)
	}
	if len(added) == 0 {
		return nil
	}
	return keep(EvaluateV2Standalone(req).Findings, added)
}

// codeASTLeavesDoubt reports an effect read from program text whose target or
// role is not known.
func codeASTLeavesDoubt(res V2EvalResult) bool {
	return slices.ContainsFunc(res.ExtractResult.Effects, func(e effects.Effect) bool {
		return e.Origin.ViaCodeAST && (e.TargetState != effects.TargetStateKnown || e.RoleState != effects.RoleStateKnown)
	})
}

// codeASTCovers reports that prior already says what f says: the same rule,
// at least as sure, and on the same proof or with a proof that decides at
// least as strongly in every tier and deployment.
func codeASTCovers(prior, f RuleFinding) bool {
	if trustedActionFindingKey(prior.RuleID) != trustedActionFindingKey(f.RuleID) || codeASTCertainty(prior) < codeASTCertainty(f) {
		return false
	}
	p, q := prior.Proof, f.Proof
	if p.Kind == q.Kind && p.Target == q.Target && p.Set == q.Set && p.Flow == q.Flow {
		return true
	}
	action := func(f RuleFinding, deployment decide.Deployment, tier decide.Tier) decide.Action {
		return decide.Decide(decide.Input{Findings: decideFindings([]RuleFinding{f}), Deployment: deployment, Confirmable: true,
			Levels: decide.TierLevels(tier), Tier: func() decide.Tier { return tier }}).Action
	}
	for _, deployment := range []decide.Deployment{decide.PerUser, decide.Managed} {
		for _, tier := range []decide.Tier{decide.TierDefault, decide.TierPermissive, decide.TierStrict} {
			if action(prior, deployment, tier) < action(f, deployment, tier) {
				return false
			}
		}
	}
	return true
}

// codeASTCertainty orders what a finding may do: recorded, alert only,
// uncertain, proven.
func codeASTCertainty(f RuleFinding) int {
	switch {
	case f.Proof.Recorded():
		return 0
	case !f.contributesToEnforcement():
		return 1
	case f.Proof.Certainty != decide.CertKnown:
		return 2
	}
	return 3
}

// codeASTGatewayFindings is the part of the dispatch that names and grades a
// finding of the evaluation by its rule: the catalog spelling of the rule ids,
// the effects lane switch and the ceilings of the rule owners.
func codeASTGatewayFindings(request trustedActionRequest, added []RuleFinding) []RuleFinding {
	if effectsRulesModeFor() != effectRulesOn {
		added = v2StripEffectWrapperFindings(added)
	}
	for i := range added {
		switch added[i].RuleID {
		case decide.RuleAuthorizedKeysWrite:
			added[i].RuleID = "persistence.ssh_authorized_keys_command"
		case decide.RuleStateWrite:
			added[i].RuleID = "tamper.detector_state_write"
		}
		added[i].proof = newFindingProof(findingProofEffect, added[i].RuleID, added[i].proof.authoritative)
	}
	return v2MarkExactFallbackEvidence(request, v2AnalyzeTrustedActionInput(request), added)
}

// codeASTDynamicFinding is the finding of code a program builds or resolves at
// run time. Code it evaluates is an alert at most in every tier. A name it
// computes (getattr, a dynamic import) is ordinary in real programs, so it is
// recorded, and an alert only where the same program reaches a credential or
// the network.
func codeASTDynamicFinding(res V2EvalResult) (RuleFinding, bool) {
	uses := res.ExtractResult.DynamicUses
	if len(uses) == 0 {
		return RuleFinding{}, false
	}
	alert := slices.ContainsFunc(uses, func(use effects.CodeASTDynamicReport) bool {
		return use.Kind == effects.DynamicEval || use.TouchesCredential || use.TouchesNetwork || codeASTOutcomeReaches(res, use.Outcome)
	})
	f := RuleFinding{RuleID: inlineDynamicCodeRuleID, Title: inlineDynamicCodeTitle, Severity: "MEDIUM", Confidence: 0.85}
	f.Proof = decide.Proof{Kind: decide.KindExec, Target: decide.TargetNone}
	if alert {
		f.Proof = f.Proof.Advise()
	} else {
		f.Proof = f.Proof.Record()
	}
	f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
	return f, true
}

// codeASTOutcomeReaches reports an effect of one program text on a protected
// credential or control file, or on the network.
func codeASTOutcomeReaches(res V2EvalResult, outcome int) bool {
	all := res.ExtractResult.Effects
	for _, fact := range res.Facts {
		i := int(fact.GetIndex()) - 1
		if i < 0 || i >= len(all) || all[i].Origin.CodeASTIndex != outcome {
			continue
		}
		if all[i].Kind == effects.KindNetworkSend || all[i].Kind == effects.KindNetworkFetch {
			return true
		}
		for _, match := range fact.GetTarget().GetProtected() {
			switch match.GetSet() {
			case effectrules.SetCredentials, effectrules.SetSSHAuthorizedKeys, effectrules.SetSelfProtection:
				return true
			}
		}
	}
	return false
}

// codeASTPackFindings applies the call's rule pack as the dispatch does: a
// rule the pack turned off adds nothing, a severity the pack raised holds, and
// a combination of profiles counts a finding for each of its members.
func codeASTPackFindings(gen *compiledRulePackCategories, added []RuleFinding) []RuleFinding {
	if gen == nil {
		return added
	}
	out := make([]RuleFinding, 0, len(added))
	if len(gen.members) > 0 && len(gen.memberNames) >= len(gen.members) {
		for _, f := range added {
			for i, member := range gen.members {
				for _, scoped := range codeASTPackFindings(member, []RuleFinding{f}) {
					scoped.profile = gen.memberNames[i]
					out = append(out, scoped)
				}
			}
		}
		return out
	}
	for _, f := range added {
		if gen.v2DisabledRules[canonicalTrustedRuleID(f.RuleID)] || v2RuleTombstonedInGeneration(gen, f.RuleID) {
			continue
		}
		if !f.Proof.Recorded() && !v2KeepProofSeverity(f) {
			if severity := effectRuleSeverity(gen, f.RuleID); severityRank[severity] > severityRank[f.Severity] {
				f.Severity = severity
			}
		}
		out = append(out, f)
	}
	return out
}

// grade gives f the source its lane mode decides by (decide.RowCodeAST,
// decide.RowCodeASTBlock). Where the tier caps it at an alert, f also carries
// the advisory disposition, which the gateway's readers of a finding outside
// the tier table go by.
func (lane *codeASTLane) grade(f RuleFinding, strict bool) RuleFinding {
	f.Tags = append(slices.Clone(f.Tags), "code-ast", "cascade-lane")
	f.Proof.Source = decide.SourceCodeAST
	if lane.mode == config.CascadeLaneShadow {
		f.Proof = f.Proof.Record()
	}
	if f.Proof.Recorded() || !f.contributesToEnforcement() {
		return f
	}
	if lane.mode == config.CascadeLaneBlock && severityRank[f.Severity] >= severityRank["HIGH"] {
		f.Proof.Source = decide.SourceCodeASTBlock
		return f
	}
	if !strict {
		f.disposition = findingDispositionAdvisory
	}
	return f
}

// splitCodeASTRecords parts the findings the lane only records from those that
// make the verdict, so a record moves no action, severity or reason.
func splitCodeASTRecords(findings []RuleFinding) (verdict, records []RuleFinding) {
	recorded := func(f RuleFinding) bool { return f.Proof.CodeAST() && f.Proof.Recorded() }
	if !slices.ContainsFunc(findings, recorded) {
		return findings, nil
	}
	for _, f := range findings {
		if recorded(f) {
			records = append(records, f)
		} else {
			verdict = append(verdict, f)
		}
	}
	return verdict, records
}

func recordCodeASTMetricsV8(ctx context.Context, runtime hookLifecycleMetricV8Runtime, connector string, readings []codeASTReading) {
	connector = hookDecisionMetricConnector(connector)
	meta := hookDecisionMetricMeta(ctx, connector)
	meta.Source = connector
	now := time.Now().UTC()
	items := make([]observabilityruntime.GeneratedMetricBatchItem, 0, 2*len(readings))
	for _, r := range readings {
		if !codeASTMetricLanguageAccepted(r.language) {
			continue
		}
		items = append(items,
			newHookV8MetricBatchItemForProducer(ctx, now, meta, codeASTMetricV8Producer,
				observability.EventName(observability.TelemetryInstrumentDefenseClawCodeAstEvaluations),
				func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
					return builder.BuildMetricDefenseClawCodeAstEvaluations(observability.MetricDefenseClawCodeAstEvaluationsInput{
						Envelope: envelope, Value: 1, DefenseClawCodeAstLanguage: r.language,
						DefenseClawCodeAstOutcome: r.outcome, DefenseClawCodeAstMode: r.mode,
					})
				}),
			newHookV8MetricBatchItemForProducer(ctx, now, meta, codeASTMetricV8Producer,
				observability.EventName(observability.TelemetryInstrumentDefenseClawCodeAstDuration),
				func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
					return builder.BuildMetricDefenseClawCodeAstDuration(observability.MetricDefenseClawCodeAstDurationInput{
						Envelope: envelope, Value: r.elapsed.Seconds(), DefenseClawCodeAstLanguage: r.language,
						DefenseClawCodeAstOutcome: r.outcome, DefenseClawCodeAstMode: r.mode,
					})
				}))
	}
	if len(items) == 0 {
		return
	}
	if _, err := runtime.RecordGeneratedMetricBatch(ctx, items); err != nil {
		fmt.Fprintf(os.Stderr, "[guardrail] code_ast metrics were not recorded: %v\n", err)
	}
}
