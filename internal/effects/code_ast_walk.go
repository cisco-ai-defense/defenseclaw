// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effects

import (
	"slices"
	"strings"
)

// The second pass: the walker finds the program text each interpreter of the
// call runs, hands it to Options.CodeReader and lowers the operations the
// reader proves. Nothing here runs when Options.codeASTOn is false.

const (
	// maxCodeBody is the largest program text handed to the reader, and
	// maxCodeCall the most text one call may hand to it in all.
	maxCodeBody = 64 << 10
	maxCodeCall = 256 << 10
	// maxCodeRecords bounds each second-pass list of a Result.
	maxCodeRecords = 128
)

// codeASTState is the second-pass state of a walker; nil in the first pass and
// in the hooks.
type codeASTState struct {
	used *int // program bytes handed to the reader in this call (shared by its walkers)
	// reading is the 1-based outcome whose operations are being lowered.
	reading int
	// foreignFS counts the enclosing wrappers that give the child another file
	// system (chroot, nsenter, wsl, ssh), container the enclosing container
	// exec bodies.
	// own is the part of foreignFS the command being walked added itself.
	foreignFS, container, own int
}

func (s *codeASTState) foreign(w *walker) bool {
	return s.foreignFS > 0 || s.container > 0 || w.remote > 0
}

// tag marks an effect the second pass is emitting: where it came from, and that
// its path is not one of this host.
func (s *codeASTState) tag(w *walker, e *Effect) {
	if s.reading > 0 {
		e.Origin.ViaCodeAST, e.Origin.CodeASTIndex = true, s.reading
	}
	if w.remote > 0 || s.container == 0 && (s.reading == 0 || s.foreignFS == 0) {
		return // remoteTarget has placed an ssh body already
	}
	e.addReason(ReasonForeignContext, ScopeTarget)
	t := &e.Target
	if t.Type != TargetPath {
		return
	}
	if t.Spelling == "" {
		t.Spelling = t.Path
	}
	t.Type, t.Path, t.Physical, t.Lexical = TargetRemote, "", "", ""
}

// foreignFSWrapper reports wrappers that start the child on another file
// system. chroot / is not one: the child sees this host's own files.
func foreignFSWrapper(wrappers []string, spec *childSpec) bool {
	for _, n := range wrappers {
		r, ok := wrapperTable()[n]
		if !ok || r.kind != wrapForeign {
			continue
		}
		if n == "chroot" && spec.chdirSet && len(spec.chdirs) > 0 && spec.chdirs[0] == "/" {
			continue
		}
		return true
	}
	return false
}

// codeASTCommand finds the program one command runs and reads it. It returns
// the range of effects it added: the command's own unaccounted words do not
// weaken them, because they were proved from the program text.
func (w *walker) codeASTCommand(c *Cmd, known bool, inner []Word, dialect Dialect, depth int, cond bool, origin Origin) (span [2]int) {
	start := len(w.res.Effects)
	savedSpec, savedPrim := w.spec, w.lastPrim
	defer func() {
		w.spec, w.lastPrim = savedSpec, savedPrim
		span = [2]int{start, len(w.res.Effects)}
	}()
	program, args := origin.Program, inner[1:]
	var cc codeCall
	if family := codeFamily(program); family == "powershell" {
		cc = powerShellCall(inner[0].Value, args)
	} else {
		var ok bool
		if cc, ok = codeCallFor(program, args); !ok {
			if !known {
				w.containerExec(c, program, args, dialect, depth, cond, origin)
				w.directScript(c, inner, dialect, depth, cond, origin)
			}
			return span
		}
	}
	if cc.chdir != nil {
		saved := w.cwdNow()
		defer w.setCWDState(saved)
		if cc.chdir.Static {
			w.setCWDState(w.placeCDTarget(cc.chdir.Value, saved))
		} else {
			w.setCWDDynamic()
		}
	}
	src := CodeSource{Program: cc.lang, Args: cc.args}
	switch cc.kind {
	case codeInline:
		text, ok := codeText(cc.code)
		if !ok {
			w.codeUnread(src)
			return span
		}
		src.Code = text
		w.readCode(src, depth, cond, origin, true)
	case codeStdin:
		if file, ok := stdinFile(c); ok {
			src.FromStdin = true
			w.readScript(c, src, w.resolveWord(file), depth, cond, origin)
			return span
		}
		text, tcond, ok := w.codeStdinText(c, dialect)
		if !ok {
			if hasStdinSource(c) {
				w.codeUnread(src)
			}
			return span
		}
		src.Code, src.FromStdin = text, true
		w.readCode(src, depth, cond || tcond, origin, true)
	case codeScript:
		w.readScript(c, src, cc.file, depth, cond, origin)
	}
	return span
}

// codeText is the fixed value of a word that holds program text.
func codeText(wd Word) (string, bool) {
	if wd.Static {
		return wd.Value, true
	}
	return wd.CodeText, wd.CodeText != ""
}

// stdinFile is the file a `<` redirect feeds the command, when that is what
// its standard input is.
func stdinFile(c *Cmd) (Word, bool) {
	var file Word
	found := false
	for _, r := range c.Redirs {
		if stdinRedirect(r) {
			file, found = r.Target, r.Op == RedirRead && r.Target.ProcSub == nil
		}
	}
	return file, found
}

// codeStdinText is stdinText, and for PowerShell and cmd also the literal the
// pipe carries (a string expression or an echo ahead of the interpreter).
func (w *walker) codeStdinText(c *Cmd, dialect Dialect) (string, bool, bool) {
	if text, cond, ok := w.stdinText(c); ok {
		return text, cond, true
	}
	if dialect == DialectPOSIX || !c.PipeIn || slices.ContainsFunc(c.Redirs, stdinRedirect) {
		return "", false, false
	}
	if text, ok := codeText(c.PipeText); ok {
		return text, false, true
	}
	if lit := w.stageIn.literal; lit != "" && len(lit) < maxDataText {
		return lit, false, true
	}
	return "", false, false
}

// readScript records a script file operand and reads its text when an earlier
// statement of the call, or of the session, wrote it.
func (w *walker) readScript(c *Cmd, src CodeSource, file Word, depth int, cond bool, origin Origin) {
	if file.ProcSub != nil {
		if text, ok := staticOutput(file.ProcSub); ok {
			src.Code = text
			w.readCode(src, depth, cond, origin, true)
		} else {
			w.codeUnread(src)
		}
		return
	}
	if file.Static && isStdinPath(file.Value) {
		if text, tcond, ok := w.stdinText(c); ok {
			src.Code, src.FromStdin = text, true
			w.readCode(src, depth, cond || tcond, origin, true)
		} else {
			w.codeUnread(src)
		}
		return
	}
	if file.Static && (strings.Contains(file.Value, "://") || strings.HasPrefix(file.Value, "npm:") || strings.HasPrefix(file.Value, "jsr:")) {
		// deno run URL: the program is downloaded and run.
		if strings.Contains(file.Value, "://") {
			e := Effect{Kind: KindNetworkFetch, Cond: cond, RoleState: RoleStateKnown, TargetState: TargetStateKnown,
				Target: Target{Type: TargetURL, Flavor: w.o.flavor(), Link: LinkNotChecked, Spelling: cap4k(file.Value)}, Origin: origin}
			w.fillURL(&e, operand{value: file.Value, static: true})
			w.emit(e)
		} else {
			eco, spec, _ := strings.Cut(file.Value, ":")
			e := w.codeFetchEffect(codeFetch{ecosystem: eco, pkg: literalWord(spec)}, origin)
			if eco == "jsr" {
				e.Target.Host = "jsr.io"
			}
			w.emit(e)
		}
		w.codeUnread(src)
		return
	}
	op := ScriptOperand{Program: src.Program, Foreign: w.code.foreign(w), Cond: cond, RawSpelling: cap4k(file.Value)}
	if !file.Static || file.Glob {
		if raw := rawSpelling(rawWordsFor([]Word{file}, c.Words)[0]); raw != "" {
			op.RawSpelling = cap4k(raw)
		}
		w.addScriptOperand(op)
		w.codeUnread(src)
		return
	}
	var body fileBody
	if !op.Foreign {
		if abs, ok, _ := placePath(file.Value, w.opts()); ok {
			op.Path = abs
			key := w.bodyKey(abs)
			_, kept := w.fileText[key]
			_, wrote := w.writeByKey[key]
			op.InSameCall = kept || wrote
			if kept || !wrote {
				// A text this call replaced with one it does not show is not
				// what the session saw earlier.
				body, op.BodyKnown = w.codeScriptBody(file.Value)
			}
		}
	}
	w.addScriptOperand(op)
	src.File = op.Path
	if !op.BodyKnown {
		w.codeUnread(src)
		return
	}
	src.Code = body.text
	w.readCode(src, depth, cond || body.cond, origin, true)
	if !op.Foreign && depth == 0 && w.code.reading == 0 && w.o.CodeReader != nil && op.Path != "" {
		w.readImportedScript(src, op.Path, body, depth, cond, origin)
	}
}

// readImportedScript performs one bounded 1-hop relative-import lookup for a
// depth-0 script with a known body. It loads at most one imported sibling file
// at depth+1 via readCode and never recurses to depth 2.
func (w *walker) readImportedScript(rootSrc CodeSource, scriptPath string, rootBody fileBody, depth int, cond bool, origin Origin) {
	for _, cand := range ExtractRelativeImports(rootSrc.Program, scriptPath, rootBody.text) {
		abs, ok, _ := placePath(cand, w.opts())
		if !ok || abs == "" || abs == scriptPath {
			continue
		}
		key := w.bodyKey(abs)
		_, kept := w.fileText[key]
		_, wrote := w.writeByKey[key]
		if !kept && wrote {
			continue
		}
		impBody, known := w.codeScriptBody(abs)
		if !known {
			continue
		}
		impSrc := CodeSource{
			Program: scriptLanguage(rootSrc.Program, abs),
			File:    abs,
			Code:    impBody.text,
			Args:    rootSrc.Args,
		}
		w.readCode(impSrc, depth+1, cond || rootBody.cond || impBody.cond, origin, true)
		return
	}
}

func (w *walker) addScriptOperand(op ScriptOperand) {
	if len(w.res.ScriptOperands) < maxCodeRecords && !slices.Contains(w.res.ScriptOperands, op) {
		w.res.ScriptOperands = append(w.res.ScriptOperands, op)
	}
}

// codeScriptBody is scriptBody with case-folded lookup in Options.SessionFiles
// on Windows and case-insensitive file systems, so a mixed-case caller path
// matches a placed script operand.
func (w *walker) codeScriptBody(spelling string) (fileBody, bool) {
	if b, ok := w.scriptBody(spelling); ok {
		return b, true
	}
	if len(w.o.SessionFiles) == 0 || (w.o.flavor() != FlavorWindows && !w.o.CaseInsensitive) {
		return fileBody{}, false
	}
	abs, ok, _ := placePath(spelling, w.opts())
	if !ok {
		return fileBody{}, false
	}
	key := w.bodyKey(abs)
	if key == "" {
		return fileBody{}, false
	}
	if t, ok := w.o.SessionFiles[key]; ok {
		return fileBody{text: t}, true
	}
	matched, text := "", ""
	for k, t := range w.o.SessionFiles {
		if w.bodyKey(k) == key && (matched == "" || k < matched) {
			matched, text = k, t
		}
	}
	if matched != "" {
		return fileBody{text: text}, true
	}
	return fileBody{}, false
}

// directScript reads a program word that is itself a script (./tool.py): its
// interpreter line, or its extension, names the language.
func (w *walker) directScript(c *Cmd, inner []Word, dialect Dialect, depth int, cond bool, origin Origin) {
	prog := inner[0].Value
	if !strings.Contains(prog, "/") && (dialect == DialectPOSIX || !strings.Contains(prog, `\`)) {
		return
	}
	lang := extensionLanguage(prog)
	if b, ok := w.codeScriptBody(prog); ok && !w.code.foreign(w) {
		if named, known := shebangLanguage(b.text); known {
			lang = scriptLanguage(named, prog)
		}
	}
	if lang == "" {
		return
	}
	w.readScript(c, CodeSource{Program: lang, Args: inner[1:]}, inner[0], depth, cond, origin)
}

// containerExec walks the command docker exec and kubectl exec start: it runs
// on the container's file system, with none of this shell's environment.
func (w *walker) containerExec(c *Cmd, program string, args []Word, dialect Dialect, depth int, cond bool, origin Origin) {
	child := containerChild(program, args)
	if len(child) == 0 {
		return
	}
	if depth+1 > maxNestedDepth {
		w.res.addUnknown(ReasonNestingLimit)
		return
	}
	cmd := &Cmd{Words: child, Cond: cond}
	if text, tcond, ok := w.codeStdinText(c, dialect); ok {
		cmd.Redirs = []Redir{{FD: 0, Op: RedirHeredoc, Body: text}}
		cmd.Cond = cond || tcond
	} else if hasStdinSource(c) {
		cmd.Redirs = []Redir{{FD: 0, Op: RedirHeredoc, BodyExpands: true}}
	}
	defer w.restoreScope(w.saveScope())
	w.env, w.exported, w.varsOwned, w.curHome = map[string]string{}, map[string]bool{}, true, ""
	w.setCWDDynamic()
	w.code.container++
	defer func() { w.code.container-- }()
	w.walkScript(&Script{Dialect: DialectPOSIX, Stmts: []*Stmt{{Cmds: []*Cmd{cmd}, Cond: cmd.Cond}}}, depth+1)
}

func containerChild(program string, args []Word) []Word {
	global, valued := "", "-e --env --env-file -u --user -w --workdir --detach-keys --index"
	kube := false
	switch program {
	case "docker", "podman", "nerdctl":
		global = "-H --host -c --context --config -l --log-level --tlscacert --tlscert --tlskey -n --namespace -f --file -p --project-name --profile --project-directory --connection --url"
	case "docker-compose", "podman-compose":
		global = "-f --file -p --project-name --profile --project-directory"
	case "kubectl", "oc":
		kube = true
		global = "-n --namespace --context --cluster --user --kubeconfig -s --server --token --as --as-group --request-timeout"
		valued = global + " -c --container -f --filename --pod-running-timeout"
	default:
		return nil
	}
	i, inExec := 0, false
	for i < len(args) {
		if !args[i].Static {
			break
		}
		v := args[i].Value
		if strings.HasPrefix(v, "-") && v != "--" {
			list := global
			if inExec {
				list = valued
			}
			i++
			if listHas(list, v) {
				i++
			}
			continue
		}
		if inExec {
			break
		}
		i++
		if v == "exec" {
			inExec = true
		} else if v != "compose" && v != "container" {
			return nil
		}
	}
	if !inExec || i >= len(args) {
		return nil
	}
	rest := args[i:]
	if kube {
		for j, a := range rest {
			if a.Static && a.Value == "--" {
				return rest[j+1:]
			}
		}
	}
	return dropDashes(rest[1:])
}

// codeUnread records a program the call runs and the walker cannot show.
func (w *walker) codeUnread(src CodeSource) {
	if w.o.CodeReader != nil {
		w.addCodeOutcome(CodeASTOutcome{Language: src.Program, File: src.File, Foreign: w.code.foreign(w), Stop: CodeStopUnread})
	}
}

// addCodeOutcome returns the 1-based position of the outcome, 0 at the cap.
func (w *walker) addCodeOutcome(o CodeASTOutcome) int {
	if len(w.res.CodeASTOutcomes) >= maxCodeRecords {
		w.res.addUnknown(ReasonLimit)
		return 0
	}
	w.res.CodeASTOutcomes = append(w.res.CodeASTOutcomes, o)
	return len(w.res.CodeASTOutcomes)
}

// readCode hands one program text to the reader and lowers what it proves. The
// text is one level below depth. child starts the program in its own process
// environment; a PowerShell script read where it is walked has it already.
func (w *walker) readCode(src CodeSource, depth int, cond bool, origin Origin, child bool) {
	if w.o.CodeReader == nil {
		return
	}
	out := CodeASTOutcome{Language: src.Program, File: src.File, Foreign: w.code.foreign(w), Bytes: len(src.Code)}
	if depth+1 > maxNestedDepth {
		w.res.addUnknown(ReasonNestingLimit)
		out.Stop = CodeStopLimit
		w.addCodeOutcome(out)
		return
	}
	if len(src.Code) > maxCodeBody || *w.code.used+len(src.Code) > maxCodeCall {
		out.Stop = CodeStopLimit
		w.addCodeOutcome(out)
		return
	}
	index := w.addCodeOutcome(out)
	if index == 0 {
		return
	}
	*w.code.used += len(src.Code)

	defer w.restoreScope(w.saveScope())
	if child {
		env, exported, home := w.childEnvironment(DialectPOSIX)
		w.env, w.exported, w.varsOwned, w.curHome = env, exported, true, home
	}
	if out.Foreign {
		w.env, w.exported, w.varsOwned, w.curHome = map[string]string{}, map[string]bool{}, true, ""
		w.setCWDDynamic()
	}
	savedSpec, savedDialect, savedReading := w.spec, w.pathDialect, w.code.reading
	w.spec, w.pathDialect, w.code.reading = &childSpec{}, w.codeDialect(src.Program, false), index
	defer func() { w.spec, w.pathDialect, w.code.reading = savedSpec, savedDialect, savedReading }()

	src.CWD, src.Home, src.Foreign = w.curCWD, w.curHome, out.Foreign
	reading := w.o.CodeReader(src)
	if reading.Language != "" {
		out.Language = reading.Language
	}
	out.Ops, out.Dynamic, out.Complete, out.Stop = len(reading.Ops), len(reading.Dynamic), reading.Complete, reading.Stop
	w.res.CodeASTOutcomes[index-1] = out

	origin.Depth = depth + 1
	start := len(w.res.Effects)
	credential, network := false, false
	for _, op := range reading.Ops {
		credential = credential || credentialPath(op.Path)
		network = network || op.Kind == CodeOpHTTP || op.Kind == CodeOpNetConnect
		if !w.spend() {
			break
		}
		w.lowerCodeOp(op, src.Program, depth+1, cond || op.Cond, origin)
	}
	if len(reading.Dynamic) == 0 {
		return
	}
	for _, e := range w.res.Effects[start:] {
		credential = credential || credentialEffect(e)
		network = network || e.Kind == KindNetworkSend || e.Kind == KindNetworkFetch
	}
	for _, d := range reading.Dynamic {
		if len(w.res.DynamicUses) >= maxCodeRecords {
			w.res.addUnknown(ReasonLimit)
			return
		}
		w.res.DynamicUses = append(w.res.DynamicUses, CodeASTDynamicReport{DynamicUse: d, Language: out.Language, File: out.File,
			Foreign: out.Foreign, Cond: cond, TouchesCredential: credential, TouchesNetwork: network, Outcome: index})
	}
}

// codeDialect is the grammar the program's operations are read with: how its
// paths are placed (shell false) and what runs its shell text (shell true).
func (w *walker) codeDialect(lang string, shell bool) Dialect {
	switch {
	case lang == "powershell":
		return DialectPowerShell
	case w.o.flavor() != FlavorWindows, shell && lang == "perl" && w.curDialect == DialectPOSIX:
		return DialectPOSIX
	}
	return DialectCMD // a native Windows interpreter: cmd runs its shell text
}

// lowerCodeOp turns one proved operation into effects. depth is the level of
// the program text.
func (w *walker) lowerCodeOp(op CodeOp, lang string, depth int, cond bool, origin Origin) {
	start := len(w.res.Effects)
	switch op.Kind {
	case CodeOpFileRead, CodeOpFileWrite, CodeOpFileAppend, CodeOpFileDelete:
		if op.Path == "" {
			return
		}
		role := RoleRead
		switch op.Kind {
		case CodeOpFileWrite:
			role = RoleWrite
		case CodeOpFileAppend:
			role = RoleAppend
		case CodeOpFileDelete:
			role = RoleDelete
		}
		build := func() *Effect {
			e := w.effectForOperand(operand{value: op.Path, static: true, quoted: true, role: role}, Program{}, origin, cond,
				w.foreignContext, false, false, DialectNone, depth)
			if op.Data != "" && role != RoleRead && role != RoleDelete {
				e.Data = &Data{Kind: DataLiteral, Bytes: len(op.Data), Text: cap8k(op.Data)}
			}
			return e
		}
		e := build()
		idx := w.emit(*e)
		if idx == 0 {
			return
		}
		w.emitCWDAlternatives(e, build)
		if key := w.res.Effects[idx-1].Target.Key(); key != "" && (role == RoleWrite || role == RoleAppend) {
			w.writeByKey[key] = idx
		}
	case CodeOpHTTP:
		if op.URL == "" {
			return
		}
		e := Effect{Cond: cond, RoleState: RoleStateKnown, TargetState: TargetStateKnown,
			Target: Target{Flavor: w.o.flavor(), Link: LinkNotChecked}, Origin: origin}
		w.fillURL(&e, operand{value: op.URL, static: true})
		w.emit(e)
	case CodeOpNetConnect:
		if op.Host == "" {
			return
		}
		e := Effect{Kind: KindNetworkSend, Cond: cond, RoleState: RoleStateKnown, TargetState: TargetStateKnown,
			Target: Target{Type: TargetHost, Spelling: cap4k(op.Host), Flavor: w.o.flavor(), Link: LinkNotChecked}, Origin: origin}
		e.Target.Host, e.Target.Port = splitHostPort(op.Host)
		w.emit(e)
	case CodeOpShell:
		if op.Shell != "" {
			w.unwrapCodeScoped(op.Shell, true, w.codeDialect(lang, true), depth, cond, origin, true)
		}
	case CodeOpExec:
		if len(op.Argv) == 0 || op.Argv[0] == "" {
			return
		}
		// The child command is at the level of the program that starts it; code
		// it runs in turn is one level down (readCode, unwrapCodeScoped).
		dialect := w.codeDialect(lang, false)
		words := make([]Word, len(op.Argv))
		for i, a := range op.Argv {
			// No shell reads the argv: a leading ~ names a folder called ~.
			if i > 0 && dialect == DialectPOSIX && strings.HasPrefix(a, "~") && op.Argv[i-1] != "-c" {
				a = "./" + a
			}
			words[i] = literalWord(a)
		}
		saved := w.saveScope()
		w.walkScript(&Script{Dialect: dialect, Stmts: []*Stmt{{Cmds: []*Cmd{{Words: words, Cond: cond}}, Cond: cond}}}, depth)
		w.restoreScope(saved)
	}
	if cond {
		for i := start; i < len(w.res.Effects); i++ {
			w.res.Effects[i].Cond = true
		}
	}
}

// credentialEffect reports an effect on a credential file, or data read from
// one.
func credentialEffect(e Effect) bool {
	if e.Data != nil {
		if e.Data.Kind == DataSecretOutput {
			return true
		}
		for _, s := range e.Data.Sources {
			if credentialPath(s.Path) {
				return true
			}
		}
	}
	t := e.Target
	return credentialPath(t.Path) || credentialPath(t.Physical) || credentialPath(t.Glob) ||
		(t.Type == TargetPath || t.Type == TargetRemote) && credentialPath(t.Spelling)
}

// credentialPath is a lexical reading of well-known credential places. It only
// grades a DynamicUse; it never decides a call.
func credentialPath(p string) bool {
	if p == "" {
		return false
	}
	p = "/" + strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	for _, dir := range [...]string{"/.ssh/", "/.aws/", "/.azure/", "/.gnupg/", "/.kube/", "/.docker/config.json", "/.config/gcloud/", "/.config/gh/",
		"/.defenseclaw/", "/library/keychains/", "/microsoft/credentials/", "/microsoft/protect/", "/etc/shadow", "/etc/gshadow", "/etc/sudoers"} {
		if strings.Contains(p+"/", dir) {
			return true
		}
	}
	base := p[strings.LastIndexByte(p, '/')+1:]
	switch base {
	case ".env", ".netrc", "_netrc", ".git-credentials", ".npmrc", ".pypirc", ".pgpass", ".my.cnf", ".vault-token",
		"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "credentials", "credentials.json", "login data", "cookies":
		return true
	}
	return strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".kdbx") || strings.HasSuffix(base, ".ppk")
}
