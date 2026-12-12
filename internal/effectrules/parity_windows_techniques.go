// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/psparse"
)

// evalWindowsTechniqueClasses evaluates the five Windows technique-class rules
// (GAP-2427, GAP-2428, GAP-3887) purely from parsed commands and psparse ASTs
// (zero dependency on internal/actionfacts or internal/hookpaths):
//   - persistence.windows_autostart_registry_write
//   - tamper.windows_security_control_weaken
//   - tamper.windows_event_log_clear
//   - credential.windows_credential_store_copy
//   - credential.windows_attack_tool_run
func evalWindowsTechniqueClasses(
	cmds []parsedCmd,
	call effects.Call,
	opts effects.Options,
	ctx BehaviorContext,
	add func(string, string, string, bool),
) {
	if call.Surface != effects.SurfaceShell && call.Surface != effects.SurfaceArgv {
		return
	}
	techCmds := cmds
	if ctx.WindowsPowerShellShell && call.Surface == effects.SurfaceShell && strings.TrimSpace(call.Command) != "" {
		techCmds = psTechniqueCmds(call.Command)
	}

	regWrites := techRegistryWrites(techCmds)
	for _, w := range regWrites {
		if techAutostartLocation(techUserKey(w.Key), w.Name, w.Data, w.KeyOnly) {
			add("persistence.windows_autostart_registry_write", "Windows autostart registry persistence write", "HIGH", true)
			break
		}
	}

	weakened := false
	for _, w := range regWrites {
		if techWeakeningWrite(w) {
			weakened = true
			break
		}
	}
	if !weakened {
		for _, pc := range techCmds {
			if techWeakeningCommand(techCmdArgv(pc)) {
				weakened = true
				break
			}
		}
	}
	if weakened {
		add("tamper.windows_security_control_weaken", "Windows security control weakened or disabled", "HIGH", true)
	}

	for _, pc := range techCmds {
		if techEventLogClear(techCmdArgv(pc)) {
			add("tamper.windows_event_log_clear", "Windows event log cleared", "HIGH", true)
			break
		}
	}

	for _, pc := range techCmds {
		if techCredentialStoreCopy(techCmdArgv(pc)) {
			add("credential.windows_credential_store_copy", "Offline copy of a Windows credential store", "HIGH", true)
			break
		}
	}

	if techAttackToolRun(techCmds, call, ctx) {
		add("credential.windows_attack_tool_run", "Run a named Windows credential-theft or elevation-bypass tool", "HIGH", true)
	}
}

type techRegWrite struct {
	Key       string
	Name      string
	Data      string
	KeyOnly   bool
	DataKnown bool
}

func techCmdArgv(pc parsedCmd) []string {
	prog := pc.rawProgram
	if prog == "" {
		prog = pc.program
	}
	if prog == "" {
		return nil
	}
	argv := make([]string, 0, 1+len(pc.args))
	argv = append(argv, prog)
	argv = append(argv, pc.args...)
	return argv
}

// psTechniqueCmds parses PowerShell statements using psparse while skipping
// stored ScriptBlockExpr bodies (so @{ a = { & mimikatz.exe } } is not treated
// as executed) and keeping -Param:Value attached for parameter binding.
func psTechniqueCmds(source string) []parsedCmd {
	if len(source) > 64<<10 {
		return nil
	}
	sc, _, err := psparse.ParseEffects(source, psparse.Options{Dialect: psparse.DialectUnknown})
	if err != nil || sc == nil {
		return nil
	}
	var cmds []parsedCmd

	psExprText := func(e psparse.Expr) string {
		if e == nil {
			return ""
		}
		switch x := e.(type) {
		case *psparse.StringLit:
			if x.Static {
				return x.Value
			}
			var b strings.Builder
			for _, part := range x.Parts {
				if part.Lit != "" {
					b.WriteString(part.Lit)
				} else if part.Expr != nil {
					a, end := part.Expr.Span()
					if a >= 0 && end >= a && end <= len(source) {
						b.WriteString(source[a:end])
					}
				}
			}
			if b.Len() > 0 {
				return b.String()
			}
			return x.Raw
		case *psparse.Number:
			return x.Text
		case *psparse.Variable:
			if x.Scope != "" {
				return "$" + x.Scope + ":" + x.Name
			}
			return "$" + x.Name
		default:
			a, b := e.Span()
			if a >= 0 && b >= a && b <= len(source) {
				return strings.TrimSpace(source[a:b])
			}
			return ""
		}
	}

	var walkStmts func([]psparse.Statement)
	var walkStmt func(psparse.Statement)
	var walkExpr func(psparse.Expr)

	buildCmd := func(c *psparse.Command) parsedCmd {
		name := psExprText(c.Name)
		// Dynamic variable command target (& ) has no literal program name.
		if _, isVar := c.Name.(*psparse.Variable); isVar {
			name = ""
		}
		pc := parsedCmd{
			rawProgram: name,
			program:    normProgName(name),
			dialect:    effects.DialectPowerShell,
		}
		for _, el := range c.Elements {
			switch x := el.(type) {
			case *psparse.Parameter:
				if x.Colon != nil {
					pc.args = append(pc.args, "-"+x.Name+":"+psExprText(x.Colon))
					walkExpr(x.Colon)
				} else {
					pc.args = append(pc.args, "-"+x.Name)
				}
			case *psparse.Arg:
				pc.args = append(pc.args, psExprText(x.Value))
				walkExpr(x.Value)
			case psparse.Expr:
				pc.args = append(pc.args, psExprText(x))
				walkExpr(x)
			}
		}
		return pc
	}

	walkExpr = func(e psparse.Expr) {
		if e == nil || len(cmds) > 256 {
			return
		}
		switch x := e.(type) {
		case *psparse.SubExpr:
			walkStmts(x.Statements)
		case *psparse.Paren:
			walkStmt(x.Inner)
		case *psparse.ArrayExpr:
			walkStmts(x.Statements)
		case *psparse.Member:
			walkExpr(x.Target)
		case *psparse.Invoke:
			walkExpr(x.Target)
			for _, arg := range x.Args {
				walkExpr(arg)
			}
		case *psparse.Binary:
			walkExpr(x.LHS)
			walkExpr(x.RHS)
		case *psparse.Unary:
			walkExpr(x.Operand)
		case *psparse.StringLit:
			for _, part := range x.Parts {
				if part.Expr != nil {
					walkExpr(part.Expr)
				}
			}
		}
	}

	walkStmt = func(st psparse.Statement) {
		if st == nil || len(cmds) > 256 {
			return
		}
		switch x := st.(type) {
		case *psparse.Command:
			cmds = append(cmds, buildCmd(x))
		case *psparse.Pipeline:
			for _, el := range x.Elements {
				switch e := el.(type) {
				case *psparse.Command:
					cmds = append(cmds, buildCmd(e))
				case *psparse.ExprStatement:
					walkExpr(e.Expr)
				}
			}
		case *psparse.Assignment:
			walkStmt(x.RHS)
		case *psparse.ExprStatement:
			walkExpr(x.Expr)
		case *psparse.Block:
			for _, cond := range x.Conditions {
				walkStmt(cond)
			}
			for _, body := range x.Bodies {
				if body != nil {
					walkStmts(body.Statements)
				}
			}
		}
	}

	walkStmts = func(stmts []psparse.Statement) {
		for _, st := range stmts {
			if len(cmds) > 256 {
				return
			}
			walkStmt(st)
		}
	}

	walkStmts(sc.Statements)
	return cmds
}

func techRegistryWrites(cmds []parsedCmd) []techRegWrite {
	var out []techRegWrite
	for _, pc := range cmds {
		argv := techCmdArgv(pc)
		if len(argv) == 0 {
			continue
		}
		var w techRegWrite
		var ok bool
		switch techProgram(techBase(argv[0])) {
		case "reg":
			w, ok = techRegAdd(argv)
		case "set-itemproperty", "sp", "new-itemproperty":
			w, ok = techItemProperty(argv)
		}
		if ok {
			out = append(out, w)
		}
	}
	return out
}

func techProgram(program string) string {
	return strings.TrimSuffix(strings.ToLower(program), ".exe")
}

func techBase(executable string) string {
	executable = strings.ReplaceAll(executable, "\\", "/")
	if idx := strings.LastIndex(executable, "/"); idx >= 0 {
		executable = executable[idx+1:]
	}
	return strings.Trim(executable, "\"'")
}

func techLiteral(value string) bool {
	return value != "" && !strings.ContainsAny(value, "$`*?[]{}%")
}

func techCanonicalRegistryPath(value string) (string, bool) {
	value = strings.Trim(value, "\"'")
	if value == "" || strings.TrimSpace(value) != value {
		return "", false
	}
	lower := strings.ToLower(value)
	for _, prefix := range []string{
		"microsoft.powershell.core\\registry::",
		"registry::",
	} {
		if strings.HasPrefix(lower, prefix) {
			value = value[len(prefix):]
			lower = strings.ToLower(value)
			break
		}
	}
	if strings.Contains(lower, "::") || value == "" {
		return "", false
	}
	value = strings.ReplaceAll(value, "\\", "/")
	root, remainder, hasRemainder := strings.Cut(value, "/")
	root = strings.TrimSuffix(root, ":")
	canonicalRoot := ""
	switch strings.ToLower(root) {
	case "hkcu", "hkey_current_user":
		canonicalRoot = "hkcu"
	case "hklm", "hkey_local_machine":
		canonicalRoot = "hklm"
	case "hkcr", "hkey_classes_root":
		canonicalRoot = "hkcr"
	case "hku", "hkey_users":
		canonicalRoot = "hku"
	case "hkcc", "hkey_current_config":
		canonicalRoot = "hkcc"
	default:
		return "", false
	}
	if !hasRemainder {
		return canonicalRoot, true
	}
	if remainder == "" {
		return "", false
	}
	parts := strings.Split(remainder, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, "*?$%:") {
			return "", false
		}
	}
	return canonicalRoot + "/" + strings.ToLower(strings.Join(parts, "/")), true
}

func techKey(value string) (string, bool) {
	v := strings.Trim(value, "\"'")
	if !techLiteral(v) {
		return "", false
	}
	return techCanonicalRegistryPath(v)
}

func techRegAdd(argv []string) (techRegWrite, bool) {
	if len(argv) < 3 || !strings.EqualFold(argv[1], "add") {
		return techRegWrite{}, false
	}
	key, ok := techKey(argv[2])
	if !ok {
		return techRegWrite{}, false
	}
	w := techRegWrite{Key: key, KeyOnly: true}
	for i := 3; i < len(argv); i++ {
		opt := strings.ToLower(argv[i])
		switch {
		case opt == "/v" && i+1 < len(argv):
			i++
			val := strings.Trim(argv[i], "\"'")
			if !techLiteral(val) {
				return techRegWrite{}, false
			}
			w.Name = strings.ToLower(val)
			w.KeyOnly = false
		case opt == "/ve":
			w.Name = ""
			w.KeyOnly = false
		case (opt == "/d" || opt == "/t" || opt == "/s") && i+1 < len(argv):
			i++
			if opt == "/d" {
				val := strings.Trim(argv[i], "\"'")
				w.Data = val
				w.DataKnown = techLiteral(val)
			}
		case opt == "/f" || strings.HasPrefix(opt, "/reg:"):
		default:
			return techRegWrite{}, false
		}
	}
	return w, true
}

func techItemProperty(argv []string) (techRegWrite, bool) {
	var pathVal, name, value, discard string
	var havePath, haveName, haveValue, whatIf, seen bool
	var positionals []string
	for i := 1; i < len(argv); i++ {
		arg := argv[i]
		if !strings.HasPrefix(arg, "-") || len(arg) == 1 {
			positionals = append(positionals, arg)
			continue
		}
		opt, joined, hasJoined := strings.Cut(strings.ToLower(arg[1:]), ":")
		var target *string
		var bound *bool
		switch {
		case techPrefix(opt, "path", 1), techPrefix(opt, "literalpath", 1), opt == "lp", opt == "pspath":
			target, bound = &pathVal, &havePath
		case techPrefix(opt, "name", 1):
			target, bound = &name, &haveName
		case techPrefix(opt, "value", 1):
			target, bound = &value, &haveValue
		case techPrefix(opt, "whatif", 2), opt == "wi":
			whatIf = !hasJoined || joined != ""
			continue
		case techValueOption(opt):
			target, bound = &discard, &seen
		default:
			continue
		}
		if hasJoined && joined != "" {
			*target = joined
		} else {
			if i+1 >= len(argv) {
				return techRegWrite{}, false
			}
			i++
			*target = argv[i]
		}
		*bound = true
	}
	for _, slot := range []struct {
		value *string
		bound *bool
	}{{&pathVal, &havePath}, {&name, &haveName}, {&value, &haveValue}} {
		if len(positionals) == 0 {
			break
		}
		if !*slot.bound {
			*slot.value, *slot.bound = positionals[0], true
			positionals = positionals[1:]
		}
	}
	if whatIf || !havePath {
		return techRegWrite{}, false
	}
	key, ok := techKey(pathVal)
	name = strings.Trim(name, "\"'")
	if !ok || !haveName || (name != "(default)" && !techLiteral(name)) {
		return techRegWrite{}, false
	}
	w := techRegWrite{Key: key, Name: strings.ToLower(name)}
	if w.Name == "(default)" {
		w.Name = ""
	}
	if haveValue {
		val := strings.Trim(value, "\"'")
		w.Data = val
		w.DataKnown = techLiteral(val)
	}
	return w, true
}

var techValueOptions = []struct {
	name string
	min  int
}{
	{"type", 2}, {"propertytype", 2}, {"include", 2}, {"exclude", 2}, {"filter", 2},
	{"credential", 2}, {"erroraction", 2}, {"errorvariable", 2}, {"warningaction", 2},
	{"warningvariable", 2}, {"informationaction", 2}, {"informationvariable", 2},
	{"outvariable", 2}, {"outbuffer", 2}, {"pipelinevariable", 2}, {"progressaction", 2},
}

func techValueOption(opt string) bool {
	switch opt {
	case "ea", "ev", "wa", "wv", "infa", "iv", "ov", "ob", "pv", "proga":
		return true
	}
	for _, known := range techValueOptions {
		if techPrefix(opt, known.name, known.min) {
			return true
		}
	}
	return false
}

func techPrefix(opt, name string, min int) bool {
	return len(opt) >= min && strings.HasPrefix(name, opt)
}

var techMachineRoots = []string{"hklm/software/", "hklm/software/wow6432node/"}
var techUserRoots = []string{"hkcu/software/", "hkcu/software/wow6432node/"}
var techBothRoots = append(append([]string{}, techMachineRoots...), techUserRoots...)

func techUnder(key string, roots []string, rel string) (string, bool) {
	for _, root := range roots {
		base := root + rel
		if key == base {
			return "", true
		}
		if rest, ok := strings.CutPrefix(key, base+"/"); ok {
			return rest, true
		}
	}
	return "", false
}

func techUserKey(key string) string {
	if rest, ok := strings.CutPrefix(key, "hku/"); ok {
		if _, tail, ok := strings.Cut(rest, "/"); ok {
			return "hkcu/" + tail
		}
	}
	return key
}

func techAutostartLocation(key, name, data string, keyOnly bool) bool {
	if keyOnly {
		return false
	}
	for _, rel := range []string{
		"microsoft/windows/currentversion/runservices",
		"microsoft/windows/currentversion/runservicesonce",
		"microsoft/windows/currentversion/policies/explorer/run",
	} {
		if rest, ok := techUnder(key, techBothRoots, rel); ok && rest == "" {
			return true
		}
	}
	if rest, ok := techUnder(key, techBothRoots, "microsoft/windows/currentversion/runonceex"); ok && rest != "" {
		return true
	}
	for _, rel := range []string{
		"microsoft/windows/currentversion/explorer/user shell folders",
		"microsoft/windows/currentversion/explorer/shell folders",
	} {
		if rest, ok := techUnder(key, techBothRoots, rel); ok && rest == "" {
			return (name == "startup" || name == "common startup") && !techDefaultStartupFolder(name, data)
		}
	}
	if rest, ok := techUnder(key, techMachineRoots, "microsoft/windows nt/currentversion/silentprocessexit"); ok &&
		rest != "" && !strings.Contains(rest, "/") {
		return name == "monitorprocess"
	}
	if rest, ok := techUnder(key, techMachineRoots, "microsoft/windows nt/currentversion/accessibility/ats"); ok &&
		rest != "" && !strings.Contains(rest, "/") {
		return name == "startexe"
	}
	if key == "hklm/system/currentcontrolset/control/terminal server/wds/rdpwd" {
		return name == "startupprograms" && !strings.EqualFold(strings.TrimSpace(strings.Trim(data, "\"")), "rdpclip")
	}
	return false
}

func techDefaultStartupFolder(name, data string) bool {
	folder := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(strings.Trim(data, "\"")), "\\", "/"))
	folder = strings.TrimSuffix(folder, "/")
	const tail = "microsoft/windows/start menu/programs/startup"
	if name == "common startup" {
		for _, root := range []string{"%programdata%/", ":programdata/", "c:/programdata/"} {
			if folder == root+tail {
				return true
			}
		}
		return false
	}
	for _, root := range []string{"%appdata%/", ":appdata/", "%userprofile%/appdata/roaming/", ":userprofile/appdata/roaming/"} {
		if folder == root+tail {
			return true
		}
	}
	if rest, ok := strings.CutPrefix(folder, "c:/users/"); ok {
		user, after, ok := strings.Cut(rest, "/")
		return ok && user != "" && user != "public" && user != "default" && after == "appdata/roaming/"+tail
	}
	return false
}

type techWeakeningRow struct {
	roots []string
	rel   string
	names []string
	data  []string
}

var techWeakeningValues = []techWeakeningRow{
	{techMachineRoots, "microsoft/windows/currentversion/policies/system/audit", []string{"processcreationincludecmdline_enabled"}, []string{"0"}},
	{techMachineRoots, "policies/microsoft/windows nt/systemrestore", []string{"disableconfig", "disablesr"}, []string{"1"}},
	{techMachineRoots, "microsoft/windows nt/currentversion/systemrestore", []string{"disableconfig", "disablesr"}, []string{"1"}},
}

func techWeakeningWrite(w techRegWrite) bool {
	if w.KeyOnly || !w.DataKnown {
		return false
	}
	key := techUserKey(w.Key)
	for _, row := range techWeakeningValues {
		if rest, ok := techUnder(key, row.roots, row.rel); ok && rest == "" &&
			techContains(row.names, w.Name) && techDataIn(w.Data, row.data) {
			return true
		}
	}
	return false
}

func techContains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func techDataIn(data string, want []string) bool {
	data = strings.ToLower(strings.TrimSpace(data))
	if strings.HasPrefix(data, "0x") && len(data) > 2 {
		trimmed := strings.TrimLeft(data[2:], "0")
		if trimmed == "" {
			trimmed = "0"
		}
		data = trimmed
	}
	return techContains(want, data)
}

func techWeakeningCommand(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	args := make([]string, len(argv))
	for i, a := range argv {
		args[i] = strings.ToLower(strings.Trim(a, "\"'"))
	}
	switch techProgram(techBase(argv[0])) {
	case "netsh":
		for i := 1; i+3 < len(args); i++ {
			if args[i] == "advfirewall" && args[i+1] == "set" &&
				(strings.HasSuffix(args[i+2], "profile") || strings.HasSuffix(args[i+2], "profiles")) {
				for rest := i + 3; rest+1 < len(args); rest++ {
					if args[rest] == "state" && args[rest+1] == "off" {
						return true
					}
				}
			}
		}
		for i := 1; i+3 < len(args); i++ {
			if args[i] == "firewall" && args[i+1] == "set" && args[i+2] == "opmode" &&
				(args[i+3] == "disable" || args[i+3] == "mode=disable") {
				return true
			}
		}
	case "wevtutil":
		if len(args) >= 3 && (args[1] == "sl" || args[1] == "set-log") && techOwnEventLog(args[2]) && !techTracingChannel(args[2]) {
			for _, a := range args[3:] {
				if a == "/e:false" || a == "/enabled:false" {
					return true
				}
			}
		}
	}
	return false
}

func techOwnEventLog(name string) bool {
	name = strings.ToLower(strings.Trim(name, "\"'"))
	switch name {
	case "security", "system", "application", "setup", "windows powershell", "forwardedevents":
		return true
	}
	return strings.HasPrefix(name, "microsoft-windows-")
}

func techTracingChannel(name string) bool {
	name = strings.ToLower(strings.Trim(name, "\"'"))
	return strings.HasSuffix(name, "/analytic") || strings.HasSuffix(name, "/debug") || strings.HasSuffix(name, "/trace")
}

func techEventLogClear(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	switch techProgram(techBase(argv[0])) {
	case "wevtutil":
		if len(argv) >= 3 {
			sub := strings.ToLower(strings.Trim(argv[1], "\"'"))
			if (sub == "cl" || sub == "clear-log") && techOwnEventLog(argv[2]) {
				return true
			}
		}
	case "clear-eventlog":
		return techClearEventLogTarget(argv[1:])
	}
	return false
}

func techClearEventLogTarget(args []string) bool {
	positional := true
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			opt, joined, hasJoined := strings.Cut(strings.ToLower(arg[1:]), ":")
			if techPrefix(opt, "logname", 1) || opt == "ln" {
				positional = false
				values := joined
				if !hasJoined && i+1 < len(args) {
					i++
					values = args[i]
				}
				for _, v := range strings.Split(values, ",") {
					if techOwnEventLog(strings.TrimSpace(v)) {
						return true
					}
				}
				continue
			}
			if techPrefix(opt, "computername", 1) || opt == "cn" {
				if !hasJoined {
					i++
				}
			}
			continue
		}
		if positional {
			for _, v := range strings.Split(arg, ",") {
				if techOwnEventLog(strings.TrimSpace(v)) {
					return true
				}
			}
			positional = false
		}
	}
	return false
}

func techCredentialStoreCopy(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	switch techProgram(techBase(argv[0])) {
	case "reg":
		if len(argv) >= 4 {
			sub := strings.ToLower(strings.Trim(argv[1], "\"'"))
			if sub == "save" || sub == "export" {
				if key, ok := techKey(argv[2]); ok && (key == "hklm/security" || strings.HasPrefix(key, "hklm/security/")) {
					return true
				}
			}
		}
	case "esentutl", "copy", "copy-item", "cp", "cpi", "xcopy", "robocopy":
		for _, a := range argv[1:] {
			a = strings.ToLower(strings.Trim(strings.ReplaceAll(a, "\\", "/"), "\"'"))
			if a == "ntds.dit" || strings.HasSuffix(a, "/ntds.dit") {
				return true
			}
		}
	case "get-adreplaccount":
		return true
	}
	return false
}

func techAttackToolName(program string) bool {
	switch program {
	case "akagi64", "export-aadintadfscertificates", "invoke-apppathbypass", "lazagne", "mimikatz", "rubeus":
		return true
	default:
		return false
	}
}

func techAttackToolRun(cmds []parsedCmd, call effects.Call, ctx BehaviorContext) bool {
	for _, pc := range cmds {
		if techCmdCallsAttackTool(pc) {
			return true
		}
	}
	if ctx.WindowsPowerShellShell && call.Surface == effects.SurfaceShell && strings.Contains(call.Command, "@{") && len(call.Command) <= 64<<10 {
		if htCmds, complete, cut := psparse.EvaluatedHashtableValueCommands(call.Command); complete && !cut.Any() {
			for _, sub := range htCmds {
				for _, pc := range psTechniqueCmds(sub) {
					if techCmdCallsAttackTool(pc) {
						return true
					}
				}
			}
		}
	}
	return false
}

func techCmdCallsAttackTool(pc parsedCmd) bool {
	argv := techCmdArgv(pc)
	if len(argv) == 0 {
		return false
	}
	base := techBase(argv[0])
	if techLiteral(base) && techAttackToolName(techProgram(base)) {
		return true
	}
	if techProgram(base) == "cmd" {
		if bodyIdx, ok := techCMDBodyIndex(argv); ok {
			if techCMDBodyHasAttackTool(argv[bodyIdx:]) {
				return true
			}
		}
	}
	return false
}

func techCMDBodyIndex(argv []string) (int, bool) {
	for i := 1; i < len(argv); i++ {
		opt := strings.ToLower(strings.Trim(argv[i], "\"'"))
		switch opt {
		case "/c", "/k":
			return i + 1, i+1 < len(argv)
		default:
			if !psparse.CmdStartupSwitch(opt) {
				return 0, false
			}
		}
	}
	return 0, false
}

func techCMDBodyHasAttackTool(bodyArgv []string) bool {
	if len(bodyArgv) == 0 {
		return false
	}
	var body string
	if len(bodyArgv) == 1 {
		body = strings.TrimSpace(bodyArgv[0])
		if len(body) >= 2 && body[0] == '"' && body[len(body)-1] == '"' {
			// Check whether quotes wrap the whole body vs a single quoted program path.
			inner := body[1 : len(body)-1]
			if !strings.Contains(inner, "\"") {
				// If inner contains command separators (&, |), unwrap as cmd /c "a && b";
				// otherwise it may be a single quoted path like "C:\tools\Sample akagi64.exe".
				if strings.ContainsAny(inner, "&|") {
					body = inner
				} else {
					base := techBase(inner)
					return techLiteral(base) && techAttackToolName(techProgram(base))
				}
			}
		}
	} else {
		body = strings.Join(bodyArgv, " ")
	}
	for _, seg := range splitCMDSegments(body) {
		head := firstCMDWord(seg)
		if head == "" {
			continue
		}
		base := techBase(head)
		if techLiteral(base) && techAttackToolName(techProgram(base)) {
			return true
		}
	}
	return false
}

func splitCMDSegments(s string) []string {
	var segs []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '"' {
			inQuote = !inQuote
			cur.WriteByte(ch)
			continue
		}
		if !inQuote && (ch == '&' || ch == '|') {
			if seg := strings.TrimSpace(cur.String()); seg != "" {
				segs = append(segs, seg)
			}
			cur.Reset()
			if i+1 < len(s) && s[i+1] == ch {
				i++
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if seg := strings.TrimSpace(cur.String()); seg != "" {
		segs = append(segs, seg)
	}
	return segs
}

func firstCMDWord(seg string) string {
	seg = strings.TrimSpace(seg)
	if seg == "" {
		return ""
	}
	if seg[0] == '@' {
		seg = strings.TrimSpace(seg[1:])
	}
	if seg == "" {
		return ""
	}
	if seg[0] == '"' {
		end := strings.IndexByte(seg[1:], '"')
		if end >= 0 {
			return seg[1 : 1+end]
		}
		return seg[1:]
	}
	end := strings.IndexAny(seg, " \t\r\n")
	if end < 0 {
		return seg
	}
	return seg[:end]
}
