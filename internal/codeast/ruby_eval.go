// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/odvcencio/gotreesitter"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

// Values.

func rubyPlain(v string) bool {
	return len(v) < 2 || v[0] != 0 || v[1] == rbHome[1]
}

// keep limits the strings the walk builds.
func (w *rubyWalker) keep(v string) (string, bool) {
	w.folded += len(v)
	if w.folded > maxRubyFolded {
		w.exhausted = true
	}
	return v, len(v) <= maxRubyString && !w.exhausted
}

// add is a + b of two strings, and a known start when only that is known.
func (w *rubyWalker) add(a string, aok bool, b string, bok bool) (string, bool) {
	switch {
	case !aok:
		return "", false
	case strings.HasPrefix(a, rbPrefix):
		return a, true
	case !rubyPlain(a):
		return "", false
	case bok && strings.HasPrefix(b, rbPrefix):
		return w.keep(rbPrefix + a + b[len(rbPrefix):])
	case bok && rubyPlain(b):
		return w.keep(a + b)
	case a == "":
		return "", false
	}
	return w.keep(rbPrefix + a)
}

// str is the value of n when it is a string known to its end.
func (w *rubyWalker) str(n *gotreesitter.Node) (string, bool) {
	v, ok := w.value(n)
	if !ok || !rubyPlain(v) {
		return "", false
	}
	return v, true
}

// rubyToS is a value as #{} prints it.
func rubyToS(v string, ok bool) (string, bool) {
	if rest, isURI := strings.CutPrefix(v, rbURI); isURI {
		return rest, ok
	}
	return v, ok && (rubyPlain(v) || strings.HasPrefix(v, rbPrefix))
}

func rubyList(items []string) string {
	var b strings.Builder
	b.WriteString(rbArray)
	for _, item := range items {
		b.WriteString(rbSep)
		b.WriteString(item)
	}
	return b.String()
}

func rubyItems(v string) ([]string, bool) {
	rest, ok := strings.CutPrefix(v, rbArray)
	if !ok {
		return nil, false
	}
	return strings.Split(rest, rbSep)[1:], true
}

// value is the static value of an expression.
func (w *rubyWalker) value(n *gotreesitter.Node) (string, bool) {
	if n == nil || !w.spend() {
		return "", false
	}
	w.depth++
	defer func() { w.depth-- }()
	switch w.kind(n) {
	case "string":
		return w.literal(n)
	case "chained_string":
		v, ok := "", true
		for _, c := range namedChildren(n) {
			if w.kind(c) == "comment" {
				continue
			}
			part, pok := w.value(c)
			v, ok = w.add(v, ok, part, pok)
		}
		return v, ok
	case "heredoc_beginning":
		return w.heredoc(n)
	case "character":
		return rubyUnescape(strings.TrimPrefix(w.text(n), "?"))
	case "integer":
		digits := strings.ReplaceAll(w.text(n), "_", "")
		if i, err := strconv.Atoi(digits); err == nil && strconv.Itoa(i) == digits {
			return digits, true
		}
	case "binary":
		if w.text(w.field(n, "operator")) == "+" {
			a, aok := w.value(w.field(n, "left"))
			b, bok := w.value(w.field(n, "right"))
			return w.add(a, aok, b, bok)
		}
	case "parenthesized_statements":
		if parts := namedChildren(n); len(parts) == 1 {
			return w.value(parts[0])
		}
	case "assignment":
		return w.value(w.field(n, "right"))
	case "array", "string_array", "right_assignment_list":
		var items []string
		for _, it := range w.elements(n) {
			if !it.ok || !rubyPlain(it.v) {
				return "", false
			}
			items = append(items, it.v)
		}
		return w.keep(rubyList(items))
	case "identifier":
		name := w.text(n)
		if v, known, ok := w.lookup(name); known {
			if ok && w.decodedVars[name] {
				w.usedDecode = true
			}
			return v, ok
		}
		switch name {
		case "__FILE__":
			return w.src.File, w.src.File != "" && !w.src.Foreign
		case "__dir__":
			if w.src.Foreign {
				return "", false
			}
			if w.src.File != "" {
				return path.Dir(w.src.File), true
			}
			return w.src.CWD, w.src.CWD != ""
		}
	case "instance_variable":
		name := w.text(n)
		v, _, ok := w.lookup(name)
		if ok && w.decodedVars[name] {
			w.usedDecode = true
		}
		return v, ok
	case "global_variable":
		if name := w.text(n); w.assigns[name] == 1 {
			v, ok := w.consts.lookupSingle(name)
			if ok && w.decodedVars[name] {
				w.usedDecode = true
			}
			return v, ok
		}
	case "constant":
		name := w.text(n)
		if w.assigns[name] > 0 {
			if w.assigns[name] > 1 {
				return "", false
			}
			v, ok := w.consts.lookupSingle(name)
			if ok && w.decodedVars[name] {
				w.usedDecode = true
			}
			return v, ok
		}
		return rbClass + name, true
	case "scope_resolution":
		switch name := w.constPath(n); name {
		case "":
		case "File::SEPARATOR", "File::Separator":
			return "/", true
		default:
			return rbClass + name, true
		}
	case "element_reference":
		object := w.field(n, "object")
		switch w.class(object) {
		case "ENV":
			if key, ok := w.str(firstNamedAfter(n, object)); ok && key == "HOME" {
				return w.home()
			}
		case "ARGV":
			if i, ok := w.str(firstNamedAfter(n, object)); ok {
				return w.argv(i)
			}
		default:
			if v, ok := w.value(object); ok {
				if items, isList := rubyItems(v); isList {
					if idxStr, ok := w.str(firstNamedAfter(n, object)); ok {
						if idx, err := strconv.Atoi(idxStr); err == nil && idx >= 0 && idx < len(items) {
							return items[idx], true
						}
					}
				}
			}
		}
	case "call":
		return w.callValue(n)
	}
	return "", false
}

// class is the class or module n names, "" when it is not a known one.
func (w *rubyWalker) class(n *gotreesitter.Node) string {
	if n == nil {
		return ""
	}
	v, ok := w.value(n)
	if !ok {
		return ""
	}
	name, _ := strings.CutPrefix(v, rbClass)
	if name == v {
		return ""
	}
	if name == "FileUtils::Verbose" {
		return "FileUtils"
	}
	return name
}

func (w *rubyWalker) home() (string, bool) {
	switch {
	case w.homeSet:
		return "", false
	case w.src.Foreign || w.src.Home == "":
		return rbHome, true
	}
	return w.src.Home, true
}

func (w *rubyWalker) argv(index string) (string, bool) {
	i, err := strconv.Atoi(index)
	if err != nil || w.argvUsed {
		return "", false
	}
	v, ok := argWordStatic(w.src.Args, i)
	if !ok || w.src.Args[i].Glob || strings.ContainsRune(v, 0) {
		return "", false
	}
	if !w.src.Args[i].Quoted && (v == "~" || strings.HasPrefix(v, "~/")) {
		home, ok := w.home()
		return home + v[1:], ok
	}
	return v, true
}

// Variables.

// lookup finds a local or instance variable. known is false when the program
// does not assign it where the walk is.
func (w *rubyWalker) lookup(name string) (v string, known, ok bool) {
	s, later := w.scope.find(name)
	if s == nil || later && w.assigns[name] > 1 {
		return "", s != nil, false // later: the code runs after another assignment
	}
	v, ok = s.vars.lookupSingle(name)
	return v, true, ok
}

// find is the scope that holds a variable, or nil. later reports that code in
// s does not run where it is written.
func (s *rubyScope) find(name string) (holder *rubyScope, later bool) {
	for ; s != nil; s = s.parent {
		if _, found := s.vars.vars[name]; found {
			return s, later
		}
		later = later || s.kind == rubyDeferredScope
		if s.kind == rubyMethodScope {
			break
		}
	}
	return nil, false
}

// assign gives a variable a value, in the scope Ruby keeps it in and, in code
// that may not run, in each scope around it.
func (w *rubyWalker) assign(name, v string, ok bool) {
	for s := w.scope; s != nil; s = s.parent {
		s.vars.setVar(name, v, ok, s != w.scope)
		if s.kind == rubyMethodScope {
			return
		}
		if s.kind != rubyBranchScope {
			if outer, _ := s.parent.find(name); outer == nil {
				return
			}
		}
	}
}

func (w *rubyWalker) push(kind rubyScopeKind) (pop func()) {
	saved := w.scope
	var vars *constScope
	if kind != rubyMethodScope {
		vars = saved.vars
	}
	w.scope = &rubyScope{parent: saved, kind: kind, vars: newConstScope(vars)}
	return func() { w.scope = saved }
}

// set assigns to the left side of an assignment.
func (w *rubyWalker) set(left *gotreesitter.Node, v string, ok bool) {
	switch w.kind(left) {
	case "identifier", "instance_variable":
		w.assign(w.text(left), v, ok)
	case "constant", "global_variable":
		w.consts.setVar(w.text(left), v, ok, w.branched())
	case "element_reference":
		if object := w.field(left, "object"); w.kind(object) != "call" {
			w.set(object, "", false)
		}
	case "left_assignment_list", "destructured_left_assignment":
		names := namedChildren(left)
		items, isList := rubyItems(v)
		isList = isList && ok && len(items) >= len(names)
		for _, c := range names {
			isList = isList && w.kind(c) != "rest_assignment" && w.kind(c) != "splat_argument"
		}
		for i, c := range names {
			if isList {
				w.set(c, items[i], true)
			} else {
				w.set(c, "", false)
			}
		}
	case "rest_assignment", "splat_argument", "exception_variable":
		for _, c := range namedChildren(left) {
			w.set(c, "", false)
		}
	}
}

// branched reports code that may not run, in the method the walk is in.
func (w *rubyWalker) branched() bool {
	for s := w.scope; s != nil && s.kind != rubyMethodScope; s = s.parent {
		if s.kind != rubyBlockScope {
			return true
		}
	}
	return false
}

// The walk.

func (w *rubyWalker) walkAll(nodes []*gotreesitter.Node) {
	for _, c := range nodes {
		w.walk(c)
	}
}

// branch walks code that may not run.
func (w *rubyWalker) branch(nodes ...*gotreesitter.Node) {
	w.guarded(rubyBranchScope, func() { w.walkAll(nodes) })
}

// guarded runs body as conditional code in a new scope.
func (w *rubyWalker) guarded(kind rubyScopeKind, body func()) {
	pop, dead, cwd := w.push(kind), w.dead, w.cwd
	w.cond++
	body()
	w.cond--
	pop()
	w.dead = dead
	if w.cwd != cwd {
		w.cwd = rubyCWD{unknown: true}
	}
}

// walk reads the operations of n in the order they run.
func (w *rubyWalker) walk(n *gotreesitter.Node) {
	if n == nil || !n.IsNamed() || !w.spend() {
		return
	}
	w.depth++
	defer func() { w.depth-- }()
	switch kind := w.kind(n); kind {
	case "comment", "uninterpreted", "heredoc_body", "alias", "undef":
	case "call":
		w.call(n)
	case "identifier":
		if name := w.text(n); rubyExits[name] && !w.defs[name] {
			if _, known, _ := w.lookup(name); !known {
				w.dead = true
			}
		}
	case "return", "break", "next", "redo":
		w.walkAll(n.Children())
		w.dead = true
	case "subshell":
		w.walkAll(n.Children())
		if v, ok := w.literal(n); ok && !w.defs["`"] {
			w.shell(v, nil, w.line(n))
		}
	case "heredoc_beginning":
		if body := w.heredocs[n.StartByte()]; body != nil {
			w.walkAll(body.Children())
		}
		if _, quote, _, _ := rubyHeredoc(w.text(n)); quote == '`' && !w.defs["`"] {
			if v, ok := w.heredoc(n); ok {
				w.shell(v, nil, w.line(n))
			}
		}
	case "assignment":
		left, right := w.field(n, "left"), w.field(n, "right")
		if w.kind(left) != "identifier" {
			w.walk(left)
		}
		w.walk(right)
		w.usedDecode = false
		v, ok := w.value(right)
		if ok && w.usedDecode {
			switch w.kind(left) {
			case "identifier", "instance_variable", "constant", "global_variable":
				w.decodedVars[w.text(left)] = true
			}
		}
		w.set(left, v, ok)
	case "operator_assignment":
		left, right, op := w.field(n, "left"), w.field(n, "right"), w.text(w.field(n, "operator"))
		if op == "||=" || op == "&&=" {
			w.branch(right)
		} else {
			w.walk(right)
		}
		var v string
		ok := false
		if op == "+=" {
			a, aok := w.value(left)
			b, bok := w.value(right)
			v, ok = w.add(a, aok, b, bok)
		}
		w.set(left, v, ok)
	case "if", "unless", "elsif", "conditional", "if_modifier", "unless_modifier", "while", "until", "while_modifier", "until_modifier":
		condition := w.field(n, "condition")
		w.walk(condition)
		for _, c := range namedChildren(n) {
			if c.StartByte() != condition.StartByte() || c.EndByte() != condition.EndByte() {
				w.branch(c)
			}
		}
	case "case", "case_match":
		value := w.field(n, "value")
		w.walk(value)
		for _, c := range namedChildren(n) {
			if value == nil || c.StartByte() != value.StartByte() {
				w.branch(c)
			}
		}
	case "for":
		w.walk(w.field(n, "value"))
		w.guarded(rubyBranchScope, func() {
			w.set(w.field(n, "pattern"), "", false)
			w.walk(w.field(n, "body"))
		})
	case "in_clause", "match_pattern", "test_pattern":
		w.forget(n)
		w.walkAll(n.Children())
	case "rescue_modifier":
		w.cond++
		w.walk(w.field(n, "body"))
		w.cond--
		w.branch(w.field(n, "handler"))
	case "begin":
		dead := w.dead
		w.cond++
		w.walkAll(n.Children())
		w.cond--
		w.dead = dead
	case "rescue", "ensure", "else":
		w.guarded(rubyBranchScope, func() {
			if kind == "rescue" {
				w.set(w.field(n, "variable"), "", false)
			}
			w.walkAll(n.Children())
		})
	case "binary":
		left, right := w.field(n, "left"), w.field(n, "right")
		w.walk(left)
		switch w.text(w.field(n, "operator")) {
		case "&&", "||", "and", "or":
			w.branch(right)
		case "<<":
			w.walk(right)
			w.set(left, "", false)
		case "=~":
			w.walk(right)
			if w.kind(left) == "regex" {
				w.forget(left)
			}
		default:
			w.walk(right)
		}
	case "unary":
		if w.text(w.field(n, "operator")) != "defined?" { // which does not run its operand
			w.walk(w.field(n, "operand"))
		}
	case "method", "singleton_method":
		cwd := w.cwd
		if w.chdirs {
			w.cwd = rubyCWD{unknown: true}
		}
		w.guarded(rubyMethodScope, func() {
			w.params(w.field(n, "parameters"))
			w.walk(w.field(n, "body"))
		})
		w.cwd = cwd
	case "class", "module", "singleton_class":
		defs := w.defs
		w.defs = w.classDefs[n.StartByte()]
		w.walk(w.field(n, "superclass"))
		w.guarded(rubyMethodScope, func() { w.walk(w.field(n, "body")) })
		w.defs = defs
	case "lambda":
		w.block(n, rubyDeferredScope)
	case "block", "do_block":
		w.block(n, rubyBlockScope)
	case "begin_block", "end_block":
		w.guarded(rubyDeferredScope, func() { w.walkAll(n.Children()) })
	default:
		w.walkAll(n.Children())
	}
}

// block walks a block or a lambda with its parameters unknown.
func (w *rubyWalker) block(n *gotreesitter.Node, kind rubyScopeKind) {
	if n == nil {
		return
	}
	w.guarded(kind, func() {
		if kind == rubyDeferredScope && w.chdirs {
			w.cwd = rubyCWD{unknown: true}
		}
		w.params(w.field(n, "parameters"))
		w.walk(w.field(n, "body"))
	})
}

// params makes the parameters of a method or block unknown in its scope.
func (w *rubyWalker) params(n *gotreesitter.Node) {
	for _, c := range namedChildren(n) {
		switch w.kind(c) {
		case "identifier":
			w.scope.vars.setVar(w.text(c), "", false, false)
		case "destructured_parameter":
			w.params(c)
		default:
			if name := w.field(c, "name"); name != nil {
				w.scope.vars.setVar(w.text(name), "", false, false)
			}
			w.walk(w.field(c, "value"))
		}
	}
}

// forget drops what the walk knows of each variable a pattern or a regular
// expression under n may assign.
func (w *rubyWalker) forget(n *gotreesitter.Node) {
	pending := []*gotreesitter.Node{n}
	for len(pending) > 0 && w.spend() {
		n := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		switch w.kind(n) {
		case "then":
			continue
		case "identifier", "hash_key_symbol":
			w.assign(w.text(n), "", false)
		case "regex":
			for _, part := range strings.Split(w.text(n), "(?<")[1:] {
				if name, _, ok := strings.Cut(part, ">"); ok {
					w.assign(name, "", false)
				}
			}
		}
		pending = append(pending, namedChildren(n)...)
	}
}

// Calls.

// rubyArgs are the arguments of a call.
type rubyArgs struct {
	items   []rubyItem // without hashes: the environment and the options
	options map[string]*gotreesitter.Node
	block   bool // has &block
}

func (w *rubyWalker) args(n *gotreesitter.Node) rubyArgs {
	a := rubyArgs{items: w.elements(n), options: map[string]*gotreesitter.Node{}}
	var option func(n *gotreesitter.Node)
	option = func(n *gotreesitter.Node) {
		for _, c := range namedChildren(n) {
			switch w.kind(c) {
			case "hash":
				option(c)
			case "pair":
				key := strings.Trim(w.text(w.field(c, "key")), ":\"'")
				a.options[key] = w.field(c, "value")
			case "block_argument":
				a.block = true
			}
		}
	}
	option(n)
	return a
}

// at is the plain string at position i.
func (a rubyArgs) at(i int) (string, bool) {
	if i >= len(a.items) || !a.items[i].ok || !rubyPlain(a.items[i].v) {
		return "", false
	}
	return a.items[i].v, true
}

// call walks one call: the receiver, the arguments, what it does, its block.
func (w *rubyWalker) call(n *gotreesitter.Node) {
	receiver, argNode, block := w.field(n, "receiver"), w.field(n, "arguments"), w.field(n, "block")
	method := w.text(w.field(n, "method"))
	w.walk(receiver)
	w.walk(argNode)
	if w.exhausted {
		return
	}
	args := w.args(argNode)
	sent := false
	for range 4 {
		if method != "send" && method != "__send__" && method != "public_send" || receiver == nil && w.defs[method] {
			break
		}
		if len(args.items) == 0 {
			break
		}
		name, ok := w.symbol(args.items[0].node)
		if w.kind(args.items[0].node) == "splat_argument" {
			name, ok = args.at(0)
		}
		if !ok {
			w.out.addDynamic(effects.DynamicComputedCall, method, w.line(n))
			break
		}
		method, args.items, sent = name, args.items[1:], true
	}
	class := w.class(receiver)
	if sent && (method == "system" || method == "spawn" || method == "eval" || method == "`" || method == "exec" && class != "") {
		class = "Kernel" // every object has its private methods, and send calls them
	}
	bare := class == "Kernel" || (receiver == nil || w.kind(receiver) == "self") && !w.defs[method]
	kind := rubyBlockScope
	if receiver == nil && rubyDeferred[method] || (class == "Proc" && method == "new") {
		kind = rubyDeferredScope
	}
	w.dynamicCall(n, receiver, method, class, bare, args)
	if !w.operation(n, class, method, bare, args, block, kind) {
		w.block(block, kind)
	}
	if rubyMutators[method] || strings.HasSuffix(method, "!") {
		switch w.kind(receiver) {
		case "identifier", "instance_variable", "global_variable":
			w.set(receiver, "", false)
		case "constant":
			if class == "" {
				w.set(receiver, "", false)
			}
		}
	}
	if bare && (rubyExits[method] || method == "exec") || class == "Process" && (method == "exec" || method == "exit" || method == "exit!" || method == "abort") {
		w.dead = true
	}
}

// dynamicCall reports code the program builds, and reads the code of an eval
// whose text is fixed.
func (w *rubyWalker) dynamicCall(n, receiver *gotreesitter.Node, method, class string, bare bool, args rubyArgs) {
	switch method {
	case "const_get":
		if len(args.items) > 0 {
			if _, ok := w.symbol(args.items[0].node); !ok {
				w.out.addDynamic(effects.DynamicComputedCall, method, w.line(n))
			}
		}
		return
	case "eval":
		of := w.text(receiver)
		if !bare && of != "binding" && of != "TOPLEVEL_BINDING" && of != "Kernel.binding" {
			return // redis.eval
		}
	case "instance_eval", "class_eval", "module_eval":
		if args.block || receiver == nil && w.defs[method] {
			return
		}
	default:
		return
	}
	if len(args.items) == 0 {
		return
	}
	w.usedDecode = false
	if code, ok := w.str(args.items[0].node); ok && w.usedDecode {
		w.out.addDynamic(effects.DynamicEval, method, w.line(n))
		if left := time.Until(w.deadline).Microseconds(); left > 0 {
			mergeDecodedEvalCollector(LangRuby, w.src, code, w.cond > 0 || w.dead, w.decodeDepth, uint64(left), &w.out)
		}
		return
	}
	if code, ok := args.at(0); !ok || !w.evalText(code, w.line(n)) {
		w.out.addDynamic(effects.DynamicEval, method, w.line(n))
	}
}

// evalText walks code as part of the program. It reports false when it cannot
// show what the code does.
func (w *rubyWalker) evalText(code string, line int) bool {
	left := time.Until(w.deadline).Microseconds()
	w.evals++
	if w.nesting+1 >= MaxDepth || w.evals > maxRubyEvals || left <= 0 || strings.ContainsRune(code, 0) {
		return false
	}
	inner := *w
	inner.evalLine, inner.newlines = line, nil
	inner.nesting++
	if stop := inner.run(code, uint64(left)); stop != StopNone || w.ambiguous {
		w.ambiguous = false // of code; the program itself is not ambiguous, or no walk runs
		return false
	}
	w.cwd, w.dead = inner.cwd, inner.dead
	return true
}
