// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"bytes"
	"sort"
	"strings"
	"time"

	"github.com/odvcencio/gotreesitter"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

// A static Ruby value is a string. One that is not plain text starts with a NUL
// tag: a body never holds a NUL, and a literal that decodes to one is not
// static.
const (
	rbHome   = "\x00~" // the home folder, when its path is not known here; anywhere in a string
	rbArray  = "\x00A" // an array: each element follows an rbSep
	rbURI    = "\x00U" // a URI object of the URL that follows
	rbHTTP   = "\x00H" // a Net::HTTP object for the host:port that follows
	rbClass  = "\x00C" // the class or module that follows
	rbPrefix = "\x00P" // a string that starts with what follows; the rest is not known
	rbSep    = "\x00,"
)

const (
	maxRubyDepth  = 5000 // tree levels the walk follows
	maxRubySteps  = 1_000_000
	maxRubyString = 64 << 10
	maxRubyFolded = 8 << 20 // bytes of all the strings built
	maxRubyEvals  = 16      // literal eval bodies parsed
)

func rubySet(words string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields(words) {
		set[w] = true
	}
	return set
}

var (
	// rubyCore are the classes and modules whose methods the walk reads. A
	// program that changes one of them proves nothing.
	rubyCore = rubySet("File IO Dir Kernel FileUtils Object BasicObject Module Class Process Open3 PTY URI OpenURI Net Net::HTTP TCPSocket Socket")
	// rubyReopeners change the class they are called on.
	rubyReopeners = rubySet("class_eval class_exec module_eval module_exec instance_eval instance_exec define_method define_singleton_method alias_method remove_method undef_method prepend include extend singleton_class")
	// rubyGlobals are the private methods of Kernel a top-level def replaces.
	rubyGlobals = rubySet("system exec spawn open eval send __send__ public_send instance_eval class_eval module_eval const_get URI `")
	// rubyValueMethods are the methods value() folds on strings and arrays.
	rubyValueMethods = rubySet("+ to_s to_str dup clone itself freeze strip lstrip rstrip chomp join")
	rubyMutators     = rubySet("<< []= replace concat prepend insert clear push append unshift pop shift delete delete_at delete_if keep_if fill force_encoding setbyte")
	rubyArgvReaders  = rubySet("first fetch empty? any? length size count each join inspect include? dup")
	rubyExits        = rubySet("exit exit! abort raise fail throw")
	rubyDeferred     = rubySet("lambda proc at_exit trap define_method define_singleton_method")

	rubyReads     = rubySet("read binread readlines foreach")
	rubyDeletes   = rubySet("rm rm_f rm_r rm_rf rmtree rmdir safe_unlink remove remove_file remove_dir remove_entry remove_entry_secure")
	rubyCopies    = rubySet("cp cp_r copy copy_file copy_entry install")
	rubyOpen3     = rubySet("capture2 capture2e capture3 popen2 popen2e popen3")
	rubyHTTPGets  = rubySet("get get_print get_response")
	rubyHTTPPosts = rubySet("post post_form put")
	rubyHTTPSends = rubySet("start request get get2 post post2 put patch delete head options send_request request_get request_post request_head request_put")
)

// extractRuby proves the operations of a Ruby program.
func extractRuby(src effects.CodeSource, timeoutMicros uint64) effects.CodeReading {
	return extractRubyDepth(src, timeoutMicros, 0)
}

func extractRubyDepth(src effects.CodeSource, timeoutMicros uint64, depth int) (reading effects.CodeReading) {
	// The program is untrusted: a panic here must not take the gateway down.
	defer func() {
		if recover() != nil {
			reading = effects.CodeReading{Language: LangRuby.String(), Stop: effects.CodeStopUnread}
		}
	}()
	w := &rubyWalker{
		rubyShared: &rubyShared{
			src: src, deadline: time.Now().Add(time.Duration(timeoutMicros) * time.Microsecond), decodeDepth: depth,
			assigns: map[string]int{}, idents: map[string]int{}, aliases: map[string]string{}, included: map[string]bool{}, mixedIn: map[string]bool{},
			decodedVars: map[string]bool{}, consts: newConstScope(nil),
		},
		scope: &rubyScope{kind: rubyMethodScope, vars: newConstScope(nil)},
	}
	stop := w.run(src.Code, timeoutMicros)
	reading = effects.CodeReading{Language: LangRuby.String(), Ops: w.out.ops, Dynamic: w.out.dynamic, Stop: mapStop(stop)}
	switch {
	case stop != StopNone:
		reading.Ops = nil
	case w.ambiguous:
		// The tree may not be what Ruby runs: nothing read from it counts.
		reading.Ops, reading.Dynamic, reading.Stop = nil, nil, effects.CodeStopUnread
	case w.exhausted:
		reading.Ops, reading.Stop = nil, effects.CodeStopLimit
	case w.reopened > 0:
		w.out.addDynamic(effects.DynamicComputedCall, "core_reopen", w.reopened)
		reading.Ops, reading.Dynamic, reading.Stop = nil, w.out.dynamic, effects.CodeStopUnread
	default:
		reading.Complete = true
	}
	return reading
}

// rubyShared is the state of a program and of the literal code it evals.
type rubyShared struct {
	src         effects.CodeSource
	out         opCollector
	deadline    time.Time
	decodeDepth int
	decodedVars map[string]bool
	consts      *constScope // constants and globals: visible in every scope

	steps, folded, evals int

	ambiguous bool // Ruby may read the text in another way than the grammar
	exhausted bool // a limit of the walk was reached
	reopened  int  // line where the program changes a core class, else 0

	assigns  map[string]int    // how often the text assigns or changes each name
	idents   map[string]int    // how often each name is used as a variable
	aliases  map[string]string // names assigned a class
	included map[string]bool   // modules included or extended
	mixedIn  map[string]bool   // Kernel methods some class or module of the program defines
	openURI  bool              // requires open-uri
	chdirs   bool              // calls Dir.chdir
	homeSet  bool              // may assign ENV["HOME"]
	argvUsed bool              // may change ARGV
}

type rubyScopeKind uint8

const (
	rubyMethodScope   rubyScopeKind = iota // sees no outer local variable
	rubyBlockScope                         // runs where it is written
	rubyDeferredScope                      // runs later: a lambda, at_exit
	rubyBranchScope                        // not a scope of Ruby: code that may not run
)

type rubyScope struct {
	parent *rubyScope
	kind   rubyScopeKind
	vars   *constScope
}

// rubyCWD is the working folder of the program: dir "" is the folder it
// started in.
type rubyCWD struct {
	dir     string
	unknown bool
}

// rubyWalker reads one program text.
type rubyWalker struct {
	*rubyShared
	code       []byte
	lang       *gotreesitter.Language
	newlines   []int
	evalLine   int // line of the eval this text is in, else 0
	nesting    int
	depth      int
	usedDecode bool

	heredocs  map[uint32]*gotreesitter.Node // by the start of <<TAG
	classDefs map[uint32]map[string]bool    // methods of a class, by its start

	scope *rubyScope
	defs  map[string]bool // methods the enclosing class defines
	cond  int
	dead  bool // the code before always leaves the program
	cwd   rubyCWD
}

// run parses code and walks it.
func (w *rubyWalker) run(code string, timeoutMicros uint64) StopReason {
	text := []byte(code)
	// The grammar only sees the end of a heredoc on a line that ends.
	if n := len(text); n > 0 && n < MaxBodyBytes && text[n-1] != '\n' {
		text = append(text, '\n')
	}
	tree, stop := parse(LangRuby, text, timeoutMicros)
	if tree != nil {
		defer tree.Release()
	}
	if stop != StopNone {
		return stop
	}
	w.code, w.lang = text, rubyGrammar().lang
	for i, c := range text {
		if c == '\n' {
			w.newlines = append(w.newlines, i)
		}
	}
	w.heredocs, w.classDefs = map[uint32]*gotreesitter.Node{}, map[uint32]map[string]bool{}
	w.scan(tree.RootNode())
	if !w.ambiguous {
		w.walk(tree.RootNode())
	}
	return StopNone
}

func (w *rubyWalker) kind(n *gotreesitter.Node) string { return nodeType(n, w.lang) }
func (w *rubyWalker) text(n *gotreesitter.Node) string { return nodeText(n, w.code) }
func (w *rubyWalker) field(n *gotreesitter.Node, name string) *gotreesitter.Node {
	return childByField(n, name, w.lang)
}

// line is nodeLine without reading the text again for each node.
func (w *rubyWalker) line(n *gotreesitter.Node) int {
	if w.evalLine > 0 {
		return w.evalLine
	}
	return 1 + sort.SearchInts(w.newlines, int(n.StartByte()))
}

// spend counts one step of the walk, and reports that it may go on.
func (w *rubyWalker) spend() bool {
	w.steps++
	if w.steps > maxRubySteps || w.depth > maxRubyDepth || w.steps%4096 == 0 && time.Now().After(w.deadline) {
		w.exhausted = true
	}
	return !w.exhausted
}

// The scan reads the whole tree once before the walk: what the text changes or
// defines anywhere, and where Ruby may read it in another way.

type rubyScanItem struct {
	node *gotreesitter.Node
	// class is the path of the enclosing class, "" at the top level. It is "?"
	// in the methods there.
	class string
	defs  map[string]bool
	// name marks an identifier that names a method, not a variable.
	name bool
	// bind marks the parts of a parameter list or an assigned list.
	bind bool
}

type rubyCallSite struct {
	name string
	arg  byte
}

func (w *rubyWalker) scan(root *gotreesitter.Node) {
	var heredocs, bodies []*gotreesitter.Node
	var sites []rubyCallSite
	var touched []string // names of changed classes
	var lines []int
	touch := func(n *gotreesitter.Node, names ...string) {
		for _, name := range names {
			if name != "" {
				touched, lines = append(touched, name), append(lines, w.line(n))
			}
		}
	}
	w.checkEncoding()
	pending := []rubyScanItem{{node: root}}
	for len(pending) > 0 {
		it := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		n := it.node
		children := n.Children()
		next := rubyScanItem{class: it.class, defs: it.defs, bind: it.bind}
		methodName := (*gotreesitter.Node)(nil)
		switch kind := w.kind(n); kind {
		case "comment":
			w.checkComment(n)
		case "uninterpreted":
			if t := w.text(n); t != "" && t[0] != '\n' && !strings.HasPrefix(t, "\r\n") {
				w.ambiguous = true
			}
		case "heredoc_beginning":
			heredocs = append(heredocs, n)
		case "heredoc_body":
			bodies = append(bodies, n)
		case "identifier":
			if name := w.text(n); !it.name {
				w.idents[name]++
				if it.bind {
					w.assigns[name]++
				}
			}
		case "constant", "global_variable", "instance_variable", "class_variable":
			name := w.text(n)
			if it.bind {
				w.assigns[name]++
				if kind == "constant" {
					touch(n, name)
				}
			}
			// $* is ARGV.
			w.argvUsed = w.argvUsed || name == "$*"
		case "regex":
			// (?<name>..) =~ assigns name.
			for _, part := range strings.Split(w.text(n), "(?<")[1:] {
				if name, _, ok := strings.Cut(part, ">"); ok {
					w.idents[name]++
					w.assigns[name]++
				}
			}
		case "method_parameters", "block_parameters", "lambda_parameters", "left_assignment_list", "exception_variable":
			next.bind = true
		case "keyword_pattern", "hash_pattern", "array_pattern", "find_pattern", "in_clause", "match_pattern", "test_pattern", "as_pattern":
			for _, c := range children {
				if k := w.kind(c); k == "identifier" || k == "hash_key_symbol" {
					w.idents[w.text(c)]++
					w.assigns[w.text(c)]++
				}
			}
		case "optional_parameter", "keyword_parameter":
			next.bind = false
			if name := w.field(n, "name"); name != nil {
				w.assigns[w.text(name)]++
			}
		case "class", "module", "singleton_class":
			nameNode := w.field(n, "name")
			if kind == "singleton_class" {
				nameNode = w.field(n, "value")
			}
			name := w.constPath(nameNode)
			touch(n, name)
			if name == "" {
				name = "?"
			}
			if it.class != "" && it.class != "?" {
				name = it.class + "::" + name
				touch(n, name)
			}
			next.class, next.defs, next.bind = name, map[string]bool{}, false
			w.classDefs[n.StartByte()] = next.defs
		case "method", "singleton_method":
			methodName = w.field(n, "name")
			name := w.text(methodName)
			w.defined(n, name, it.class, it.defs, touch)
			if kind == "singleton_method" {
				touch(n, w.constPath(w.field(n, "object")))
			}
			if it.class == "" {
				next.class = "?"
			}
			next.bind = false
		case "alias", "undef":
			for i, c := range children {
				if c.IsNamed() {
					if kind == "undef" || i == 1 {
						w.defined(n, strings.TrimPrefix(w.text(c), ":"), it.class, it.defs, touch)
					}
				}
			}
		case "for":
			w.bind(w.field(n, "pattern"))
		case "assignment", "operator_assignment":
			left, right := w.field(n, "left"), w.field(n, "right")
			w.bind(left)
			switch w.kind(left) {
			case "constant", "scope_resolution":
				if rubyCore[w.constPath(left)] && w.reopened == 0 {
					w.reopened = w.line(n)
				}
			}
			if target := w.constPath(right); target != "" && target != w.text(left) {
				w.aliases[w.text(left)] = target
			}
		case "binary":
			if w.text(w.field(n, "operator")) == "<<" {
				w.bind(w.field(n, "left"))
			}
		case "call":
			methodName = w.field(n, "method")
			name := w.text(methodName)
			receiver, args := w.field(n, "receiver"), w.field(n, "arguments")
			if site, ok := w.commandArg(args); ok {
				if site == 0 {
					w.ambiguous = true
				} else if receiver == nil {
					sites = append(sites, rubyCallSite{name, site})
				}
			}
			if rubyMutators[name] || strings.HasSuffix(name, "!") && len(name) > 1 {
				if !rubyCore[w.text(receiver)] { // File.delete changes no variable
					w.bind(receiver)
				}
			}
			target := w.constPath(receiver)
			first := w.symbolArg(args)
			if target != "" && (name == "send" || name == "__send__" || name == "public_send") && first != "" {
				name = first
			}
			switch {
			case rubyReopeners[name] && target != "":
				touch(n, target)
			case name == "const_set" || name == "remove_const":
				for c := range rubyCore {
					if strings.Contains(w.text(args), c) && (target == "Object" || target == "Kernel" || target == "") {
						touch(n, c)
					}
				}
			case name == "refine":
				touch(n, w.constPath(firstNamed(args)))
			}
			if receiver == nil {
				switch name {
				case "define_method", "alias_method", "define_singleton_method", "undef_method", "remove_method":
					w.defined(n, first, it.class, it.defs, touch)
				case "include", "extend", "prepend":
					for _, c := range namedChildren(args) {
						if module := w.constPath(c); module != "" && module != "FileUtils" && module != "Open3" && module != "Kernel" && it.class == "" {
							w.included["?"] = true
						} else if module != "" {
							w.included[module] = true
						}
					}
				case "require":
					w.openURI = w.openURI || strings.Contains(w.text(args), "open-uri")
				}
			}
			w.chdirs = w.chdirs || name == "chdir" || name == "cd"
			w.argvUsed = w.argvUsed || target == "ARGV" && !rubyArgvReaders[name]
			w.homeSet = w.homeSet || target == "ENV" && (name == "store" || name == "replace" || name == "update" || name == "merge!" || name == "delete" || name == "clear")
		case "argument_list":
			for _, c := range children {
				// OptionParser.parse!(ARGV) takes words out of it.
				w.argvUsed = w.argvUsed || w.kind(c) == "constant" && w.text(c) == "ARGV"
			}
		}
		if w.kind(n) == "binary" {
			w.checkOperator(n)
		}
		for i := len(children) - 1; i >= 0; i-- {
			if c := children[i]; c != nil && c.IsNamed() {
				child := next
				child.node = c
				child.name = methodName != nil && c.StartByte() == methodName.StartByte() && c.EndByte() == methodName.EndByte()
				pending = append(pending, child)
			}
		}
	}
	for _, s := range sites {
		// For a local variable `a /b` and `a <<b` are operators.
		if w.idents[s.name] > 0 {
			w.ambiguous = true
		}
	}
	for i, name := range touched {
		for range 4 {
			if rubyCore[name] && w.reopened == 0 {
				w.reopened = lines[i]
			}
			name = w.aliases[name]
		}
	}
	if w.included["?"] && len(w.mixedIn) > 0 && w.reopened == 0 {
		w.reopened = 1 // include M at the top level puts the methods of M before those of Kernel
	}
	w.pairHeredocs(heredocs, bodies)
}

func firstNamed(n *gotreesitter.Node) *gotreesitter.Node {
	for _, c := range namedChildren(n) {
		return c
	}
	return nil
}

// defined records a method the program defines, replaces or removes.
func (w *rubyWalker) defined(n *gotreesitter.Node, name, class string, defs map[string]bool, touch func(*gotreesitter.Node, ...string)) {
	if defs != nil {
		defs[name] = true
	}
	switch {
	case (class == "" || class == "?") && rubyGlobals[name]:
		touch(n, "Kernel")
	case class != "" && rubyGlobals[name]:
		w.mixedIn[name] = true
	}
	if (class == "String" || class == "Array" || class == "Symbol") && rubyValueMethods[name] {
		touch(n, "Kernel")
	}
}

// bind counts an assignment to, or a change of, what n names.
func (w *rubyWalker) bind(n *gotreesitter.Node) {
	switch w.kind(n) {
	case "identifier", "constant", "global_variable", "instance_variable", "class_variable":
		w.assigns[w.text(n)]++
	case "element_reference":
		object := w.field(n, "object")
		switch w.text(object) {
		case "ENV":
			key := strings.Trim(w.text(firstNamedAfter(n, object)), "\"'")
			w.homeSet = w.homeSet || !isRubyEnvName(key) || key == "HOME"
		case "ARGV":
			w.argvUsed = true
		default:
			w.bind(object)
		}
	}
}

func isRubyEnvName(s string) bool {
	return s != "" && strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_") == ""
}

func firstNamedAfter(n, skip *gotreesitter.Node) *gotreesitter.Node {
	for _, c := range namedChildren(n) {
		if skip == nil || c.StartByte() != skip.StartByte() {
			return c
		}
	}
	return nil
}

// symbolArg is the text of a first argument that is a plain symbol or string.
func (w *rubyWalker) symbolArg(args *gotreesitter.Node) string {
	n := firstNamed(args)
	switch w.kind(n) {
	case "simple_symbol":
		return strings.TrimPrefix(w.text(n), ":")
	case "string", "delimited_symbol":
		if parts := namedChildren(n); len(parts) == 1 && w.kind(parts[0]) == "string_content" {
			return w.text(parts[0])
		}
	}
	return ""
}

// constPath is the name a constant expression spells, without the :: or
// Object:: in front; "" for anything else. An identifier or global gives its
// own name, for rubyShared.aliases.
func (w *rubyWalker) constPath(n *gotreesitter.Node) string {
	for range 8 {
		switch w.kind(n) {
		case "constant", "identifier", "global_variable":
			return w.text(n)
		case "scope_resolution":
			name := strings.Join(strings.Fields(w.text(n)), "")
			name = strings.TrimPrefix(strings.TrimPrefix(name, "::"), "Object::")
			if strings.Trim(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_:") != "" {
				return ""
			}
			return name
		case "parenthesized_statements":
			parts := namedChildren(n)
			if len(parts) != 1 {
				return ""
			}
			n = parts[0]
		case "call":
			if w.text(w.field(n, "method")) != "const_get" {
				return ""
			}
			return strings.TrimPrefix(w.symbolArg(w.field(n, "arguments")), "::")
		default:
			return ""
		}
	}
	return ""
}

// commandArg looks at the first argument of a call without parentheses. ok is
// false when it cannot be an operator. Without a blank in front of it, it is
// one for Ruby: the result is 0.
func (w *rubyWalker) commandArg(args *gotreesitter.Node) (first byte, ok bool) {
	if args == nil {
		return 0, false
	}
	start := int(args.StartByte())
	if start <= 0 || start >= len(w.code) || !strings.ContainsRune("/%<?", rune(w.code[start])) {
		return 0, false
	}
	if !strings.ContainsRune(asciiSpace, rune(w.code[start-1])) {
		return 0, true
	}
	return w.code[start], true
}

// checkOperator finds `a /b`, `a %(b` and `a <<b` the grammar read as
// operators: when a is a method, Ruby reads the start of a literal.
func (w *rubyWalker) checkOperator(n *gotreesitter.Node) {
	op, left := w.field(n, "operator"), w.field(n, "left")
	start, end := int(op.StartByte()), int(op.EndByte())
	if start <= 0 || end >= len(w.code) || !strings.ContainsRune(asciiSpace, rune(w.code[start-1])) || strings.ContainsRune(asciiSpace, rune(w.code[end])) {
		return
	}
	next := w.code[end]
	switch w.text(op) {
	case "/":
	case "%":
		if next >= '0' && next <= '9' {
			return
		}
	case "<<":
		if !strings.ContainsRune("\"'`-~_", rune(next)) && (next|0x20 < 'a' || next|0x20 > 'z') {
			return
		}
	default:
		return
	}
	switch w.kind(left) {
	case "identifier":
		if w.assigns[w.text(left)] == 0 {
			w.ambiguous = true
		}
	case "call":
		if w.field(left, "arguments") == nil && w.field(left, "block") == nil {
			w.ambiguous = true
		}
	}
}

// checkEncoding looks for a magic comment: in Shift_JIS or UTF-7 the bytes of
// the text are other characters than the grammar saw.
func (w *rubyWalker) checkEncoding() {
	lines := bytes.SplitN(w.code, []byte("\n"), 3)
	for _, line := range lines[:min(2, len(lines))] {
		text := strings.ToLower(string(line))
		if !strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(text, "\uFEFF")), "#") {
			return
		}
		_, name, ok := strings.Cut(text, "coding")
		if !ok {
			continue
		}
		name = strings.TrimLeft(name, " \t")
		if name == "" || name[0] != ':' && name[0] != '=' {
			continue
		}
		name = strings.Trim(name[1:], " \t\"'")
		for _, good := range []string{"utf-8", "utf8", "ascii", "us-ascii", "binary"} {
			if strings.HasPrefix(name, good) && (len(name) == len(good) || !isRubyEnvName(name[len(good):len(good)+1])) {
				ok = false
			}
		}
		w.ambiguous = w.ambiguous || ok
	}
}

// checkComment finds a =begin comment that ends on another line for Ruby.
func (w *rubyWalker) checkComment(n *gotreesitter.Node) {
	text := w.text(n)
	if !strings.HasPrefix(text, "=begin") {
		return
	}
	lines := strings.Split(strings.TrimRight(text, "\r\n"), "\n")
	start := int(n.StartByte())
	if rest := lines[0][len("=begin"):]; rest != "" && !strings.ContainsRune(asciiSpace, rune(rest[0])) || start > 0 && w.code[start-1] != '\n' {
		w.ambiguous = true
	}
	for i, line := range lines[1:] {
		rest, ok := strings.CutPrefix(line, "=end")
		if ok && (rest == "" || strings.ContainsRune(asciiSpace, rune(rest[0]))) != (i == len(lines)-2) {
			w.ambiguous = true
		}
	}
	if !strings.HasPrefix(lines[len(lines)-1], "=end") {
		w.ambiguous = true
	}
}

// rubyHeredoc splits <<~"TAG".
func rubyHeredoc(begin string) (tag string, quote byte, dash, squiggly bool) {
	tag = strings.TrimPrefix(begin, "<<")
	squiggly = strings.HasPrefix(tag, "~")
	dash = squiggly || strings.HasPrefix(tag, "-")
	if dash {
		tag = tag[1:]
	}
	if tag != "" && strings.ContainsRune("\"'`", rune(tag[0])) {
		quote = tag[0]
		tag = strings.Trim(tag, string(rune(quote)))
	}
	return tag, quote, dash, squiggly
}

// pairHeredocs gives each <<TAG its body, and checks that the body ends where
// Ruby ends it.
func (w *rubyWalker) pairHeredocs(begins, bodies []*gotreesitter.Node) {
	if len(begins) != len(bodies) {
		w.ambiguous = true
		return
	}
	for i, begin := range begins {
		body := bodies[i]
		if begin.StartByte() > body.StartByte() {
			w.ambiguous = true // <<TAG inside the #{} of a heredoc
			return
		}
		tag, _, dash, _ := rubyHeredoc(w.text(begin))
		text := strings.TrimPrefix(strings.TrimPrefix(w.text(body), "\r"), "\n")
		lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
		for j, line := range lines {
			line = strings.TrimSuffix(line, "\r")
			if dash {
				line = strings.TrimLeft(line, asciiSpace)
			}
			if (line == tag) != (j == len(lines)-1) {
				w.ambiguous = true
				return
			}
		}
		w.heredocs[begin.StartByte()] = body
	}
}
