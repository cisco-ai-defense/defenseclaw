// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"bytes"
	"net"
	"net/url"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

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
func extractRuby(src effects.CodeSource, timeoutMicros uint64) (reading effects.CodeReading) {
	// The program is untrusted: a panic here must not take the gateway down.
	defer func() {
		if recover() != nil {
			reading = effects.CodeReading{Language: LangRuby.String(), Stop: effects.CodeStopUnread}
		}
	}()
	w := &rubyWalker{
		rubyShared: &rubyShared{
			src: src, deadline: time.Now().Add(time.Duration(timeoutMicros) * time.Microsecond),
			assigns: map[string]int{}, idents: map[string]int{}, aliases: map[string]string{}, included: map[string]bool{}, mixedIn: map[string]bool{},
			consts: newConstScope(nil),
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
	src      effects.CodeSource
	out      opCollector
	deadline time.Time
	consts   *constScope // constants and globals: visible in every scope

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
	code     []byte
	lang     *gotreesitter.Language
	newlines []int
	evalLine int // line of the eval this text is in, else 0
	nesting  int
	depth    int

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
		v, _, ok := w.lookup(w.text(n))
		return v, ok
	case "global_variable":
		if name := w.text(n); w.assigns[name] == 1 {
			return w.consts.lookupSingle(name)
		}
	case "constant":
		name := w.text(n)
		if w.assigns[name] > 0 {
			if w.assigns[name] > 1 {
				return "", false
			}
			return w.consts.lookupSingle(name)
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

// rubyItem is one element of a list.
type rubyItem struct {
	v    string
	ok   bool
	node *gotreesitter.Node
}

// elements reads an array literal; an element that is not static is not ok.
func (w *rubyWalker) elements(n *gotreesitter.Node) []rubyItem {
	if w.kind(n) == "string_array" {
		words, ok := w.words(n)
		if !ok {
			return []rubyItem{{node: n}}
		}
		out := make([]rubyItem, 0, len(words))
		for _, word := range words {
			out = append(out, rubyItem{word, true, n})
		}
		return out
	}
	var out []rubyItem
	for _, c := range namedChildren(n) {
		switch w.kind(c) {
		case "comment", "hash", "pair", "hash_splat_argument", "block_argument":
		case "splat_argument":
			if inner := firstNamed(c); inner != nil {
				if w.class(inner) == "ARGV" && !w.argvUsed {
					for i := range w.src.Args {
						v, ok := w.argv(strconv.Itoa(i))
						out = append(out, rubyItem{v, ok, c})
					}
					continue
				}
				if v, ok := w.value(inner); ok {
					if items, isList := rubyItems(v); isList {
						for _, item := range items {
							out = append(out, rubyItem{item, true, c})
						}
						continue
					}
				}
			}
			out = append(out, rubyItem{node: c})
		default:
			v, ok := w.value(c)
			out = append(out, rubyItem{v, ok, c})
		}
	}
	return out
}

// masked is the text from start to end with each #{} or #$x replaced by
// NUL index NUL.
func (w *rubyWalker) masked(n *gotreesitter.Node, start, end int) (string, []*gotreesitter.Node) {
	var b strings.Builder
	var parts []*gotreesitter.Node
	var visit func(n *gotreesitter.Node)
	visit = func(n *gotreesitter.Node) {
		for _, c := range n.Children() {
			switch {
			case c == nil || int(c.StartByte()) < start || int(c.EndByte()) > end:
			case w.kind(c) == "interpolation" && c.IsNamed():
				b.Write(w.code[start:c.StartByte()])
				b.WriteString("\x00" + strconv.Itoa(len(parts)) + "\x00")
				parts = append(parts, c)
				start = int(c.EndByte())
			case w.kind(c) == "bare_string":
				visit(c)
			}
		}
	}
	visit(n)
	b.Write(w.code[start:end])
	return b.String(), parts
}

// join decodes masked text.
func (w *rubyWalker) join(masked string, parts []*gotreesitter.Node) (string, bool) {
	v, ok := "", true
	for i, piece := range strings.Split(masked, "\x00") {
		var next string
		var nok bool
		if i%2 == 0 {
			next, nok = rubyUnescape(piece)
		} else if index, err := strconv.Atoi(piece); err == nil && index < len(parts) {
			next, nok = w.interpolated(parts[index])
		}
		v, ok = w.add(v, ok, next, nok)
	}
	return v, ok
}

func (w *rubyWalker) interpolated(n *gotreesitter.Node) (string, bool) {
	switch parts := namedChildren(n); len(parts) {
	case 0:
		return "", true
	case 1:
		return rubyToS(w.value(parts[0]))
	}
	return "", false
}

// delimiters are the tokens around the text of a literal.
func (w *rubyWalker) delimiters(n *gotreesitter.Node) (open string, start, end int, ok bool) {
	children := n.Children()
	if len(children) < 2 {
		return "", 0, 0, false
	}
	first, last := children[0], children[len(children)-1]
	start, end = int(first.EndByte()), int(last.StartByte())
	return strings.TrimSpace(w.text(first)), start, end, start <= end && end <= len(w.code)
}

// literal reads "..", '..', %(..), %Q(..), %q(..), `..` and %x(..).
func (w *rubyWalker) literal(n *gotreesitter.Node) (string, bool) {
	open, start, end, ok := w.delimiters(n)
	if !ok {
		return "", false
	}
	if open == "'" || strings.HasPrefix(open, "%q") || open == "%x'" {
		return w.keep(rubyUnquote(string(w.code[start:end]), open[len(open)-1]))
	}
	masked, parts := w.masked(n, start, end)
	return w.join(masked, parts)
}

func rubyCloser(open byte) byte {
	switch open {
	case '(':
		return ')'
	case '[':
		return ']'
	case '{':
		return '}'
	case '<':
		return '>'
	}
	return open
}

// rubyUnquote decodes a single-quoted text: only \\ and the delimiters.
func rubyUnquote(s string, open byte) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '\\' || s[i+1] == open || s[i+1] == rubyCloser(open)) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// rubyUnescape decodes a double-quoted text. It is not static when Ruby
// refuses an escape, or when it decodes to a NUL.
func rubyUnescape(s string) (string, bool) {
	if !strings.Contains(s, `\`) {
		return s, true
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		i++
		if i >= len(s) {
			return "", false
		}
		if j := strings.IndexByte("ntrseabvf", s[i]); j >= 0 {
			b.WriteByte("\n\t\r \x1b\a\b\v\f"[j])
			continue
		}
		digits := func(base, most int) (uint64, bool) {
			end := i
			for end < len(s) && end < i+most && (s[end] >= '0' && s[end] <= '7' || base == 16 && strings.IndexByte("89abcdefABCDEF", s[end]) >= 0) {
				end++
			}
			n, err := strconv.ParseUint(s[i:end], base, 32)
			i = end - 1
			return n, err == nil && n != 0
		}
		switch c := s[i]; {
		case c == '\n':
		case c >= '0' && c <= '7':
			n, ok := digits(8, 3)
			if !ok || n > 0xff {
				return "", false
			}
			b.WriteByte(byte(n))
		case c == 'x':
			i++
			n, ok := digits(16, 2)
			if !ok {
				return "", false
			}
			b.WriteByte(byte(n))
		case c == 'u' && i+1 < len(s) && s[i+1] == '{':
			list, _, ok := strings.Cut(s[i+2:], "}")
			if !ok {
				return "", false
			}
			for _, hex := range strings.Fields(list) {
				n, err := strconv.ParseUint(hex, 16, 32)
				if err != nil || n == 0 || !utf8.ValidRune(rune(n)) {
					return "", false
				}
				b.WriteRune(rune(n))
			}
			i += 2 + len(list)
		case c == 'u':
			i++
			at := i
			n, ok := digits(16, 4)
			if !ok || i != at+3 || !utf8.ValidRune(rune(n)) {
				return "", false
			}
			b.WriteRune(rune(n))
		case c == 'c' || c == 'C' || c == 'M':
			return "", false // control and meta characters
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), true
}

// words reads %w(..) and %W(..).
func (w *rubyWalker) words(n *gotreesitter.Node) ([]string, bool) {
	open, start, end, ok := w.delimiters(n)
	if !ok || len(open) < 3 {
		return nil, false
	}
	plain := strings.HasPrefix(open, "%w")
	text, parts := string(w.code[start:end]), []*gotreesitter.Node(nil)
	if !plain {
		text, parts = w.masked(n, start, end)
	}
	var out []string
	for i := 0; i < len(text); {
		if strings.IndexByte(asciiSpace, text[i]) >= 0 {
			i++
			continue
		}
		var word strings.Builder
		for ; i < len(text) && strings.IndexByte(asciiSpace, text[i]) < 0; i++ {
			if text[i] == '\\' && i+1 < len(text) {
				// A blank after \ is part of the word.
				if i++; strings.IndexByte(asciiSpace, text[i]) < 0 {
					word.WriteByte('\\')
				}
			}
			word.WriteByte(text[i])
		}
		v, ok := rubyUnquote(word.String(), open[2]), true
		if !plain {
			v, ok = w.join(word.String(), parts)
		}
		if !ok || !rubyPlain(v) || len(out) >= 4096 {
			return nil, false
		}
		out = append(out, v)
	}
	return out, true
}

// heredoc reads the body of <<TAG, and removes the indentation of <<~TAG.
func (w *rubyWalker) heredoc(begin *gotreesitter.Node) (string, bool) {
	body := w.heredocs[begin.StartByte()]
	if body == nil {
		return "", false
	}
	_, quote, _, squiggly := rubyHeredoc(w.text(begin))
	masked, parts := w.masked(body, int(body.StartByte()), int(body.EndByte()))
	masked = strings.TrimPrefix(strings.TrimPrefix(masked, "\r"), "\n")
	masked = strings.TrimSuffix(masked, "\n")
	masked = masked[:strings.LastIndexByte(masked, '\n')+1] // the line of TAG
	if quote == '\'' && len(parts) > 0 {
		return "", false
	}
	if squiggly {
		if quote != '\'' && strings.Contains(masked, "\\\n") {
			return "", false // versions of Ruby differ on the indentation after it
		}
		masked = rubyDedent(masked)
	}
	if quote == '\'' {
		return w.keep(masked)
	}
	return w.join(masked, parts)
}

// rubyDedent removes the smallest indentation of the lines that are not blank.
// A tab goes to the next multiple of 8.
func rubyDedent(text string) string {
	lines := strings.SplitAfter(text, "\n")
	width := -1
	for _, line := range lines {
		rest := strings.TrimLeft(line, " \t")
		if strings.TrimRight(rest, "\r\n") == "" {
			continue
		}
		column := 0
		for _, c := range line[:len(line)-len(rest)] {
			if column++; c == '\t' {
				column = (column + 7) / 8 * 8
			}
		}
		if width < 0 || column < width {
			width = column
		}
	}
	if width <= 0 {
		return text
	}
	var b strings.Builder
	for _, line := range lines {
		column, i := 0, 0
		for ; i < len(line) && column < width && (line[i] == ' ' || line[i] == '\t'); i++ {
			next := column + 1
			if line[i] == '\t' {
				next = (next + 7) / 8 * 8
			}
			if next > width {
				break
			}
			column = next
		}
		b.WriteString(line[i:])
	}
	return b.String()
}

// callValue folds the calls whose result the program text fixes.
func (w *rubyWalker) callValue(n *gotreesitter.Node) (string, bool) {
	receiver, method := w.field(n, "receiver"), w.text(w.field(n, "method"))
	if w.field(n, "block") != nil {
		return "", false
	}
	args := w.field(n, "arguments")
	first := firstNamed(args)
	if receiver == nil {
		if method == "URI" {
			return w.uri(first)
		}
		return "", false
	}
	if rubyValueMethods[method] && (method != "join" || w.class(receiver) != "File") {
		v, ok := w.value(receiver)
		if method == "+" {
			b, bok := w.value(first)
			return w.add(v, ok, b, bok)
		}
		if items, isList := rubyItems(v); isList && method == "join" {
			sep, sepOK := "", true
			if first != nil {
				sep, sepOK = w.str(first)
			}
			if !sepOK {
				return "", false
			}
			return w.keep(strings.Join(items, sep))
		}
		if !ok || first != nil {
			return "", false
		}
		switch method {
		case "to_s", "to_str":
			return rubyToS(v, ok)
		case "dup", "clone", "itself", "freeze":
			return v, ok
		case "join":
			return "", false
		}
		if !rubyPlain(v) {
			return "", false
		}
		switch method {
		case "strip":
			v = strings.Trim(v, asciiSpace)
		case "lstrip":
			v = strings.TrimLeft(v, asciiSpace)
		case "rstrip":
			v = strings.TrimRight(v, asciiSpace)
		case "chomp":
			v = strings.TrimSuffix(strings.TrimSuffix(v, "\n"), "\r")
		}
		return v, true
	}
	switch method {
	case "host", "hostname", "port", "path", "request_uri":
		v, ok := w.value(receiver)
		if raw, isURI := strings.CutPrefix(v, rbURI); ok && isURI {
			return rubyURIPart(raw, method)
		}
		return "", false
	case "const_get":
		if name, ok := w.symbol(first); ok && w.class(receiver) != "" {
			name = strings.TrimPrefix(name, "::")
			if scope := w.class(receiver); scope != "Object" && scope != "Kernel" && scope != "Module" {
				name = scope + "::" + name
			}
			return rbClass + name, true
		}
		return "", false
	case "join", "expand_path", "absolute_path", "dirname", "home", "pwd", "getwd", "fetch", "first", "parse", "new":
	default:
		return "", false
	}
	switch w.class(receiver) + "." + method {
	case "File.join":
		return w.fileJoin(args)
	case "File.expand_path", "File.absolute_path":
		items := w.elements(args)
		if len(items) == 0 || len(items) > 2 || !items[0].ok || !rubyPlain(items[0].v) {
			return "", false
		}
		base, known := w.folder()
		if len(items) == 2 {
			if !items[1].ok || !rubyPlain(items[1].v) {
				return "", false
			}
			base, known = w.expand(items[1].v, base, known, method == "expand_path")
		}
		return w.expand(items[0].v, base, known, method == "expand_path")
	case "File.dirname":
		if v, ok := w.str(first); ok && v != "" && len(namedChildren(args)) == 1 {
			return path.Dir(v), true
		}
	case "Dir.home":
		if first == nil {
			return w.home()
		}
	case "Dir.pwd", "Dir.getwd":
		dir, known := w.folder()
		return dir, known && dir != ""
	case "ENV.fetch":
		if key, ok := w.str(first); ok && key == "HOME" {
			return w.home()
		}
	case "ARGV.fetch":
		if i, ok := w.str(first); ok {
			return w.argv(i)
		}
	case "ARGV.first":
		if first == nil {
			return w.argv("0")
		}
	case "URI.parse":
		return w.uri(first)
	case "Net::HTTP.new":
		if items := w.elements(args); len(items) > 0 {
			if host, ok := rubyHostPort(items, "80"); ok {
				return rbHTTP + host, true
			}
		}
	}
	return "", false
}

// symbol is a method or constant name given as a symbol or a string.
func (w *rubyWalker) symbol(n *gotreesitter.Node) (string, bool) {
	switch w.kind(n) {
	case "simple_symbol":
		return strings.TrimPrefix(w.text(n), ":"), true
	case "delimited_symbol":
		open, start, end, ok := w.delimiters(n)
		if !ok {
			return "", false
		}
		if strings.HasSuffix(open, "'") || strings.HasPrefix(open, "%s") {
			return rubyUnquote(string(w.code[start:end]), open[len(open)-1]), true
		}
		masked, parts := w.masked(n, start, end)
		v, ok := w.join(masked, parts)
		return v, ok && rubyPlain(v)
	case "call":
		if name := w.text(w.field(n, "method")); name == "to_sym" || name == "intern" {
			return w.str(w.field(n, "receiver"))
		}
	}
	return w.str(n)
}

// fileJoin is File.join. Unlike joinPathParts, which the other languages use, a
// part that starts with / does not replace the parts before it, and an empty
// first part is the root.
func (w *rubyWalker) fileJoin(args *gotreesitter.Node) (string, bool) {
	var parts []string
	known := true
	for _, it := range w.elements(args) {
		if !it.ok {
			known = false
			break
		}
		if items, isList := rubyItems(it.v); isList {
			parts = append(parts, items...)
		} else if rubyPlain(it.v) {
			parts = append(parts, it.v)
		} else {
			known = false
			break
		}
	}
	if len(parts) == 0 {
		return "", false
	}
	joined := parts[0]
	for _, p := range parts[1:] {
		switch {
		case strings.HasPrefix(p, "/"):
			joined = strings.TrimRight(joined, "/") + p
		case strings.HasSuffix(joined, "/"):
			joined += p
		default:
			joined += "/" + p
		}
		if len(joined) > maxRubyString {
			return "", false
		}
	}
	if !known {
		return w.keep(rbPrefix + strings.TrimRight(joined, "/") + "/")
	}
	return w.keep(joined)
}

func rubyAbsolute(p string) bool {
	return strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) || strings.HasPrefix(p, rbHome) ||
		len(p) > 2 && p[1] == ':' && (p[2] == '/' || p[2] == '\\')
}

// rubyClean is path.Clean; a path of Windows with \ stays as it is.
func rubyClean(p string) string {
	if rest, ok := strings.CutPrefix(p, rbHome+"/"); ok {
		switch rest = path.Clean(strings.TrimLeft(rest, "/")); {
		case rest == ".":
			return rbHome
		case rest == ".." || strings.HasPrefix(rest, "../"):
			return p // above a folder with no known path
		}
		return rbHome + "/" + rest
	}
	if strings.HasPrefix(p, rbHome) {
		return p
	}
	if p == "" || strings.Contains(p, `\`) {
		return p
	}
	return path.Clean(p)
}

// expand is File.expand_path(p, base).
func (w *rubyWalker) expand(p, base string, known, tilde bool) (string, bool) {
	switch {
	case tilde && (p == "~" || strings.HasPrefix(p, "~/")):
		home, ok := w.home()
		if home == rbHome {
			return rubyClean(rbHome + p[1:]), ok
		}
		return rubyClean(expandTilde(p, home)), ok
	case tilde && strings.HasPrefix(p, "~"):
		return "", false // the home folder of another user
	case rubyAbsolute(p):
		return rubyClean(p), true
	case !known:
		return "", false
	case base == "":
		return rubyClean(p), true // the walker of the call places it
	}
	return rubyClean(base + "/" + p), true
}

// folder is the working folder; "" when it is known only to the caller.
func (w *rubyWalker) folder() (string, bool) {
	switch {
	case w.cwd.unknown:
		return "", false
	case rubyAbsolute(w.cwd.dir):
		return w.cwd.dir, true
	case w.src.Foreign || w.src.CWD == "":
		return w.cwd.dir, true
	case w.cwd.dir == "":
		return w.src.CWD, true
	}
	return rubyClean(w.src.CWD + "/" + w.cwd.dir), true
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
		v, ok := w.value(right)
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

// Files.

// path is the spelling of a path the walker of the call places. A leading ~/
// is the home folder there and a folder called ~ for Ruby.
func (w *rubyWalker) path(v string) (string, bool) {
	if v == "" || !rubyPlain(v) {
		return "", false
	}
	if !rubyAbsolute(v) {
		if w.cwd.unknown {
			return "", false
		}
		if w.cwd.dir != "" {
			v = w.cwd.dir + "/" + v
		}
	}
	v = rubyClean(v)
	if rest, ok := strings.CutPrefix(v, rbHome); ok {
		if rest != "" && rest[0] != '/' || strings.ContainsRune(rest, 0) {
			return "", false
		}
		return "~" + rest, true
	}
	if strings.ContainsRune(v, 0) {
		return "", false
	}
	if v[0] == '~' {
		v = "./" + v
	}
	return v, true
}

// emit adds an operation at line. It is conditional in every construct that may
// skip it, and after code that leaves the program.
func (w *rubyWalker) emit(op effects.CodeOp, line int) {
	op.Line, op.Cond = line, w.cond > 0 || w.dead
	w.out.addOp(op)
}

// file adds one operation for each path of item: a string, or an array.
func (w *rubyWalker) file(kind effects.CodeOpKind, item rubyItem, data string, line int) {
	if !item.ok {
		if w.kind(item.node) == "array" {
			for _, it := range w.elements(item.node) {
				if it.ok && rubyPlain(it.v) {
					w.file(kind, it, data, line)
				}
			}
		}
		return
	}
	paths, isList := rubyItems(item.v)
	if !isList {
		paths = []string{item.v}
	}
	for _, v := range paths {
		if p, ok := w.path(v); ok {
			w.emit(effects.CodeOp{Kind: kind, Path: p, Data: data}, line)
		}
	}
}

// openMode is the operation of a mode: "r", "w", "a", File::WRONLY. ok is false
// when it is not static.
func (w *rubyWalker) openMode(args rubyArgs, at int) (effects.CodeOpKind, bool) {
	var node *gotreesitter.Node
	switch {
	case len(args.items) > at:
		node = args.items[at].node
	case args.options["mode"] != nil:
		node = args.options["mode"]
	case args.options["flags"] != nil:
		node = args.options["flags"]
	default:
		return effects.CodeOpFileRead, true
	}
	if mode, ok := w.str(node); ok && mode != "" && strings.ContainsRune("rwa", rune(mode[0])) {
		access, _, _ := strings.Cut(mode, ":")
		switch {
		case mode[0] == 'a':
			return effects.CodeOpFileAppend, true
		case mode[0] == 'w' || strings.Contains(access, "+"):
			return effects.CodeOpFileWrite, true
		}
		return effects.CodeOpFileRead, true
	}
	switch flags := w.text(node); w.kind(node) {
	case "nil":
		return effects.CodeOpFileRead, true
	case "integer":
		return effects.CodeOpFileRead, flags == "0"
	case "binary", "scope_resolution":
		switch {
		case strings.Contains(flags, "APPEND"):
			return effects.CodeOpFileAppend, true
		case strings.Contains(flags, "WRONLY") || strings.Contains(flags, "RDWR") || strings.Contains(flags, "CREAT") || strings.Contains(flags, "TRUNC"):
			return effects.CodeOpFileWrite, true
		case strings.Contains(flags, "RDONLY"):
			return effects.CodeOpFileRead, true
		}
	}
	return "", false
}

// operation adds the operations of one call. It reports true when it has walked
// the block.
func (w *rubyWalker) operation(n *gotreesitter.Node, class, method string, bare bool, args rubyArgs, block *gotreesitter.Node, kind rubyScopeKind) bool {
	line := w.line(n)
	first := rubyItem{}
	if len(args.items) > 0 {
		first = args.items[0]
	}
	if class == "" || class == "Kernel" {
		switch {
		case bare && w.included["FileUtils"] && (rubyDeletes[method] || rubyCopies[method] || method == "mv" || method == "move" || method == "cd" || method == "chdir"):
			class = "FileUtils"
		case bare && w.included["Open3"] && (rubyOpen3[method] || strings.HasPrefix(method, "pipeline")):
			class = "Open3"
		}
	}
	switch class {
	case "File", "IO":
		pipe, _ := args.at(0)
		if command, ok := strings.CutPrefix(pipe, "|"); ok && class == "IO" && (rubyReads[method] || method == "write" || method == "binwrite") {
			w.shell(command, args.options, line)
			return false
		}
		switch {
		case rubyReads[method]:
			w.file(effects.CodeOpFileRead, first, "", line)
		case method == "write" || method == "binwrite":
			op := effects.CodeOpFileWrite
			if args.options["mode"] != nil {
				if mode, ok := w.openMode(rubyArgs{options: args.options}, 0); ok && mode == effects.CodeOpFileAppend {
					op = mode
				}
			}
			data, _ := args.at(1)
			if strings.ContainsRune(data, 0) {
				data = ""
			}
			w.file(op, first, data, line)
		case method == "open" && class == "File", method == "new" && class == "File", method == "sysopen":
			if op, ok := w.openMode(args, 1); ok {
				w.file(op, first, "", line)
			}
		case method == "delete" || method == "unlink":
			for _, it := range args.items {
				w.file(effects.CodeOpFileDelete, it, "", line)
			}
		case method == "truncate":
			w.file(effects.CodeOpFileWrite, first, "", line)
		case method == "rename":
			w.copyCall(args, effects.CodeOpFileDelete, line)
		case method == "copy_stream":
			w.copyCall(args, effects.CodeOpFileRead, line)
		case method == "popen":
			w.popen(args, line)
		}
	case "Dir":
		switch method {
		case "delete", "rmdir", "unlink":
			w.file(effects.CodeOpFileDelete, first, "", line)
		case "chdir":
			return w.chdir(args, block, kind)
		}
	case "FileUtils":
		if v := args.options["noop"]; v != nil && w.text(v) != "false" && w.text(v) != "nil" {
			return false
		}
		switch {
		case rubyDeletes[method]:
			for _, it := range args.items {
				w.file(effects.CodeOpFileDelete, it, "", line)
			}
		case rubyCopies[method]:
			w.copyCall(args, effects.CodeOpFileRead, line)
		case method == "mv" || method == "move":
			w.copyCall(args, effects.CodeOpFileDelete, line)
		case method == "cd" || method == "chdir":
			return w.chdir(args, block, kind)
		}
	case "Open3":
		switch {
		case rubyOpen3[method]:
			w.command(args, line)
		case strings.HasPrefix(method, "pipeline"):
			for _, it := range args.items {
				w.command(rubyArgs{items: []rubyItem{it}, options: args.options}, line)
			}
		}
	case "Process", "PTY":
		if method == "spawn" || method == "exec" {
			w.command(args, line)
		}
	default:
		if bare {
			switch method {
			case "system", "exec", "spawn":
				w.command(args, line)
			case "`":
				if v, ok := args.at(0); ok {
					w.shell(v, nil, line)
				}
			case "open":
				w.openCall(args, w.openURI, line)
			}
		}
		w.netCall(n, class, method, args, line)
	}
	return false
}

// copyCall adds src and dst of a copy or a move.
func (w *rubyWalker) copyCall(args rubyArgs, src effects.CodeOpKind, line int) {
	if len(args.items) < 2 {
		return
	}
	w.file(src, args.items[0], "", line)
	w.file(effects.CodeOpFileWrite, args.items[1], "", line)
}

// openCall is Kernel#open and URI.open: a command, a URL or a file.
func (w *rubyWalker) openCall(args rubyArgs, remote bool, line int) {
	if len(args.items) == 0 {
		return
	}
	first := args.items[0]
	v, ok := args.at(0)
	if command, isPipe := strings.CutPrefix(v, "|"); ok && isPipe {
		if command != "-" {
			w.shell(command, args.options, line)
		}
		return
	}
	if u, ok := rubyURLValue(first); ok {
		if remote {
			w.http(u, line)
		}
		return
	}
	if op, modeOK := w.openMode(args, 1); ok && modeOK {
		w.file(op, first, "", line)
	}
}

// chdir moves the program to another folder, for its block when it has one.
func (w *rubyWalker) chdir(args rubyArgs, block *gotreesitter.Node, kind rubyScopeKind) bool {
	saved := w.cwd
	next := rubyCWD{unknown: true}
	if len(args.items) == 0 {
		if home, ok := w.home(); ok {
			next = rubyCWD{dir: home}
		}
	} else if v, ok := args.at(0); ok && v != "" {
		if rubyAbsolute(v) {
			next = rubyCWD{dir: rubyClean(v)}
		} else if !saved.unknown {
			if saved.dir != "" {
				v = saved.dir + "/" + v
			}
			next = rubyCWD{dir: rubyClean(v)}
		}
	}
	w.cwd = next
	if block != nil {
		w.block(block, kind)
		w.cwd = saved
		return true
	}
	if args.block {
		w.cwd = saved
	}
	return false
}

// Commands.

// rubyQuote is one shell word.
func rubyQuote(s string) string {
	if rest, ok := strings.CutPrefix(s, rbHome); ok && (rest == "" || rest[0] == '/') {
		if rest = strings.TrimLeft(rest, "/"); rest == "" {
			return "~"
		}
		return "~/" + rubyQuote(rest)
	}
	parts := strings.Split(s, rbHome)
	for i, p := range parts {
		if p != "" {
			parts[i] = "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
		}
	}
	return strings.Join(parts, `"$HOME"`)
}

// inFolder is the folder a child starts in, as a cd in front of its command.
func (w *rubyWalker) inFolder(options map[string]*gotreesitter.Node) string {
	cwd := w.cwd
	if node := options["chdir"]; node != nil {
		v, ok := w.str(node)
		switch {
		case !ok || v == "" || !rubyAbsolute(v) && cwd.unknown:
			cwd = rubyCWD{unknown: true}
		case rubyAbsolute(v) || cwd.dir == "":
			cwd = rubyCWD{dir: v}
		default:
			cwd = rubyCWD{dir: cwd.dir + "/" + v}
		}
	}
	switch {
	case cwd.unknown:
		return `cd "$ruby_chdir" && `
	case cwd.dir == "":
		return ""
	}
	return "cd " + rubyQuote(rubyClean(cwd.dir)) + " && "
}

// shell adds a command line sh runs.
func (w *rubyWalker) shell(command string, options map[string]*gotreesitter.Node, line int) {
	if strings.Trim(command, asciiSpace) == "" || !rubyPlain(command) {
		return
	}
	for _, blank := range []string{" ", "\t", "\n"} {
		command = strings.ReplaceAll(command, blank+rbHome, blank+"~")
	}
	if rest, ok := strings.CutPrefix(command, rbHome); ok {
		command = "~" + rest
	}
	command = w.inFolder(options) + strings.ReplaceAll(command, rbHome, "$HOME")
	if !strings.ContainsRune(command, 0) {
		w.emit(effects.CodeOp{Kind: effects.CodeOpShell, Shell: command}, line)
	}
}

// exec adds a program started without a shell. Its folder, or a home folder
// with no known path, has no place in an argv: a command line holds it then.
func (w *rubyWalker) exec(argv []string, options map[string]*gotreesitter.Node, line int) {
	if len(argv) == 0 || argv[0] == "" {
		return
	}
	words := strings.Join(argv, "\n")
	folder := w.inFolder(options)
	if folder == "" && !strings.ContainsRune(words, 0) {
		w.emit(effects.CodeOp{Kind: effects.CodeOpExec, Argv: argv}, line)
		return
	}
	quoted := make([]string, len(argv))
	for i, a := range argv {
		if quoted[i] = rubyQuote(a); a == "" {
			quoted[i] = "''"
		}
	}
	w.emit(effects.CodeOp{Kind: effects.CodeOpShell, Shell: folder + strings.Join(quoted, " ")}, line)
}

// command is system, exec, spawn and Open3: one string is for the shell, more
// are an argv, and [program, argv0] may come first.
func (w *rubyWalker) command(args rubyArgs, line int) {
	if len(args.items) == 0 || !args.items[0].ok {
		return
	}
	argv, isList := rubyItems(args.items[0].v)
	if !isList {
		v, ok := args.at(0)
		if !ok {
			return
		}
		if len(args.items) == 1 {
			w.shell(v, args.options, line)
			return
		}
		argv = []string{v}
	} else if len(argv) == 2 {
		argv = argv[:1]
	}
	// Ruby refuses an array of another length here; it is read as the argv it
	// was meant to be.
	argv = slices.Clone(argv)
	for i := range args.items[1:] {
		v, ok := args.at(i + 1)
		if !ok {
			return
		}
		argv = append(argv, v)
	}
	w.exec(argv, args.options, line)
}

// popen is IO.popen: a string is for the shell, an array is an argv.
func (w *rubyWalker) popen(args rubyArgs, line int) {
	if len(args.items) == 0 || !args.items[0].ok {
		return
	}
	if argv, isList := rubyItems(args.items[0].v); isList {
		w.exec(argv, args.options, line)
	} else if v, ok := args.at(0); ok && v != "-" {
		w.shell(v, args.options, line)
	}
}

// Network.

func rubyURL(s string) bool {
	scheme, rest, ok := strings.Cut(s, "://")
	return ok && rest != "" && (strings.EqualFold(scheme, "http") || strings.EqualFold(scheme, "https"))
}

// uri is the URI object of a string.
func (w *rubyWalker) uri(n *gotreesitter.Node) (string, bool) {
	v, ok := w.value(n)
	if strings.HasPrefix(v, rbURI) {
		return v, ok
	}
	if !ok || !rubyPlain(v) && !strings.HasPrefix(v, rbPrefix) {
		return "", false
	}
	return rbURI + v, true
}

// rubyURLValue is the URL an argument holds: a URI object or a string. It may
// start with rbPrefix.
func rubyURLValue(it rubyItem) (string, bool) {
	v := strings.TrimPrefix(it.v, rbURI)
	return v, it.ok && rubyURL(strings.TrimPrefix(v, rbPrefix))
}

// rubyURIPart is a part of a URI, as its methods give it.
func rubyURIPart(raw, part string) (string, bool) {
	known, partial := strings.CutPrefix(raw, rbPrefix)
	if partial {
		_, rest, ok := strings.Cut(known, "://")
		if !ok || !strings.ContainsAny(rest, "/?#") || part == "path" || part == "request_uri" {
			return "", false
		}
	}
	u, err := url.Parse(known)
	if err != nil || u.Host == "" {
		return "", false
	}
	switch part {
	case "host", "hostname":
		return u.Hostname(), true
	case "port":
		if u.Port() != "" {
			return u.Port(), true
		}
		switch strings.ToLower(u.Scheme) {
		case "https":
			return "443", true
		case "http":
			return "80", true
		}
		return "", false
	case "path":
		return u.Path, true
	}
	return u.RequestURI(), true
}

// http adds a request. Of a URL with an unknown end only the host is proved.
func (w *rubyWalker) http(raw string, line int) {
	if !strings.HasPrefix(raw, rbPrefix) {
		w.emit(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: raw}, line)
		return
	}
	host, ok := rubyURIPart(raw, "host")
	port, portOK := rubyURIPart(raw, "port")
	if ok && portOK {
		w.emit(effects.CodeOp{Kind: effects.CodeOpNetConnect, Host: net.JoinHostPort(host, port)}, line)
	}
}

// rubyHostPort joins a host and port given as arguments. A port that is not
// static is left out.
func rubyHostPort(items []rubyItem, port string) (string, bool) {
	if len(items) == 0 || !items[0].ok || !rubyPlain(items[0].v) || items[0].v == "" || strings.ContainsAny(items[0].v, "\x00/ ") {
		return "", false
	}
	if len(items) > 1 {
		port = ""
		if _, err := strconv.Atoi(items[1].v); err == nil && items[1].ok {
			port = items[1].v
		}
	}
	if port == "" {
		return items[0].v, true
	}
	return net.JoinHostPort(items[0].v, port), true
}

func (w *rubyWalker) connect(items []rubyItem, port string, line int) {
	if host, ok := rubyHostPort(items, port); ok {
		w.emit(effects.CodeOp{Kind: effects.CodeOpNetConnect, Host: host}, line)
	}
}

func (w *rubyWalker) netCall(n *gotreesitter.Node, class, method string, args rubyArgs, line int) {
	switch class {
	case "Net::HTTP":
		switch {
		case (rubyHTTPGets[method] || rubyHTTPPosts[method]) && len(args.items) > 0:
			if u, ok := rubyURLValue(args.items[0]); ok {
				w.http(u, line)
				return
			}
			if !rubyHTTPGets[method] {
				return
			}
			// get(host, path, port)
			host := []rubyItem{args.items[0], {v: "80", ok: true}}
			if len(args.items) > 2 {
				host[1] = args.items[2]
			}
			address, hostOK := rubyHostPort(host, "")
			target, pathOK := args.at(1)
			if hostOK && pathOK && strings.HasPrefix(target, "/") && !strings.ContainsRune(target, 0) {
				w.http("http://"+strings.TrimSuffix(address, ":80")+target, line)
			} else if len(args.items) > 1 {
				w.connect(host, "", line)
			}
		case method == "start":
			w.connect(args.items, "80", line)
		}
	case "URI", "OpenURI":
		if method == "open" || method == "open_uri" {
			w.openCall(args, true, line)
		}
	case "TCPSocket", "Socket":
		if len(args.items) > 1 && (method == "tcp" || class == "TCPSocket" && (method == "new" || method == "open")) {
			w.connect(args.items, "", line)
		}
	case "":
		if method != "open" && method != "read" && !rubyHTTPSends[method] {
			return
		}
		v, ok := w.value(w.field(n, "receiver"))
		if address, isHTTP := strings.CutPrefix(v, rbHTTP); ok && isHTTP && rubyHTTPSends[method] {
			w.emit(effects.CodeOp{Kind: effects.CodeOpNetConnect, Host: address}, line)
		} else if ok && strings.HasPrefix(v, rbURI) && (method == "open" || method == "read") {
			if u, ok := rubyURLValue(rubyItem{v: v, ok: true}); ok {
				w.http(u, line)
			}
		}
	}
}
