// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"path"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/odvcencio/gotreesitter"
)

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
	case "unpack1", "unpack":
		srcStr, ok1 := w.str(receiver)
		fmtStr, ok2 := w.str(first)
		if !ok1 || !ok2 {
			return "", false
		}
		var dec string
		var ok bool
		switch fmtStr {
		case "m", "m0":
			dec, ok = decodeBase64Literal(srcStr)
		case "H*":
			dec, ok = decodeHexLiteral(srcStr)
		}
		if !ok {
			return "", false
		}
		w.usedDecode = true
		if method == "unpack" {
			return w.keep(rubyList([]string{dec}))
		}
		return w.keep(dec)
	case "decode64", "strict_decode64", "urlsafe_decode64":
		if w.class(receiver) == "Base64" && first != nil {
			if lit, ok := w.str(first); ok {
				if dec, ok := decodeBase64Literal(lit); ok {
					w.usedDecode = true
					return w.keep(dec)
				}
			}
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
			return rubyDirname(v), true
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

// rubyDirname matches Ruby's 1-argument File.dirname on POSIX paths: trailing
// slashes are stripped (preserving "/" for all-slash strings) before splitting
// at the last slash, trailing slashes are stripped from the prefix, and
// multiple leading slashes collapse to "/".
func rubyDirname(v string) string {
	trimmed := strings.TrimRight(v, "/")
	if trimmed == "" {
		if v == "" {
			return "."
		}
		return "/"
	}
	i := strings.LastIndexByte(trimmed, '/')
	if i < 0 {
		return "."
	}
	dir := strings.TrimRight(trimmed[:i], "/")
	if dir == "" {
		return "/"
	}
	if strings.HasPrefix(dir, "//") {
		return "/" + strings.TrimLeft(dir, "/")
	}
	return dir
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
