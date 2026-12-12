// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"

	"mvdan.cc/sh/v3/syntax"
)

// The read builtin as data (rel-1-0-10:GAP-2433, rel-1-0-6:GAP-1051). One
// model says which variables a call of read sets and to what, and every
// reader that follows a read uses it: the loop bindings and the statement
// reads of the simple-command walk, the certain bindings that end a loop
// word (simpleBinder.callBinds), the gateway here-string twin and the
// hookpaths loop writer. The option words are split by the one grammar of the
// builtin, hereDocBuiltinOptionTable["read"] (the union of the bash and zsh
// spellings); readOptionEffects says what each letter does to the value. A
// form the model does not read (a word made at run time, an array, a
// descriptor it cannot follow, a letter whose zsh meaning reads from
// elsewhere) is Unknown, with the reason: never a read that binds nothing.

// readEffect is what one option letter of read does to its values.
type readEffect uint8

const (
	// readKeeps leaves the values as they are: terminal-only options and the
	// bash prompt.
	readKeeps readEffect = iota
	// readRaw (-r) reads a backslash as an ordinary character.
	readRaw
	// readDelim (-d) ends the record at the first character of its value, a
	// NUL for the empty value.
	readDelim
	// readCount (-n) ends the record after that many characters.
	readCount
	// readExact (-N) reads that many characters: the delimiter and IFS are not
	// special.
	readExact
	// readTimeout (-t): bash reads nothing for 0; zsh tests for input first.
	readTimeout
	// readFD (-u) reads from that descriptor.
	readFD
	// readArray (-a in bash, -A in zsh) gives the fields to an array.
	readArray
	// readElsewhere takes the value from somewhere the model does not read.
	readElsewhere
	// readInvalid is a letter the shell does not have: the call fails.
	readInvalid
)

// readOptionEffect is the effect of one letter in bash and in zsh.
type readOptionEffect struct{ bash, zsh readEffect }

// readOptionEffects covers every letter of hereDocBuiltinOptionTable["read"]
// (TestReadOptionEffectsCoverTheGrammar).
var readOptionEffects = sync.OnceValue(func() map[byte]readOptionEffect {
	return map[byte]readOptionEffect{
		'r': {readRaw, readRaw},
		's': {readKeeps, readKeeps},
		// bash: readline at a terminal; zsh: echo the words and assign nothing.
		'e': {readKeeps, readElsewhere},
		'E': {readInvalid, readKeeps},
		'i': {readKeeps, readInvalid},
		// bash: a prompt; zsh: read from the coprocess.
		'p': {readKeeps, readElsewhere},
		'd': {readDelim, readDelim},
		// zsh: -n goes with -c or -l, the completion forms.
		'n': {readCount, readElsewhere},
		'N': {readExact, readInvalid},
		// zsh: -t takes an optional number of its own.
		't': {readTimeout, readElsewhere},
		'u': {readFD, readFD},
		'a': {readArray, readInvalid},
		'A': {readInvalid, readArray},
		'k': {readInvalid, readElsewhere},
		'c': {readInvalid, readElsewhere},
		'l': {readInvalid, readElsewhere},
		'q': {readInvalid, readElsewhere},
		'z': {readInvalid, readElsewhere},
	}
})

// ReadUnsetIFS stands for an IFS that is not set (space, tab and newline)
// where the model takes an IFS value: no IFS can hold a NUL.
const ReadUnsetIFS = "\x00"

// ShellFlavors is the set of shells a body may run in, where the read
// builtin, word expansion and pipelines differ (rel-1-0-10:GAP-2458,
// GAP-2459, GAP-2460). The top level of an action runs in the agent's own
// shell, which the hook does not know (bash on Linux, zsh by default on
// macOS): both. A nested body runs in the shell that starts it (FlavorsOf).
type ShellFlavors uint8

const (
	// FlavorBash is bash, also run as sh.
	FlavorBash ShellFlavors = 1 << iota
	// FlavorZsh is zsh in its own mode: the last name of read keeps a
	// trailing separator and REPLY is trimmed as a name is, an unquoted
	// parameter expansion is not split, the last stage of a pipeline runs
	// in the shell, mapfile, readarray and read -a do not exist, and printf
	// takes -v only with its name as a word of its own.
	FlavorZsh
)

// FlavorsOf returns the flavors of a body that the shell program
// interpreter runs, "" for the agent's own shell.
func FlavorsOf(interpreter string) ShellFlavors {
	switch path.Base(interpreter) {
	case "", ".":
		return FlavorBash | FlavorZsh
	case "zsh":
		return FlavorZsh
	}
	return FlavorBash
}

// Has reports whether the set holds flavor.
func (flavors ShellFlavors) Has(flavor ShellFlavors) bool { return flavors&flavor != 0 }

// Each returns the flavors of the set, bash first.
func (flavors ShellFlavors) Each() []ShellFlavors {
	out := make([]ShellFlavors, 0, 2)
	for _, flavor := range []ShellFlavors{FlavorBash, FlavorZsh} {
		if flavors.Has(flavor) {
			out = append(out, flavor)
		}
	}
	return out
}

// ReadCall is a call of the read builtin as the model reads it.
type ReadCall struct {
	// Names are the variables the call sets: its name operands, REPLY when it
	// has none, the array of -a or -A.
	Names []string
	// NameWords are the original name operands, including names the value
	// model cannot parse. A valued option such as -p is never a name operand.
	NameWords []*syntax.Word
	// Reply marks a call without name operands: REPLY takes the record as it
	// is, not split. Array marks -a or -A: Names[0] is the array.
	Reply, Array bool
	// OwnIFS marks an IFS prefix assignment (IFS=: read ...), with its value.
	// IFSUnknown marks one made at run time.
	OwnIFS, IFSUnknown bool
	IFS                string
	// FD is the descriptor read reads (-u), "0" for its standard input.
	FD string
	// Certain marks a call that sets its names whenever it reads a record:
	// only -r and -s among its options (a prompt, a timeout, a delimiter, a
	// count or a descriptor may end the read first, and zsh reads some
	// letters otherwise).
	Certain bool
	// Unknown is why the model cannot give the values, "" when it can. The
	// names then hold a value the walk does not know.
	Unknown string
	// Elsewhere marks a call that zsh reads from another source or does not
	// assign (-p, -t, -n, -e, -a): the values are bash's, and not certain.
	Elsewhere bool
	// ArrayOnly marks a bash read -a ARRAY whose only unknown is the array:
	// the statement reads of the walk give it the fields (ArrayFields).
	ArrayOnly bool
	raw       bool
	delim     rune
	count     int
	exact     bool
	// none marks a call that reads nothing (-t 0, -n 0).
	none bool
}

// ParseReadCall reads a call of read (also after builtin or command). ok is
// false for any other call.
func ParseReadCall(call *syntax.CallExpr) (read ReadCall, ok bool) {
	if call == nil || len(call.Args) == 0 {
		return ReadCall{}, false
	}
	at := 0
	for at < len(call.Args) {
		word, static := simpleStaticWord(call.Args[at], nil)
		if !static {
			return ReadCall{}, false
		}
		if word == "builtin" || word == "command" {
			at++
			continue
		}
		if word != "read" {
			return ReadCall{}, false
		}
		break
	}
	if at == len(call.Args) {
		return ReadCall{}, false
	}
	read = ReadCall{FD: "0", Certain: true, delim: '\n'}
	// other marks an unknown that is not the bash array (ArrayOnly).
	other := false
	unknown := func(reason string) {
		if read.Unknown == "" {
			read.Unknown = reason
		}
		other = other || reason != readArrayReason
		read.Certain = false
	}
	var prefixed []string
	for _, assign := range call.Assigns {
		if assign.Name == nil || assign.Name.Value != "IFS" {
			// TMOUT and the like change how read ends; zsh restores a
			// prefix that names one of the read's own variables.
			read.Certain = false
			if assign.Name != nil {
				prefixed = append(prefixed, assign.Name.Value)
			}
			continue
		}
		switch {
		case assign.Append || assign.Naked || assign.Array != nil || assign.Index != nil:
			unknown("IFS prefix")
		case assign.Value == nil:
			read.OwnIFS, read.IFS = true, ""
		default:
			value, static := simpleStaticWord(assign.Value, nil)
			if !static {
				unknown("IFS made at run time")
				read.IFSUnknown = true
			}
			read.OwnIFS, read.IFS = true, value
		}
	}
	spec := hereDocBuiltinOptionTable()["read"]
	options := true
	array := ""
	for index := at + 1; index < len(call.Args); index++ {
		word, static := simpleStaticWord(call.Args[index], nil)
		if !static {
			unknown("word made at run time")
			projection := projectPOSIXWord(call.Args[index])
			prefix := projection.staticPrefix
			firstValue := byte(0)
			if strings.HasPrefix(prefix, "-") {
				for i := 1; i < len(prefix); i++ {
					if strings.ContainsRune("aAptdnNui", rune(prefix[i])) {
						firstValue = prefix[i]
						break
					}
				}
			}
			many := false
			syntax.Walk(call.Args[index], func(node syntax.Node) bool {
				if param, ok := node.(*syntax.ParamExp); ok &&
					(param.Param != nil && param.Param.Value == "@" || unmodeledIndexLit(param.Index) == "@") {
					many = true
				}
				return true
			})
			if options && firstValue != 0 && firstValue != 'a' && firstValue != 'A' &&
				projection.Quote != QuoteNone && !many {
				// An attached run-time value of -p, -t and the other
				// valued options cannot be a target when it stays one word.
				options = false
				continue
			}
			options = false
			read.NameWords = append(read.NameWords, call.Args[index])
			continue
		}
		if options && word == "--" {
			options = false
			continue
		}
		if options && len(word) > 1 && word[0] == '-' {
			for at := 1; at < len(word); at++ {
				letter := word[at]
				effect, known := readOptionEffects()[letter]
				if !known || !strings.ContainsRune(spec.letters, rune(letter)) {
					unknown("option -" + string(letter))
					read.none = true
					continue
				}
				value, valueStatic, valued := "", true, strings.IndexByte(spec.valued, letter) >= 0
				if valued {
					switch {
					case at+1 < len(word):
						value = word[at+1:]
					case index+1 < len(call.Args):
						index++
						value, valueStatic = simpleStaticWord(call.Args[index], nil)
						if letter == 'a' || letter == 'A' {
							read.NameWords = append(read.NameWords, call.Args[index])
						}
					default:
						unknown("option -" + string(letter) + " without its value")
						read.none = true
					}
				}
				if name := read.apply(letter, effect, value, valueStatic, unknown); name != "" {
					array = name
				}
				if valued {
					break
				}
			}
			continue
		}
		options = false
		read.NameWords = append(read.NameWords, call.Args[index])
		if !simpleVariableName(word) {
			unknown("name " + word)
			continue
		}
		read.Names = append(read.Names, word)
	}
	switch {
	case array != "":
		// bash gives the fields to the array and ignores the names; zsh -A
		// takes the first name as the array.
		read.ArrayOnly = !other && len(read.Names) == 0
		read.Names, read.Array = append([]string{array}, read.Names...), true
	case len(read.Names) == 0:
		read.Names, read.Reply = []string{"REPLY"}, true
	}
	for _, name := range prefixed {
		if slices.Contains(read.Names, name) {
			// bash keeps the value read; zsh restores the prefix's.
			read.Elsewhere = true
		}
	}
	if read.OwnIFS && ReadIFSMixed(read.IFS) {
		read.Elsewhere = true
	}
	read.Certain = read.Certain && !read.Elsewhere
	return read, true
}

// ReadIFSMixed reports an IFS of whitespace and other characters, which
// bash and zsh split otherwise (zsh does not merge the whitespace around
// another separator): the bash values hold, not for certain.
func ReadIFSMixed(ifs string) bool {
	return ifs != ReadUnsetIFS && strings.ContainsAny(ifs, " \t\n") && strings.Trim(ifs, " \t\n") != ""
}

// apply adds what one option letter does; it returns the array an array
// option names.
func (read *ReadCall) apply(letter byte, effect readOptionEffect, value string, static bool, unknown func(string)) (array string) {
	if letter != 'r' && letter != 's' {
		read.Certain = false
	}
	switch {
	case effect.bash == readArray:
		// zsh has no -a: the read fails there and sets nothing.
		unknown(readArrayReason)
		read.Elsewhere = true
	case effect.zsh == readArray && effect.bash == readInvalid:
		unknown("array option -" + string(letter))
	case effect.zsh == readElsewhere && effect.bash == readInvalid:
		unknown("zsh option -" + string(letter))
	case effect.zsh == readElsewhere || effect.zsh == readArray:
		read.Elsewhere = true
	}
	semantic := effect.bash
	if semantic == readInvalid {
		semantic = effect.zsh
	}
	switch semantic {
	case readRaw:
		read.raw = true
	case readDelim:
		if !static {
			unknown("delimiter made at run time")
			break
		}
		read.delim = 0
		for _, char := range value {
			read.delim = char
			break
		}
	case readCount, readExact:
		count, err := strconv.Atoi(value)
		if !static || err != nil || count < 0 {
			unknown("count")
			break
		}
		read.count, read.exact = count, semantic == readExact
		read.none = read.none || count == 0
	case readTimeout:
		// bash -t 0 reads nothing; zsh -t tests for input and then reads it
		// (Elsewhere): the reading of the record is kept, not certain.
	case readFD:
		if _, err := strconv.Atoi(value); !static || err != nil {
			unknown("descriptor")
			break
		}
		read.FD = value
	case readArray:
		if static && simpleVariableName(value) {
			return value
		}
		unknown("array name")
	}
	return ""
}

// readArrayReason is the unknown of bash's read -a (ArrayOnly).
const readArrayReason = "array option -a"

// Binds reports whether the call can set its names: it reads a record.
func (read ReadCall) Binds() bool { return !read.none }

// readChar is one character of a record; quoted marks one a backslash
// quoted (read without -r), which is never a delimiter or IFS.
type readChar struct {
	char   rune
	quoted bool
}

// Readings returns the values the names take from input with ifs
// (ReadUnsetIFS for an unset IFS), one list per record, as bash reads them:
// each call of read, or each pass of a while read loop, takes the next
// record. The text after the last delimiter is a record too: read assigns it
// and fails, so a loop does not run its body with it, but no reading is lost
// by keeping it. At most limit records are read; truncated reports more.
func (read ReadCall) Readings(input, ifs string, limit int) (readings [][]string, truncated bool) {
	return read.ReadingsIn(FlavorBash, input, ifs, limit)
}

// ReadingsIn is Readings as the shell flavor reads the records: zsh keeps a
// trailing separator in the last name and trims REPLY as a name.
func (read ReadCall) ReadingsIn(flavor ShellFlavors, input, ifs string, limit int) (readings [][]string, truncated bool) {
	records, truncated := read.records(input, limit)
	for _, record := range records {
		readings = append(readings, read.values(record, ifs, flavor == FlavorZsh))
	}
	return readings, truncated
}

// ArrayFields returns the elements bash's read -a gives its array from the
// first record of input with ifs: every field of the record, split as the
// names are (IFS whitespace around at most one other IFS character is one
// separator, two other IFS characters in a row have an empty field between
// them, a separator at the end only ends the last field). ok is false for an
// input with no record.
func (read ReadCall) ArrayFields(input, ifs string) (fields []string, ok bool) {
	records, _ := read.records(input, 1)
	if len(records) == 0 {
		return nil, false
	}
	record := records[0]
	separator, white := readSeparators(ifs)
	at := 0
	skipWhite := func() {
		for at < len(record) && white(record[at]) {
			at++
		}
	}
	skipWhite()
	for at < len(record) {
		start := at
		for at < len(record) && !separator(record[at]) {
			at++
		}
		fields = append(fields, readText(record[start:at]))
		skipWhite()
		if at < len(record) && separator(record[at]) && !white(record[at]) {
			at++
			skipWhite()
		}
	}
	return fields, true
}

// records splits input into the records the call reads, at most limit.
func (read ReadCall) records(input string, limit int) (records [][]readChar, truncated bool) {
	if read.none {
		return nil, false
	}
	var record []readChar
	runes := []rune(input)
	add := func() bool {
		if len(records) == limit {
			truncated = true
			return false
		}
		records = append(records, record)
		record = nil
		return true
	}
	for at := 0; at < len(runes); at++ {
		char := runes[at]
		switch {
		case !read.raw && char == '\\':
			if at+1 == len(runes) {
				// A backslash at the end of the input quotes nothing.
				continue
			}
			at++
			if runes[at] == '\n' {
				// A backslash and a newline continue the record.
				continue
			}
			record = append(record, readChar{runes[at], true})
		case char == read.delim && !read.exact:
			if !add() {
				return records, truncated
			}
			continue
		default:
			record = append(record, readChar{char: char})
		}
		if read.count > 0 && len(record) == read.count && !add() {
			return records, truncated
		}
	}
	if len(record) != 0 {
		add()
	}
	return records, truncated
}

// readText is the text of the characters of a record.
func readText(chars []readChar) string {
	var out strings.Builder
	for _, char := range chars {
		out.WriteRune(char.char)
	}
	return out.String()
}

// readSeparators returns the tests for an IFS character and an IFS
// whitespace character of ifs (ReadUnsetIFS for an unset IFS); a quoted
// character is neither.
func readSeparators(ifs string) (separator, white func(readChar) bool) {
	if ifs == ReadUnsetIFS {
		ifs = " \t\n"
	}
	separator = func(char readChar) bool { return !char.quoted && strings.ContainsRune(ifs, char.char) }
	white = func(char readChar) bool {
		return separator(char) && (char.char == ' ' || char.char == '\t' || char.char == '\n')
	}
	return separator, white
}

// values splits one record into the values of the names, as bash does: each
// name but the last takes one field; the last takes the rest of the record
// without the IFS whitespace that ends it, or only the next field when
// nothing but one separator follows that field (bash's get_word_from_string:
// IFS whitespace, at most one other IFS character, IFS whitespace). REPLY and
// -N take the record as it is. zsh (rel-1-0-10:GAP-2460) keeps that
// separator in the last name and trims REPLY as it trims a name (zsh 5.9:
// IFS=: read u <<< "a:" sets u to "a:", where bash sets "a").
func (read ReadCall) values(record []readChar, ifs string, zsh bool) []string {
	text := readText
	out := make([]string, len(read.Names))
	if read.exact || read.Reply && !zsh {
		out[0] = text(record)
		return out
	}
	separator, white := readSeparators(ifs)
	at := 0
	skipWhite := func() {
		for at < len(record) && white(record[at]) {
			at++
		}
	}
	skipWhite()
	for index := 0; index < len(out)-1; index++ {
		start := at
		for at < len(record) && !separator(record[at]) {
			at++
		}
		out[index] = text(record[start:at])
		skipWhite()
		if at < len(record) && separator(record[at]) && !white(record[at]) {
			at++
			skipWhite()
		}
	}
	rest := record[at:]
	for len(rest) != 0 && white(rest[len(rest)-1]) {
		rest = rest[:len(rest)-1]
	}
	word := at
	for word < len(record) && !separator(record[word]) {
		word++
	}
	field := record[at:word]
	at = word
	skipWhite()
	if at < len(record) && separator(record[at]) && !white(record[at]) {
		at++
		skipWhite()
	}
	if at == len(record) && !zsh {
		rest = field
	}
	out[len(out)-1] = text(rest)
	return out
}

// ReadInput is the text a read consumes, as words the walk expands and the
// text between them. The zero ReadInput (Known false) is an input the model
// does not have: the hook's standard input, a file, a program.
type ReadInput struct {
	parts []readInputPart
	// Known reports an input the model reads.
	Known bool
	// Literal reports an input of literal words only.
	Literal bool
	// Stage and Program are the echo or printf call of a stage input: a
	// function of that name the action declares replaces it.
	Stage   *syntax.CallExpr
	Program string
}

type readInputPart struct {
	word *syntax.Word
	text string
	// echo marks a word echo writes: zsh echo reads a backslash in it as an
	// escape, so such a word is not read. option marks echo's first word,
	// which is an option when it starts with -.
	echo, option bool
	// argument marks a word of a stage's arguments: an unquoted expansion
	// splits into several arguments and globs. suffix is what printf writes
	// after each argument.
	argument bool
	suffix   string
	// lines allows a newline in the value (a here-document body); tabs strips
	// the leading tabs of each line (<<-).
	lines, tabs bool
}

// Text expands the input with value, the expansion of one word by the
// caller's walk, and ifs, the IFS of the shell where the stage runs
// (ReadUnsetIFS when it sets none): an unquoted expansion in a stage's
// arguments splits at it. known is false when a word has no static value,
// or a value echo or a glob would change.
func (input ReadInput) Text(value func(word *syntax.Word, lines bool) (string, bool), ifs string) (string, bool) {
	return input.TextIn(FlavorBash, value, ifs)
}

// TextIn is Text in a shell flavor: zsh does not split an unquoted
// parameter expansion, only a command substitution (rel-1-0-10:GAP-2460:
// X="x $USER"; printf '%s\n' $X writes one record in zsh).
func (input ReadInput) TextIn(flavor ShellFlavors, value func(word *syntax.Word, lines bool) (string, bool), ifs string) (string, bool) {
	if !input.Known {
		return "", false
	}
	var out strings.Builder
	for _, part := range input.parts {
		if part.word == nil {
			out.WriteString(part.text)
			continue
		}
		text, known := value(part.word, part.lines)
		if !known && part.argument && readUnquotedExpansion(part.word) {
			// An unquoted expansion whose value has IFS characters is several
			// words to the walk; the stage writes them as below.
			if joined := readJoinedWord(part.word); joined != nil {
				text, known = value(joined, part.lines)
			}
		}
		if !known || part.echo && strings.ContainsRune(text, '\\') || part.option && strings.HasPrefix(text, "-") {
			return "", false
		}
		if part.argument && strings.ContainsAny(text, "*?[") && !simpleQuotedWord(part.word) {
			// An unquoted glob makes the arguments the names it matches.
			return "", false
		}
		if part.argument && readUnquotedSplit(part.word, flavor == FlavorZsh) {
			// The shell splits an unquoted expansion into arguments at IFS:
			// printf writes each with its suffix, echo joins them with a
			// space.
			separators := ifs
			if separators == ReadUnsetIFS {
				separators = " \t\n"
			}
			if fields := strings.FieldsFunc(text, func(char rune) bool { return strings.ContainsRune(separators, char) }); len(fields) > 1 {
				separator := part.suffix
				if part.echo {
					separator = " "
				}
				text = strings.Join(fields, separator)
			}
		}
		if part.tabs {
			lines := strings.Split(text, "\n")
			for index := range lines {
				lines[index] = strings.TrimLeft(lines[index], "\t")
			}
			text = strings.Join(lines, "\n")
		}
		out.WriteString(text + part.suffix)
	}
	return out.String(), true
}

// SplitsUnquoted reports a stage argument with an expansion outside quotes:
// how many records it writes depends on the IFS where the stage runs.
func (input ReadInput) SplitsUnquoted() bool {
	for _, part := range input.parts {
		if part.argument && part.word != nil && readUnquotedExpansion(part.word) {
			return true
		}
	}
	return false
}

// readJoinedWord returns word in double quotes, the one value its
// expansion has before the shell splits it, for a word of plain literals
// and parameter expansions only; nil for any other word.
func readJoinedWord(word *syntax.Word) *syntax.Word {
	for _, part := range word.Parts {
		switch typed := part.(type) {
		case *syntax.Lit:
			if !simplePlainLiteral(typed.Value) {
				return nil
			}
		case *syntax.ParamExp:
		default:
			return nil
		}
	}
	return &syntax.Word{Parts: []syntax.WordPart{&syntax.DblQuoted{Left: word.Pos(), Right: word.End(), Parts: word.Parts}}}
}

// readUnquotedSplit reports a word with an expansion outside quotes that
// the shell splits into fields: in zsh only a command substitution.
func readUnquotedSplit(word *syntax.Word, zsh bool) bool {
	if !zsh {
		return readUnquotedExpansion(word)
	}
	for _, part := range word.Parts {
		if _, ok := part.(*syntax.CmdSubst); ok {
			return true
		}
	}
	return false
}

// readUnquotedExpansion reports a word with an expansion outside quotes,
// which the shell splits into fields.
func readUnquotedExpansion(word *syntax.Word) bool {
	for _, part := range word.Parts {
		switch part.(type) {
		case *syntax.ParamExp, *syntax.CmdSubst, *syntax.ArithmExp:
			return true
		}
	}
	return false
}

// simpleQuotedWord reports a word that is all quoted: a glob character in it
// is literal.
func simpleQuotedWord(word *syntax.Word) bool {
	for _, part := range word.Parts {
		switch part.(type) {
		case *syntax.SglQuoted, *syntax.DblQuoted:
		default:
			return false
		}
	}
	return len(word.Parts) != 0
}

// ReadInputOf returns the input of descriptor fd for a read whose own
// redirects are own, whose enclosing loop has the redirects around, and
// whose standard input is the pipeline stage pipe (nil for none). The last
// redirect of the descriptor wins, own before around; a descriptor no
// redirect names is the stage for 0 and unknown otherwise.
func ReadInputOf(own, around []*syntax.Redirect, pipe *syntax.Stmt, fd string) ReadInput {
	for _, redirs := range [][]*syntax.Redirect{own, around} {
		for index := len(redirs) - 1; index >= 0; index-- {
			redir := redirs[index]
			n := "0"
			if redir.N != nil {
				n = redir.N.Value
			}
			if n != fd {
				continue
			}
			switch redir.Op {
			case syntax.WordHdoc:
				return ReadInput{parts: []readInputPart{{word: redir.Word}, {text: "\n"}}, Known: true,
					Literal: simpleLiteralWord(redir.Word)}
			case syntax.Hdoc, syntax.DashHdoc:
				if redir.Hdoc == nil {
					return ReadInput{Known: true, Literal: true}
				}
				return ReadInput{parts: []readInputPart{{word: redir.Hdoc, lines: true, tabs: redir.Op == syntax.DashHdoc}},
					Known: true, Literal: simpleLiteralWord(redir.Hdoc)}
			case syntax.RdrIn:
				if redir.Word != nil && len(redir.Word.Parts) == 1 {
					if sub, ok := redir.Word.Parts[0].(*syntax.ProcSubst); ok && sub.Op == syntax.CmdIn && len(sub.Stmts) == 1 {
						return readStageInput(sub.Stmts[0])
					}
				}
				return ReadInput{}
			case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.RdrClob, syntax.DplOut:
				// Another direction of the same number: not this input.
				continue
			default:
				return ReadInput{}
			}
		}
	}
	if fd != "0" || pipe == nil {
		return ReadInput{}
	}
	return readStageInput(pipe)
}

// readStageInput returns what a static echo or printf stage writes: echo
// its words joined by a space and a newline, printf '%s\n' or '%s' each word
// with or without a newline. Any other stage is unknown.
func readStageInput(stage *syntax.Stmt) ReadInput {
	if stage == nil || stage.Negated || stage.Background || len(stage.Redirs) != 0 {
		return ReadInput{}
	}
	call, ok := stage.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) != 0 || len(call.Args) < 2 {
		return ReadInput{}
	}
	program, static := simpleStaticWord(call.Args[0], nil)
	if !static {
		return ReadInput{}
	}
	input := ReadInput{Known: true, Literal: true, Stage: call, Program: program}
	switch program {
	case "echo":
		// echo takes a leading -n, -e or -E as an option (readInputPart.option).
		for index, word := range call.Args[1:] {
			if index > 0 {
				input.parts = append(input.parts, readInputPart{text: " "})
			}
			input.parts = append(input.parts, readInputPart{word: word, echo: true, option: index == 0, argument: true})
			input.Literal = input.Literal && simpleLiteralWord(word)
		}
		input.parts = append(input.parts, readInputPart{text: "\n"})
	case "printf":
		format, static := simpleStaticWord(call.Args[1], nil)
		if !static || format != "%s\\n" && format != "%s" || len(call.Args) < 3 {
			return ReadInput{}
		}
		suffix := ""
		if format == "%s\\n" {
			suffix = "\n"
		}
		for _, word := range call.Args[2:] {
			input.parts = append(input.parts, readInputPart{word: word, argument: true, suffix: suffix})
			input.Literal = input.Literal && simpleLiteralWord(word)
		}
	default:
		return ReadInput{}
	}
	return input
}
