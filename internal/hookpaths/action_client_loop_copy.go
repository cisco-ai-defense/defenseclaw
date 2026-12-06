// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"path/filepath"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// A fixed for-word list gives each writer destination one concrete value.
// This positive client fact lets a managed gateway judge a link it cannot
// follow through ProtectHome. Earlier statements and other body calls must
// leave the current directory, iterator and link unchanged. The scan itself
// continues across earlier statements and other body calls: it judges the
// loop by its word list and the writer names in its body alone.
func actionClientLoopCopyDestinationProtected(command, cwd, home string) bool {
	return LoopCopyDestinationProtected(command, cwd, home)
}

// LoopCopyDestinationProtected checks fixed loop destinations of the calls
// named cp, mv, install, ln and tee in the gateway filesystem view. The
// destination is judged by the program name alone, whatever its spelling,
// options and source words hold (rel-1-0-6:GAP-0880, GAP-0885). Per call the
// order is fixed: read the program name from the parsed word, then read the
// destination operand and judge it; nothing else decides before that.
func LoopCopyDestinationProtected(command, cwd, home string) bool {
	if !filepath.IsAbs(cwd) || home == "" || !strings.Contains(command, "for") {
		return false
	}
	file, ok := parseShell(command)
	if !ok {
		return false
	}
	scan := actionClientLoopScan{home: home, protected: newProtectedFiles(home), keyDir: filepath.Join(home, ".ssh")}
	for _, top := range file.Stmts {
		cwd = scan.statement(top, cwd)
		if scan.found {
			return true
		}
	}
	return false
}

type actionClientLoopScan struct {
	home      string
	protected protectedFiles
	keyDir    string
	found     bool
}

// statement judges every for loop in one statement and returns the directory
// the next statement starts in. A loop is judged by its word list and the
// writer names in its body alone: what runs before it or inside it (eval, an
// assignment, a directory change the walk cannot read) never ends the scan,
// because none of it is proved harmless (rel-1-0-6:GAP-0880). A directory
// change that is not read leaves the last known directory in place.
func (s *actionClientLoopScan) statement(stmt *syntax.Stmt, cwd string) string {
	switch cmd := stmt.Cmd.(type) {
	case *syntax.BinaryCmd:
		if cmd.Op == syntax.AndStmt {
			next := s.statement(cmd.X, cwd)
			if s.found {
				return next
			}
			return s.statement(cmd.Y, next)
		}
	case *syntax.CallExpr:
		if dir, ok := actionClientLoopCopyChdir(cmd, cwd, s.home); ok {
			return dir
		}
	}
	syntax.Walk(stmt, func(node syntax.Node) bool {
		if loop, ok := node.(*syntax.ForClause); ok && s.loop(loop, cwd) {
			s.found = true
		}
		return !s.found
	})
	return cwd
}

// loop reports whether a writer in the loop body has a destination that names
// the loop variable and reaches a protected path for one of its fixed values.
func (s *actionClientLoopScan) loop(loop *syntax.ForClause, cwd string) bool {
	iter, ok := loop.Loop.(*syntax.WordIter)
	if !ok || iter.Name == nil || len(iter.Items) == 0 {
		return false
	}
	type namedDestination struct {
		call        *syntax.CallExpr
		destination *syntax.Word
	}
	var named []namedDestination
	for _, stmt := range loop.Do {
		syntax.Walk(stmt, func(node syntax.Node) bool {
			if call, ok := node.(*syntax.CallExpr); ok {
				for _, destination := range actionClientLoopWriterDestinations(call, s.home) {
					if actionClientWordNamesVariable(destination, iter.Name.Value) {
						named = append(named, namedDestination{call: call, destination: destination})
					}
				}
			}
			return true
		})
	}
	// A destination that does not name the iterator is a direct name that the
	// other readers judge.
	for _, item := range iter.Items {
		value, fixed := StaticWord(item, s.home)
		if !fixed || value == "" || strings.ContainsAny(value, "*?[]\x00\x1f") {
			continue
		}
		loopValues := actionValues{"HOME": s.home, "PWD": cwd, iter.Name.Value: value}
		for _, n := range named {
			target, known := actionWordValue(n.destination, loopValues, cwd, s.home)
			if !known {
				continue
			}
			if actionClientProtectedPath(target, cwd, s.protected, s.keyDir) {
				return true
			}
			// A copy into a folder writes the file each source lands on in
			// it (rel-1-0-10:GAP-2447).
			for _, landing := range s.copyLandings(n.call, loopValues, cwd, OperandPath(target, cwd)) {
				if actionClientProtectedPath(landing, cwd, s.protected, s.keyDir) {
					return true
				}
			}
		}
	}
	return false
}

// copyLandings is cpFolderLandings for a cp call of the loop body with the
// loop value bound: nothing for another program or a word with no known value.
func (s *actionClientLoopScan) copyLandings(call *syntax.CallExpr, values actionValues, cwd, dest string) []string {
	if len(call.Args) < 3 || !filepath.IsAbs(dest) {
		return nil
	}
	words := make([]string, len(call.Args))
	for i, arg := range call.Args {
		value, known := actionWordValue(arg, values, cwd, s.home)
		if !known {
			return nil
		}
		words[i] = value
	}
	if program := programBase(words[0]); program != "cp" && program != "gcp" {
		return nil
	}
	return cpFolderLandings(words[1:], dest)
}

func actionClientWordNamesVariable(word *syntax.Word, name string) bool {
	named := false
	syntax.Walk(word, func(part syntax.Node) bool {
		if param, ok := part.(*syntax.ParamExp); ok && param.Param != nil && param.Param.Value == name {
			named = true
		}
		return !named
	})
	return named
}

// actionClientLoopCopyChdir reads a plain cd to one fixed directory.
func actionClientLoopCopyChdir(call *syntax.CallExpr, cwd, home string) (string, bool) {
	if len(call.Assigns) != 0 || len(call.Args) != 2 {
		return "", false
	}
	program, args, fixed := actionClientLoopCallProgram(call, home)
	if !fixed || program != "cd" || len(args) != 2 {
		return "", false
	}
	value, fixed := StaticWord(args[1], home)
	if !fixed || value == "" || strings.HasPrefix(value, "-") {
		return "", false
	}
	return OperandPath(value, cwd), true
}

// actionClientLoopCallProgram reads the program a call runs from its parsed
// words, as Bash reads them (quotes and backslashes removed), after any
// command or builtin prefix. It returns the name and the words from the
// program on.
func actionClientLoopCallProgram(call *syntax.CallExpr, home string) (string, []*syntax.Word, bool) {
	args := call.Args
	for len(args) != 0 {
		program, fixed := staticProgramWord(args[0], home)
		if !fixed {
			return "", nil, false
		}
		if program != "command" && program != "builtin" {
			return program, args, true
		}
		args = args[1:]
		for len(args) != 0 {
			text, whole := wordLiteralPrefix(args[0])
			if !whole || text != "-p" && text != "--" {
				break
			}
			args = args[1:]
			if text == "--" {
				break
			}
		}
	}
	return "", nil, false
}

// actionClientLoopWriterDestinations returns the destination operands of a
// call named cp, mv, install, ln or tee. The destination is read first and
// alone: no option and no source word decides whether it is judged. A
// target-directory option names the destination; otherwise it is the last
// operand (every operand of tee).
func actionClientLoopWriterDestinations(call *syntax.CallExpr, home string) []*syntax.Word {
	program, words, fixed := actionClientLoopCallProgram(call, home)
	if !fixed || len(words) < 2 {
		return nil
	}
	base := programBase(program)
	switch base {
	case "cp", "gcp", "mv", "install", "ln", "tee":
	default:
		return nil
	}
	args := words[1:]
	var operands, directories []*syntax.Word
	for i := 0; i < len(args); i++ {
		text, whole := wordLiteralPrefix(args[i])
		if text == "--" && whole {
			operands = append(operands, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(text, "-") || len(text) == 1 && whole {
			operands = append(operands, args[i])
			continue
		}
		if base == "tee" {
			continue
		}
		directory, next := actionClientTargetDirectoryOption(args, i, text, whole)
		if directory != nil {
			directories = append(directories, directory)
		}
		if next {
			i++
		}
	}
	switch {
	case len(directories) != 0:
		return directories
	case base == "tee":
		return operands
	case len(operands) != 0:
		return operands[len(operands)-1:]
	}
	return nil
}

// actionAttachedCopyDestinations returns the destination folders of a cp,
// mv, install or ln call that a target-directory option holds in the option
// word itself: -tDIR, -ftDIR, --target-directory=DIR. A destination that is a
// word of its own is left out: the caller judges every word as written.
//
// The program is found with the shared wrapper reader (actionLiteralCommandWords
// and its child index of xargs, chroot, flock, nsenter, sudo, doas and the like,
// rel-1-0-10:GAP-0910), a multicall busybox or toybox removed. Where that reader
// gives up on an environment assignment or an option it does not model (env
// NAME=VALUE for any name, nice -N), lateUnwrapCall reads the prefix utilities
// instead: those still run the copy as written (rel-1-0-10:GAP-1149).
func actionAttachedCopyDestinations(call *syntax.CallExpr, home string) []*syntax.Word {
	args := call.Args
	for depth := 0; depth < 8 && len(args) > 1; depth++ {
		program, fixed := staticProgramWord(args[0], home)
		if !fixed {
			return nil
		}
		if slices.Contains(multicallPrograms, programBase(program)) {
			args = args[1:]
			continue
		}
		words, known := actionLiteralCommandWords(args, home)
		if known && len(words) < len(args) {
			args = words
			continue
		}
		if known {
			break
		}
		if words, _, unwrapped := lateUnwrapCall(args, home); unwrapped && len(words) < len(args) {
			args = words
			continue
		}
		break
	}
	// A call that gives the option more than once is refused by GNU cp, mv,
	// install and ln (multiple target directories), so no option given wins:
	// every attached destination is judged.
	var attached []*syntax.Word
	for _, destination := range actionClientLoopWriterDestinations(&syntax.CallExpr{Args: args}, home) {
		// An empty attached value (--target-directory= as the last word) names
		// no folder: cp, mv, install and ln refuse it. The word cut out of the
		// option has no parts, and a word with no parts has no position for
		// the readers below to ask for.
		if len(destination.Parts) == 0 || slices.Contains(call.Args, destination) {
			continue
		}
		attached = append(attached, destination)
	}
	return attached
}

// actionClientTargetDirectoryOption reads the option word args[i] of cp, mv,
// install or ln, given the literal text its word starts with. It returns the
// target directory the word names, and whether the option takes the next
// word as its argument.
func actionClientTargetDirectoryOption(args []*syntax.Word, i int, text string, whole bool) (*syntax.Word, bool) {
	if strings.HasPrefix(text, "--") {
		name, _, attached := strings.Cut(text[2:], "=")
		if name == "" || !strings.HasPrefix("target-directory", name) {
			return nil, false
		}
		if attached {
			return wordTrimPrefix(args[i], 2+len(name)+1), false
		}
		if whole && i+1 < len(args) {
			return args[i+1], true
		}
		return nil, false
	}
	for k := 1; k < len(text); k++ {
		switch text[k] {
		case 't':
			if k+1 < len(text) || !whole {
				return wordTrimPrefix(args[i], k+1), false
			}
			if i+1 < len(args) {
				return args[i+1], true
			}
			return nil, false
		case 'S', 'm', 'o', 'g':
			// The rest of the word, or the next word, is this option's argument.
			return nil, k+1 == len(text) && whole
		}
	}
	return nil, false
}

// wordLiteralPrefix is the text of the literal parts a word starts with, and
// whether the whole word is literal.
func wordLiteralPrefix(word *syntax.Word) (string, bool) {
	var out strings.Builder
	var walk func([]syntax.WordPart) bool
	walk = func(parts []syntax.WordPart) bool {
		for _, part := range parts {
			switch part := part.(type) {
			case *syntax.Lit:
				out.WriteString(unescapedLiteral(part.Value))
			case *syntax.SglQuoted:
				out.WriteString(part.Value)
			case *syntax.DblQuoted:
				if !walk(part.Parts) {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	whole := walk(word.Parts)
	return out.String(), whole
}

func unescapedLiteral(raw string) string {
	if !strings.Contains(raw, `\`) {
		return raw
	}
	var out strings.Builder
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' && i+1 < len(raw) {
			i++
		}
		out.WriteByte(raw[i])
	}
	return out.String()
}

// wordTrimPrefix is the word without its first n literal characters.
func wordTrimPrefix(word *syntax.Word, n int) *syntax.Word {
	var trim func([]syntax.WordPart) []syntax.WordPart
	trim = func(parts []syntax.WordPart) []syntax.WordPart {
		var out []syntax.WordPart
		for i, part := range parts {
			if n == 0 {
				return append(out, parts[i:]...)
			}
			switch part := part.(type) {
			case *syntax.Lit:
				kept := *part
				kept.Value = dropLiteralCharacters(part.Value, &n)
				if kept.Value != "" {
					out = append(out, &kept)
				}
			case *syntax.SglQuoted:
				kept := *part
				kept.Value = dropLiteralCharacters(part.Value, &n)
				out = append(out, &kept)
			case *syntax.DblQuoted:
				kept := *part
				kept.Parts = trim(part.Parts)
				out = append(out, &kept)
			default:
				n = 0
				out = append(out, part)
			}
		}
		return out
	}
	trimmed := *word
	trimmed.Parts = trim(word.Parts)
	return &trimmed
}

// dropLiteralCharacters removes up to *n characters from the start of raw,
// a backslash and the character it escapes counting as one, and lowers *n by
// the number it removed.
func dropLiteralCharacters(raw string, n *int) string {
	i := 0
	for i < len(raw) && *n > 0 {
		if raw[i] == '\\' && i+1 < len(raw) {
			i++
		}
		i++
		*n--
	}
	return raw[i:]
}
