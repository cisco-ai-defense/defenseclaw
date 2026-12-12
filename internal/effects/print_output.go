// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effects

import "strings"

// The output grammar of printf, whose output the walker uses as the next
// command's input (exactOutput): what printf FORMAT [ARG...] prints is data,
// read once here, so a script piped from it is the same script as the
// here-string or here-document that spells it (rel-1-0-10 GAP-2334:
// printf "...\nw\n" | ed -s FILE wrote FILE while the call's stdin read as
// unknown). A form the closed grammar does not accept is not exact, as
// before: the consumer then reads an unknown script. echo -e is not read
// here: dash, macOS /bin/sh and /bin/echo print -e as text.

// printEscape reads the backslash escape at s[i] (s[i] == '\\') of a printf
// format: \\ \a \b \f \n \r \t \v and \NNN (one to three octal digits). It
// returns the byte, the length of the escape and false for any other escape,
// where implementations differ or the grammar does not read it (\" and \',
// an octal escape followed by a fourth octal digit, \c, \e, \x, \u, a
// trailing backslash, a NUL): those stay not exact.
func printEscape(s string, i int) (byte, int, bool) {
	if i+1 >= len(s) {
		return 0, 0, false
	}
	switch c := s[i+1]; c {
	case '\\':
		return '\\', 2, true
	case 'a':
		return '\a', 2, true
	case 'b':
		return '\b', 2, true
	case 'f':
		return '\f', 2, true
	case 'n':
		return '\n', 2, true
	case 'r':
		return '\r', 2, true
	case 't':
		return '\t', 2, true
	case 'v':
		return '\v', 2, true
	case '0', '1', '2', '3', '4', '5', '6', '7':
		v, n := 0, 1
		for n <= 3 && i+n < len(s) && s[i+n] >= '0' && s[i+n] <= '7' {
			v = v*8 + int(s[i+n]-'0')
			n++
		}
		// A NUL ends a name for ed and the other C-string readers, but not
		// for the shell's lexer: not exact.
		if v == 0 || v > 0xff || i+n < len(s) && s[i+n] >= '0' && s[i+n] <= '7' {
			return 0, 0, false
		}
		return byte(v), n, true
	}
	return 0, 0, false
}

// printfOutput is what printf FORMAT [ARG...] prints (POSIX printf): the
// format's escapes, %% and %s; the format is reused while arguments remain
// and it consumed at least one. Anything else (a width or precision, %b, %d
// and the other conversions, -v VAR, an option) is not exact.
func printfOutput(args []string) (string, bool) {
	return printfOutputWith(args, false)
}

func printfOutputWith(args []string, allowB bool) (string, bool) {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return "", false
	}
	format, rest := args[0], args[1:]
	var out strings.Builder
	for {
		used := 0
		for i := 0; i < len(format); i++ {
			switch c := format[i]; c {
			case '\\':
				b, n, ok := printEscape(format, i)
				if !ok {
					return "", false
				}
				out.WriteByte(b)
				i += n - 1
			case '%':
				if i+1 >= len(format) {
					return "", false
				}
				switch format[i+1] {
				case '%':
					out.WriteByte('%')
				case 's':
					if used < len(rest) {
						out.WriteString(rest[used])
					}
					used++
				case 'b':
					if !allowB {
						return "", false
					}
					if used < len(rest) {
						arg := rest[used]
						for j := 0; j < len(arg); j++ {
							if arg[j] == '\\' {
								if j+1 < len(arg) && arg[j+1] == 'c' {
									return out.String(), true
								}
								b, n, ok := printEscape(arg, j)
								if !ok {
									return "", false
								}
								out.WriteByte(b)
								j += n - 1
								continue
							}
							out.WriteByte(arg[j])
						}
					}
					used++
				default:
					return "", false
				}
				i++
			default:
				out.WriteByte(c)
			}
			if out.Len() > maxGrammarSource { // the text a format reuse may produce
				return "", false
			}
		}
		if used == 0 || used >= len(rest) {
			return out.String(), true
		}
		rest = rest[used:]
	}
}
