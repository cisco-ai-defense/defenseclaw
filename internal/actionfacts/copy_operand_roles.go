// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import "strings"

// CopyOperandRoles reads the words after a cp, mv, install or ln program word
// and tells which word names the destination. The program is required because
// --strip- takes a value for install but not for cp or mv. Every spelling of the
// target-directory option counts: -t DIR, -tDIR, a short cluster that ends in
// t (-at DIR) or holds it (-atDIR), --target-directory DIR, --target-directory=DIR
// and any unambiguous abbreviation of it; the last one given wins. Without one
// the destination is the last operand. A word is an option when it starts with
// a dash and no effective "--" came before it. A value-taking option may
// consume a word spelled "--" without ending option parsing. A word with no
// static spelling is passed as the text it is written with, so only its first
// characters matter.
//
// destination is the index of the word that is the destination (the value of
// a separate target-directory option, else the last operand), or -1 when the
// value is attached to an option word (it is returned in attached) or the call
// has no operand. option[index] is true for an option word.
func CopyOperandRoles(program string, words []string) (destination int, attached string, option []bool) {
	option = make([]bool, len(words))
	destination = -1
	targetGiven, optionsDone, last := false, false, -1
	for index := 0; index < len(words); index++ {
		word := words[index]
		if optionsDone || len(word) < 2 || word[0] != '-' {
			last = index
			continue
		}
		option[index] = true
		if word == "--" {
			optionsDone = true
			continue
		}
		value, attachedValue, target := copyOptionTarget(word)
		if !target {
			if copyOptionConsumesNext(program, word) && index+1 < len(words) {
				index++
				option[index] = true
			}
			continue
		}
		if targetGiven && destination >= 0 {
			option[destination] = true
		}
		targetGiven, destination, attached = true, -1, ""
		if attachedValue {
			attached = value
		} else if index+1 < len(words) {
			index++
			destination = index
		}
	}
	if !targetGiven {
		destination = last
	}
	return destination, attached, option
}

// copyOptionConsumesNext covers separate values accepted by the named copy
// program. In particular, -S -- consumes the apparent terminator as a suffix.
func copyOptionConsumesNext(program, word string) bool {
	if len(word) < 2 || word[0] != '-' {
		return false
	}
	if name, long := strings.CutPrefix(word, "--"); long {
		name, _, attached := strings.Cut(name, "=")
		if attached {
			return false
		}
		if _, _, target := copyOptionTarget(word); target {
			return true
		}
		// --su is already the unique suffix abbreviation; a single --s is
		// ambiguous with other options.
		if len(name) >= 2 && strings.HasPrefix("suffix", name) {
			return true
		}
		for _, option := range []string{"mode", "owner", "group"} {
			if (copyProgramIsInstall(program) || len(name) >= 3) && name != "" && strings.HasPrefix(option, name) {
				return true
			}
		}
		// --strip is a no-value install option and a valid no-value mv
		// abbreviation. A strip-program abbreviation needs the disambiguating
		// dash after strip before it may consume the next word.
		if copyProgramIsInstall(program) && len(name) >= len("strip-") &&
			strings.HasPrefix("strip-program", name) {
			return true
		}
		return false
	}
	for index := 1; index < len(word); index++ {
		if strings.IndexByte("Smogt", word[index]) >= 0 {
			return index == len(word)-1
		}
	}
	return false
}

// copyOptionBoundary is the first real end-of-options word. A "--" used as
// the value of -S, -m, -o, -g or -t is skipped.
func copyOptionBoundary(program string, words []string) int {
	for index := 0; index < len(words); index++ {
		if words[index] == "--" {
			return index
		}
		if copyOptionConsumesNext(program, words[index]) {
			index++
		}
	}
	return len(words)
}

func copyProgramIsInstall(program string) bool {
	name := program[strings.LastIndexAny(program, `/\`)+1:]
	return strings.TrimSuffix(strings.ToLower(name), ".exe") == "install"
}

// copyOptionTarget reads one option word of cp, mv, install or ln: whether it
// is the target-directory option, and when it is, the value attached to the
// word (the empty value of a long option with "=" counts as attached).
func copyOptionTarget(word string) (value string, attached, target bool) {
	if name, long := strings.CutPrefix(word, "--"); long {
		name, value, attached = strings.Cut(name, "=")
		return value, attached, name != "" && strings.HasPrefix("target-directory", name)
	}
	// The first letter of a cluster that takes a value ends it: the rest of
	// the word is that value.
	for position := 1; position < len(word); position++ {
		if strings.IndexByte("Smogt", word[position]) < 0 {
			continue
		}
		value = word[position+1:]
		return value, value != "", word[position] == 't'
	}
	return "", false, false
}
