// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// The mapfile builtin (and its other name readarray) as data, beside the
// read model (rel-1-0-10:GAP-2458): bash gives an indexed array one element
// per record of its input. The options are split by the one grammar of the
// builtin, hereDocBuiltinOptionTable["mapfile"]; the input is the read
// model's (ReadInputOf), so a here-string, a here-document, a process
// substitution or the stage before a block reads as it does for read. zsh
// has no such builtin (its zsh/mapfile module is a parameter, not a
// command): there the call sets nothing. A form the model does not read (a
// word made at run time, a callback, a descriptor it cannot follow) is
// Unknown, with the reason.

// MapfileCall is a call of mapfile or readarray as the model reads it.
type MapfileCall struct {
	// Program is the builtin's name: mapfile or readarray.
	Program string
	// Array is the array the call fills: its operand, MAPFILE without one.
	Array string
	// FD is the descriptor the call reads (-u), "0" for its standard input.
	FD string
	// Unknown is why the model cannot give the elements, "" when it can.
	Unknown string
	// Origin is the first index the call sets (-O); with origin the
	// elements before it stay, without it the array is emptied first.
	Origin int
	origin bool
	// strip (-t) removes the delimiter from each element; delim (-d) ends
	// a record, a NUL for the empty value; count (-n) is the most records it
	// takes, 0 for all; skip (-s) the records it drops first.
	strip       bool
	delim       rune
	count, skip int
}

// mapfileMaxElements bounds the elements the model keeps: an array with
// more records is not kept (the walk counts its work, never time).
const mapfileMaxElements = 64

// ParseMapfileCall reads a call of mapfile or readarray (also after builtin
// or command). ok is false for any other call.
func ParseMapfileCall(call *syntax.CallExpr) (mapfile MapfileCall, ok bool) {
	if call == nil || len(call.Args) == 0 {
		return MapfileCall{}, false
	}
	at := 0
	program := ""
	for ; at < len(call.Args); at++ {
		word, static := simpleStaticWord(call.Args[at], nil)
		if !static {
			return MapfileCall{}, false
		}
		if word == "builtin" || word == "command" {
			continue
		}
		program = word
		break
	}
	if program != "mapfile" && program != "readarray" {
		return MapfileCall{}, false
	}
	mapfile = MapfileCall{Program: program, Array: "MAPFILE", FD: "0", delim: '\n'}
	unknown := func(reason string) {
		if mapfile.Unknown == "" {
			mapfile.Unknown = reason
		}
	}
	for _, assign := range call.Assigns {
		if assign.Name == nil || assign.Name.Value != "IFS" {
			// A prefix can name the array, and TMOUT and the like change
			// how the builtin ends.
			unknown("prefix assignment")
		}
	}
	spec := hereDocBuiltinOptionTable()[program]
	options, named := true, false
	for index := at + 1; index < len(call.Args); index++ {
		word, static := simpleStaticWord(call.Args[index], nil)
		if !static {
			unknown("word made at run time")
			options = false
			continue
		}
		if options && word == "--" {
			options = false
			continue
		}
		if options && len(word) > 1 && word[0] == '-' {
			for letterAt := 1; letterAt < len(word); letterAt++ {
				letter := word[letterAt]
				if !strings.ContainsRune(spec.letters, rune(letter)) {
					unknown("option -" + string(letter))
					continue
				}
				value, valueStatic := "", true
				valued := strings.IndexByte(spec.valued, letter) >= 0
				if valued {
					switch {
					case letterAt+1 < len(word):
						value = word[letterAt+1:]
					case index+1 < len(call.Args):
						index++
						value, valueStatic = simpleStaticWord(call.Args[index], nil)
					default:
						unknown("option -" + string(letter) + " without its value")
					}
					if !valueStatic {
						unknown("option -" + string(letter) + " made at run time")
					}
				}
				mapfile.apply(letter, value, unknown)
				if valued {
					break
				}
			}
			continue
		}
		options = false
		if named || !simpleVariableName(word) {
			// bash refuses a second operand and a name it cannot set.
			unknown("operand " + word)
			continue
		}
		mapfile.Array, named = word, true
	}
	return mapfile, true
}

// apply adds what one option letter does.
func (mapfile *MapfileCall) apply(letter byte, value string, unknown func(string)) {
	number := func() int {
		n, err := strconv.Atoi(value)
		if err != nil || n < 0 || value != strconv.Itoa(n) {
			unknown("option -" + string(letter) + " value")
			return 0
		}
		return n
	}
	switch letter {
	case 't':
		mapfile.strip = true
	case 'd':
		mapfile.delim = 0
		for _, char := range value {
			mapfile.delim = char
			break
		}
	case 'n':
		mapfile.count = number()
	case 's':
		mapfile.skip = number()
	case 'O':
		mapfile.Origin, mapfile.origin = number(), true
	case 'u':
		if _, err := strconv.Atoi(value); err != nil {
			unknown("descriptor")
			break
		}
		mapfile.FD = value
	case 'C':
		// A callback runs code between the records.
		unknown("callback")
	case 'c':
		// The quantum of -C: nothing without a callback.
		number()
	default:
		unknown("option -" + string(letter))
	}
}

// KeepsBefore reports a call with an origin (-O): the elements before it
// stay as they were.
func (mapfile MapfileCall) KeepsBefore() bool { return mapfile.origin }

// Elements returns the elements the call gives the array from input, from
// index Origin on: each record ends at the delimiter, which stays in it
// without -t; text after the last delimiter is a record too. ok is false when
// the input has more than mapfileMaxElements records the call takes.
func (mapfile MapfileCall) Elements(input string) (elements []string, ok bool) {
	skipped := 0
	var record strings.Builder
	add := func(end string) bool {
		if skipped < mapfile.skip {
			skipped++
			record.Reset()
			return true
		}
		if mapfile.count > 0 && len(elements) == mapfile.count {
			return true
		}
		if len(elements) == mapfileMaxElements {
			return false
		}
		if !mapfile.strip {
			record.WriteString(end)
		}
		elements = append(elements, record.String())
		record.Reset()
		return true
	}
	for _, char := range input {
		if char != mapfile.delim {
			record.WriteRune(char)
			continue
		}
		if !add(string(char)) {
			return nil, false
		}
	}
	if record.Len() != 0 && !add("") {
		return nil, false
	}
	return elements, true
}
