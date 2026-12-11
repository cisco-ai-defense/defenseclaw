// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// xargsCallTwin is what `xargs [-r] [-t] [-0] [-d D] [-n N] [-P N] [-I R]
// PROG ARGS...` runs with the static input items words: PROG ARGS...
// WORDS, or with -I R one PROG call per item with every argument spelled R
// replaced by it. -0 and -d change only how the input splits, and each item
// here is one shell word, so they give the same twin (rel-1-0-5 GAP-0052:
// `xargs -0 rm -rf <<< ~/.defenseclaw/hooks`). Other options (-a, -L, -E,
// -s, ...) give no twin.
func xargsCallTwin(call *syntax.CallExpr, words []*syntax.Word) (syntax.Command, bool) {
	if len(call.Assigns) != 0 || len(call.Args) < 2 || call.Args[0].Lit() != "xargs" || len(words) == 0 {
		return nil, false
	}
	replace := ""
	index := 1
	for ; index < len(call.Args); index++ {
		option := call.Args[index].Lit()
		switch {
		case option == "":
			return nil, false
		case option == "--":
			index++
		case option == "-r" || option == "-t" || option == "--no-run-if-empty" || option == "--verbose" ||
			option == "-0" || option == "--null":
			continue
		case option == "-n" || option == "-P" || option == "-I" || option == "-d" || option == "--delimiter":
			if index+1 >= len(call.Args) || option != "-d" && option != "--delimiter" && call.Args[index+1].Lit() == "" {
				return nil, false
			}
			index++
			if option == "-I" {
				replace = call.Args[index].Lit()
			}
			continue
		case strings.HasPrefix(option, "-I") && len(option) > 2:
			replace = option[2:]
			continue
		case strings.HasPrefix(option, "-n") && len(option) > 2, strings.HasPrefix(option, "-P") && len(option) > 2,
			strings.HasPrefix(option, "-d") && len(option) > 2, strings.HasPrefix(option, "--delimiter="):
			continue
		case strings.HasPrefix(option, "-"):
			return nil, false
		}
		break
	}
	if index >= len(call.Args) {
		return nil, false
	}
	if replace == "" {
		args := append(append(make([]*syntax.Word, 0, len(call.Args)-index+len(words)), call.Args[index:]...), words...)
		return &syntax.CallExpr{Args: args}, true
	}
	calls := make([]*syntax.Stmt, 0, len(words))
	for _, word := range words {
		args := make([]*syntax.Word, 0, len(call.Args)-index)
		replaced := false
		for _, arg := range call.Args[index:] {
			if arg.Lit() == replace {
				args = append(args, word)
				replaced = true
				continue
			}
			if strings.Contains(arg.Lit(), replace) {
				return nil, false
			}
			args = append(args, arg)
		}
		if !replaced {
			return nil, false
		}
		calls = append(calls, &syntax.Stmt{Cmd: &syntax.CallExpr{Args: args}})
	}
	if len(calls) == 1 {
		return calls[0].Cmd, true
	}
	return &syntax.Block{Stmts: calls}, true
}
