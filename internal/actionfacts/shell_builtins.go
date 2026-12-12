// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import "sync"

// shellBuiltinNames are the builtins and reserved words of bash, zsh, ksh
// and dash: they run in the shell itself, and many can bind a name (read,
// printf -v, getopts, vared, zparseopts, eval, source). Any other static
// program word runs a separate program, which cannot bind a name of the
// calling shell. It is the one builtin table of the shell readings
// (hookpaths programKeepsNames, the here-document consumer readCall,
// rel-1-0-10:GAP-1019).
var shellBuiltinNames = []string{
	".", ":", "[", "[[", "alias", "autoload", "bg", "bind", "bindkey", "break", "builtin", "bye", "caller",
	"cap", "case", "cd", "chdir", "clone", "command", "compadd", "comparguments", "compcall", "compctl",
	"compdef", "compdescribe", "compfiles", "compgen", "compgroups", "complete", "compopt", "compquote",
	"comptags", "comptry", "compvalues", "continue", "coproc", "declare", "dirs", "disable", "disown", "do",
	"done", "echo", "echotc", "echoti", "elif", "else", "emulate", "enable", "esac", "eval", "exec", "exit",
	"export", "false", "fc", "fg", "fi", "float", "for", "foreach", "function", "functions", "getcap", "getln",
	"getopts", "hash", "help", "history", "if", "in", "integer", "jobs", "kill", "let", "limit", "local", "log",
	"logout", "mapfile", "nameref", "nocorrect", "noglob", "popd", "print", "printf", "private", "pushd",
	"pushln", "pwd", "r", "read", "readarray", "readonly", "rehash", "repeat", "return", "sched", "select",
	"set", "setcap", "setopt", "shift", "shopt", "source", "stat", "strftime", "suspend", "test", "then",
	"time", "times", "trap", "true", "ttyctl", "type", "typeset", "ulimit", "umask", "unalias", "unfunction",
	"unhash", "unlimit", "unset", "unsetopt", "until", "vared", "wait", "whence", "where", "which", "while",
	"zcompile", "zcurses", "zdelattr", "zformat", "zftp", "zgetattr", "zle", "zlistattr", "zmodload",
	"zparseopts", "zprof", "zpty", "zregexparse", "zselect", "zsetattr", "zsocket", "zstyle", "zsystem", "ztcp",
}

var shellBuiltinSet = sync.OnceValue(func() map[string]bool {
	set := make(map[string]bool, len(shellBuiltinNames))
	for _, name := range shellBuiltinNames {
		set[name] = true
	}
	return set
})

// ShellBuiltin reports a builtin or reserved word of bash, zsh, ksh or dash
// (shellBuiltinNames).
func ShellBuiltin(name string) bool {
	return shellBuiltinSet()[name]
}
