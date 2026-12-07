// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"path/filepath"
	"sort"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/psparse"
)

// powerShellCopy is the static part of a Copy-Item invocation. A call with
// unresolved binding is left to the ordinary unknown link reading.
type powerShellCopy struct {
	start, end int
	source     string
	dest       string
	recurse    bool
}

func IsPowerShellCopyProgram(program string) bool {
	switch strings.ToLower(program) {
	case "copy-item", "cpi", "cp", "copy":
		return true
	}
	return false
}

var powerShellCopyParams = map[string]bool{
	"path": true, "literalpath": true, "destination": true,
	"recurse": false, "force": false, "container": false, "passthru": false,
	"verbose": false, "debug": false, "erroraction": true,
	"warningaction": true, "informationaction": true,
	"progressaction": true, "errorvariable": true,
	"warningvariable": true, "informationvariable": true,
	"outvariable": true, "outbuffer": true, "pipelinevariable": true,
}

func powerShellCopyParam(name string) (string, bool) {
	name = strings.ToLower(name)
	if _, ok := powerShellCopyParams[name]; ok {
		return name, true
	}
	match := ""
	for candidate := range powerShellCopyParams {
		if strings.HasPrefix(candidate, name) {
			if match != "" {
				return "", false
			}
			match = candidate
		}
	}
	return match, match != ""
}

func powerShellCopyArg(el psparse.CommandElement) (string, bool) {
	switch value := el.(type) {
	case *psparse.Arg:
		return psparse.LiteralString(value.Value)
	case psparse.Expr:
		return psparse.LiteralString(value)
	}
	return "", false
}

func boundPowerShellCopy(cmd *psparse.Command) (powerShellCopy, bool) {
	name, static := psparse.LiteralString(cmd.Name)
	if !static {
		return powerShellCopy{}, false
	}
	if !IsPowerShellCopyProgram(name) {
		return powerShellCopy{}, false
	}
	if cmd.StopParsing != "" {
		return powerShellCopy{}, false
	}
	var source, dest string
	var positional []string
	recurse := false
	for i := 0; i < len(cmd.Elements); i++ {
		if param, ok := cmd.Elements[i].(*psparse.Parameter); ok {
			key, recognized := powerShellCopyParam(param.Name)
			if !recognized || param.HasColon && !powerShellCopyParams[key] {
				return powerShellCopy{}, false
			}
			if key == "recurse" {
				recurse = true
			}
			if !powerShellCopyParams[key] {
				continue
			}
			var value string
			var known bool
			if param.HasColon {
				value, known = psparse.LiteralString(param.Colon)
			} else {
				i++
				if i >= len(cmd.Elements) {
					return powerShellCopy{}, false
				}
				value, known = powerShellCopyArg(cmd.Elements[i])
			}
			if !known || value == "" {
				return powerShellCopy{}, false
			}
			switch key {
			case "path", "literalpath":
				if source != "" {
					return powerShellCopy{}, false
				}
				source = value
			case "destination":
				if dest != "" {
					return powerShellCopy{}, false
				}
				dest = value
			}
			continue
		}
		value, known := powerShellCopyArg(cmd.Elements[i])
		if !known || value == "" {
			return powerShellCopy{}, false
		}
		positional = append(positional, value)
	}
	if source == "" && len(positional) > 0 {
		source, positional = positional[0], positional[1:]
	}
	if dest == "" && len(positional) > 0 {
		dest, positional = positional[0], positional[1:]
	}
	if source == "" || dest == "" || len(positional) != 0 ||
		strings.HasPrefix(source, "~") || strings.HasPrefix(dest, "~") ||
		strings.ContainsAny(source+dest, "*?[]$`%") || strings.Contains(source+dest, "::") {
		return powerShellCopy{}, false
	}
	start, end := cmd.Span()
	return powerShellCopy{start: start, end: end, source: source, dest: dest, recurse: recurse}, true
}

func powerShellCopies(command string) []powerShellCopy {
	if len(command) > 1<<20 {
		return nil
	}
	if !strings.ContainsAny(command, "cC") {
		return nil
	}
	lower := strings.ToLower(command)
	if !strings.Contains(lower, "cp") && !strings.Contains(lower, "copy") {
		return nil
	}
	script, _, err := psparse.ParseEffects(command, psparse.Options{Dialect: psparse.DialectUnknown})
	if err != nil || script == nil || len(script.Diagnostics) != 0 {
		return nil
	}
	var copies []powerShellCopy
	changedDirectory := false
	unknownCopy := false
	psparse.WalkCommands(script, func(cmd *psparse.Command) {
		name, known := psparse.LiteralString(cmd.Name)
		if !known {
			changedDirectory = true
			return
		}
		switch strings.ToLower(name) {
		case "set-location", "cd", "chdir", "sl", "push-location", "pushd", "pop-location", "popd":
			changedDirectory = true
		}
		if IsPowerShellCopyProgram(name) {
			if copy, ok := boundPowerShellCopy(cmd); ok {
				copies = append(copies, copy)
			} else {
				unknownCopy = true
			}
		}
	})
	if changedDirectory || unknownCopy {
		return nil
	}
	sort.Slice(copies, func(i, j int) bool { return copies[i].start < copies[j].start })
	for i, copy := range copies {
		if copy.start < 0 || copy.end > len(command) || copy.start >= copy.end ||
			i > 0 && copy.start < copies[i-1].end {
			return nil
		}
	}
	return copies
}

func shellQuotedCopyPath(path string) string {
	return "'" + strings.ReplaceAll(path, "'", `'"'"'`) + "'"
}

// powerShellCopyLinkTwin gives the POSIX link reader only Copy-Item calls
// whose PowerShell binding is complete. Other statements keep their text;
// unknown copies keep the conservative old reading.
func powerShellCopyLinkTwin(command string) string {
	copies := powerShellCopies(command)
	if len(copies) == 0 {
		return command
	}
	var out strings.Builder
	last := 0
	for _, copy := range copies {
		out.WriteString(command[last:copy.start])
		out.WriteString("cp ")
		if copy.recurse {
			out.WriteString("-R ")
		}
		out.WriteString(shellQuotedCopyPath(copy.source))
		out.WriteByte(' ')
		out.WriteString(shellQuotedCopyPath(copy.dest))
		last = copy.end
	}
	out.WriteString(command[last:])
	return out.String()
}

// PowerShellCopyDestinations is the same static binding used by the link
// reader, for the gateway's own-copy destination exemption.
func PowerShellCopyDestinations(command, cwd string) []string {
	var destinations []string
	for _, copy := range powerShellCopies(command) {
		destinations = append(destinations, copy.dest, filepath.Clean(OperandPath(copy.dest, cwd)))
	}
	return destinations
}
