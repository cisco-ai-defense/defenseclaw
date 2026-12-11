// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"encoding/json"
	"net"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

var v2ParitySudoersUnrestRE = regexp.MustCompile(`(?i)\bALL\s*=\s*\(\s*ALL(?:\s*:\s*ALL)?\s*\)\s+NOPASSWD\s*:\s*ALL\b`)

type v2ParityFileOp struct {
	rawPath        string
	cwd            string
	mutating       bool
	delete         bool
	expanding      bool
	read           bool
	fromShellPatch bool
	added          string
	replaced       string
	whole          bool
}

type v2ParityPatchSection struct {
	path     string
	moveTo   string
	mutating bool
	delete   bool
	added    string
	whole    bool
}

func v2ParityCollectFileAndPatchOps(request trustedActionRequest, strict bool) []v2ParityFileOp {
	var ops []v2ParityFileOp
	cwd := request.Input.CWD
	if cwd == "" {
		cwd = request.ResolvedWriteTargets[hookpaths.CWDKey]
	}
	tool := strings.ToLower(strings.TrimSpace(request.Input.Tool))

	// A. Typed apply_patch or Hermes/OpenCode V4A patch.
	if tool == "patch" && len(request.Input.Args) > 0 {
		var m map[string]any
		if json.Unmarshal(request.Input.Args, &m) == nil {
			mode := strings.ToLower(strings.TrimSpace(v2ParityFirstString(m, "mode")))
			patchStr := v2ParityFirstString(m, "patch", "patchText", "patch_text")
			pathStr := v2ParityFirstString(m, "file_path", "filepath", "path", "filename", "target_path", "file")
			if mode == "patch" && patchStr != "" {
				ops = append(ops, v2ParityPatchSectionsToOps(v2ParityParsePatchSectionsLoose(patchStr, true), cwd)...)
				return ops
			}
			if mode != "patch" && pathStr != "" {
				// Hermes patch tool defaults to replace mode on path, ignoring any extraneous patch key.
				oldStr := v2ParityFirstString(m, "old_string", "old_str", "oldStr", "oldString", "old_text", "old", "target_content")
				newStr := v2ParityFirstString(m, "new_string", "new_str", "newStr", "newString", "new_text", "new", "replacement_content", "content")
				ops = append(ops, v2ParityFileOp{rawPath: pathStr, cwd: cwd, mutating: true, added: newStr, replaced: oldStr})
				return ops
			}
		}
	}
	if patchText := v2PatchText(request.Input.Command, request.Input.Args); patchText != "" &&
		(effectPatchTool(request.Input.Tool) || tool == "patch") {
		ops = append(ops, v2ParityPatchSectionsToOps(v2ParityParsePatchSections(patchText), cwd)...)
		return ops
	}

	// B. Typed file tools (Write, Edit, MultiEdit, Read, edit, create, write_file, patch replace).
	if len(request.Input.Args) > 0 && !v2IsShellTool(tool) {
		var m map[string]any
		if json.Unmarshal(request.Input.Args, &m) == nil {
			p := v2ParityFirstString(m, "file_path", "filepath", "path", "filename", "target_path", "file")
			if p != "" {
				switch tool {
				case "read", "read_file", "view", "view_file":
					ops = append(ops, v2ParityFileOp{rawPath: p, cwd: cwd, read: true})
				case "write", "write_file", "write_to_file", "create", "create_file", "fs_write":
					content := v2ParityFirstString(m, "content", "contents", "file_text", "text", "new_str", "newStr")
					ops = append(ops, v2ParityFileOp{rawPath: p, cwd: cwd, mutating: true, added: content, whole: true})
				case "edit", "edit_file", "patch", "replace_file_content", "str_replace", "str_replace_editor", "replace":
					oldStr := v2ParityFirstString(m, "old_string", "old_str", "oldStr", "oldString", "old_text", "old", "target_content")
					newStr := v2ParityFirstString(m, "new_string", "new_str", "newStr", "newString", "new_text", "new", "replacement_content", "content")
					ops = append(ops, v2ParityFileOp{rawPath: p, cwd: cwd, mutating: true, added: newStr, replaced: oldStr})
				case "multiedit", "multi_edit":
					var addedBuf, oldBuf strings.Builder
					if edits, ok := m["edits"].([]any); ok {
						for _, rawEdit := range edits {
							if em, ok := rawEdit.(map[string]any); ok {
								if ns := v2ParityFirstString(em, "new_string", "new_str", "new_text"); ns != "" {
									addedBuf.WriteString(ns)
									addedBuf.WriteByte('\n')
								}
								if os := v2ParityFirstString(em, "old_string", "old_str", "old_text"); os != "" {
									oldBuf.WriteString(os)
									oldBuf.WriteByte('\n')
								}
							}
						}
					}
					ops = append(ops, v2ParityFileOp{rawPath: p, cwd: cwd, mutating: true, added: addedBuf.String(), replaced: oldBuf.String()})
				}
			}
		}
	}

	// C. Shell commands invoking apply_patch (heredoc stdin with exact POSIX redirect order & function tiering).
	if cmd := v2ParityShellCommand(request); cmd != "" && strings.Contains(cmd, "apply_patch") {
		ops = append(ops, v2ParityExtractShellApplyPatchOps(cmd, cwd, request.Input.ActiveHome, strict)...)
	}

	return ops
}

func v2ParityPatchSectionsToOps(sections []v2ParityPatchSection, cwd string) []v2ParityFileOp {
	var ops []v2ParityFileOp
	for _, s := range sections {
		if s.path != "" {
			ops = append(ops, v2ParityFileOp{
				rawPath:  s.path,
				cwd:      cwd,
				mutating: s.mutating,
				delete:   s.delete,
				added:    s.added,
				whole:    s.whole,
			})
		}
		if s.moveTo != "" {
			ops = append(ops, v2ParityFileOp{
				rawPath:  s.moveTo,
				cwd:      cwd,
				mutating: true,
				added:    s.added,
				whole:    s.whole,
			})
		}
	}
	return ops
}

func v2ParityExtractPowerShellHereStringPatchOps(command, baseCWD string) []v2ParityFileOp {
	if !strings.Contains(command, "apply_patch") || !strings.Contains(command, "*** Begin Patch") ||
		(!strings.Contains(command, "@'") && !strings.Contains(command, `@"`)) {
		return nil
	}
	norm := strings.ReplaceAll(command, "\r\n", "\n")
	var ops []v2ParityFileOp
	for _, delim := range [][2]string{{"@'\n", "\n'@"}, {"@\"\n", "\n\"@"}} {
		s := norm
		for {
			start := strings.Index(s, delim[0])
			if start < 0 {
				break
			}
			bodyStart := start + len(delim[0])
			end := strings.Index(s[bodyStart:], delim[1])
			if end < 0 {
				break
			}
			body := s[bodyStart : bodyStart+end]
			for _, op := range v2ParityPatchSectionsToOps(v2ParityParsePatchSections(body), baseCWD) {
				op.fromShellPatch = true
				ops = append(ops, op)
			}
			s = s[bodyStart+end+len(delim[1]):]
		}
	}
	return ops
}

func v2ParityExtractShellApplyPatchOps(command, baseCWD, home string, strict bool) []v2ParityFileOp {
	if psOps := v2ParityExtractPowerShellHereStringPatchOps(command, baseCWD); len(psOps) > 0 {
		return psOps
	}
	file, err := shellparse.ParseBashErr(command)
	if err != nil {
		return nil
	}

	funcs := map[string]*syntax.FuncDecl{}
	called := map[string]bool{}
	vars := map[string]string{}
	for _, stmt := range file.Stmts {
		v2ParityCollectFuncDecls(stmt, funcs)
	}
	for _, stmt := range file.Stmts {
		v2ParityCollectCallsInNode(stmt, funcs, called, vars, home)
	}
	for changed := true; changed; {
		changed = false
		for name, fn := range funcs {
			if !called[name] {
				continue
			}
			before := len(called)
			v2ParityCollectCallsInNode(fn.Body, funcs, called, vars, home)
			if len(called) > before {
				changed = true
			}
		}
	}

	var ops []v2ParityFileOp
	curCWD := baseCWD
	runVars := map[string]string{}
	v2ParityWalkStmtsForPatch(file.Stmts, &curCWD, home, strict, funcs, called, runVars, 0, &ops)
	for i := range ops {
		ops[i].fromShellPatch = true
	}
	return ops
}

func v2ParityCollectFuncDecls(node syntax.Node, funcs map[string]*syntax.FuncDecl) {
	syntax.Walk(node, func(n syntax.Node) bool {
		if fn, ok := n.(*syntax.FuncDecl); ok && fn.Name != nil {
			funcs[fn.Name.Value] = fn
			return false
		}
		return true
	})
}

func v2ParityCollectNestedFuncDecls(node syntax.Node, funcs map[string]*syntax.FuncDecl) {
	syntax.Walk(node, func(n syntax.Node) bool {
		if fn, ok := n.(*syntax.FuncDecl); ok && fn.Name != nil {
			funcs[fn.Name.Value] = fn
		}
		return true
	})
}

func v2ParitySimpleParamName(w *syntax.Word) (string, bool) {
	if w == nil || len(w.Parts) != 1 {
		return "", false
	}
	part := w.Parts[0]
	if dq, ok := part.(*syntax.DblQuoted); ok && len(dq.Parts) == 1 {
		part = dq.Parts[0]
	}
	if pe, ok := part.(*syntax.ParamExp); ok && pe.Param != nil && pe.Exp == nil && pe.Repl == nil && pe.Slice == nil {
		return pe.Param.Value, true
	}
	return "", false
}

func v2ParityWordWithVars(w *syntax.Word, vars map[string]string, home string) (string, bool) {
	if s, ok := hookpaths.StaticWord(w, home); ok {
		return s, true
	}
	if name, ok := v2ParitySimpleParamName(w); ok {
		if val, found := vars[name]; found {
			return val, true
		}
	}
	return "", false
}

func v2ParityCollectCallsInNode(node syntax.Node, funcs map[string]*syntax.FuncDecl, called map[string]bool, vars map[string]string, home string) {
	syntax.Walk(node, func(n syntax.Node) bool {
		if _, isFn := n.(*syntax.FuncDecl); isFn {
			return false
		}
		ce, ok := n.(*syntax.CallExpr)
		if !ok {
			return true
		}
		if len(ce.Args) == 0 {
			for _, a := range ce.Assigns {
				if a.Name != nil && a.Value != nil {
					if val, ok := hookpaths.StaticWord(a.Value, home); ok {
						vars[a.Name.Value] = val
					}
				}
			}
			return true
		}
		prog, ok := v2ParityWordWithVars(ce.Args[0], vars, home)
		if !ok {
			prog = ce.Args[0].Lit()
		}
		if prog != "" {
			if _, exists := funcs[prog]; exists {
				called[prog] = true
			}
		} else if _, isVar := v2ParitySimpleParamName(ce.Args[0]); isVar {
			for fnName := range funcs {
				called[fnName] = true
			}
		}
		base := path.Base(strings.ReplaceAll(prog, `\`, "/"))
		switch base {
		case "eval", "export", "bash", "sh", "zsh", "dash", "ksh", "xargs":
			for _, arg := range ce.Args[1:] {
				if val, ok := v2ParityWordWithVars(arg, vars, home); ok {
					for _, tok := range strings.FieldsFunc(val, func(r rune) bool {
						return r == ' ' || r == '\t' || r == ';' || r == '&' || r == '|' || r == '\n' || r == '(' || r == ')'
					}) {
						if _, exists := funcs[tok]; exists {
							called[tok] = true
						}
					}
				}
			}
		}
		return true
	})
}

func v2ParityCloneVars(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func v2ParityWalkStmtsForPatch(stmts []*syntax.Stmt, cwd *string, home string, strict bool, funcs map[string]*syntax.FuncDecl, called map[string]bool, vars map[string]string, depth int, ops *[]v2ParityFileOp) {
	for _, stmt := range stmts {
		v2ParityWalkStmtForPatch(stmt, cwd, home, strict, funcs, called, vars, depth, ops)
	}
}

func v2ParityWalkStmtForPatch(stmt *syntax.Stmt, cwd *string, home string, strict bool, funcs map[string]*syntax.FuncDecl, called map[string]bool, vars map[string]string, depth int, ops *[]v2ParityFileOp) {
	if stmt == nil || stmt.Cmd == nil || depth > 8 {
		return
	}
	switch c := stmt.Cmd.(type) {
	case *syntax.CallExpr:
		if len(c.Args) == 0 {
			for _, a := range c.Assigns {
				if a.Name != nil && a.Value != nil {
					if val, ok := hookpaths.StaticWord(a.Value, home); ok {
						vars[a.Name.Value] = val
					}
				}
			}
			return
		}
		prog, ok := v2ParityWordWithVars(c.Args[0], vars, home)
		if !ok {
			prog = c.Args[0].Lit()
		}
		base := path.Base(strings.ReplaceAll(prog, `\`, "/"))
		if base == "cd" && len(c.Args) >= 2 {
			if dir, ok := v2ParityWordWithVars(c.Args[1], vars, home); ok && dir != "" {
				if filepath.IsAbs(dir) {
					*cwd = filepath.Clean(dir)
				} else if *cwd != "" {
					*cwd = filepath.Clean(strings.TrimRight(*cwd, "/") + "/" + dir)
				}
			}
			return
		}
		if fn, exists := funcs[prog]; exists && fn != nil && prog != "apply_patch" {
			if strict || called[prog] {
				v2ParityWalkStmtForPatch(fn.Body, cwd, home, strict, funcs, called, vars, depth+1, ops)
			}
			return
		}
		if base == "apply_patch" {
			if hdoc := v2ParityFinalStdinHeredoc(stmt.Redirs); hdoc != nil && hdoc.Hdoc != nil {
				var buf bytes.Buffer
				if syntax.NewPrinter().Print(&buf, hdoc.Hdoc) == nil {
					body := buf.String()
					if hdoc.Op == syntax.DashHdoc {
						lines := strings.Split(body, "\n")
						for i := range lines {
							lines[i] = strings.TrimLeft(lines[i], "\t")
						}
						body = strings.Join(lines, "\n")
					}
					expanding := v2ParityHeredocExpands(hdoc)
					sections := v2ParityParsePatchSections(body)
					sectionOps := v2ParityPatchSectionsToOps(sections, *cwd)
					if expanding {
						for i := range sectionOps {
							sectionOps[i].expanding = true
							if home != "" {
								sectionOps[i].rawPath = v2ParityExpandHomeHeader(sectionOps[i].rawPath, home)
							}
						}
						if len(sectionOps) == 0 && strings.Contains(body, "*** Begin Patch") {
							sectionOps = append(sectionOps, v2ParityFileOp{cwd: *cwd, mutating: true, expanding: true})
						}
					}
					*ops = append(*ops, sectionOps...)
				}
			}
		}
	case *syntax.BinaryCmd:
		v2ParityWalkStmtForPatch(c.X, cwd, home, strict, funcs, called, vars, depth, ops)
		v2ParityWalkStmtForPatch(c.Y, cwd, home, strict, funcs, called, vars, depth, ops)
	case *syntax.Block:
		v2ParityWalkStmtsForPatch(c.Stmts, cwd, home, strict, funcs, called, vars, depth, ops)
	case *syntax.Subshell:
		subCWD := *cwd
		subVars := v2ParityCloneVars(vars)
		v2ParityWalkStmtsForPatch(c.Stmts, &subCWD, home, strict, funcs, called, subVars, depth, ops)
	case *syntax.IfClause:
		for clause := c; clause != nil; clause = clause.Else {
			v2ParityWalkStmtsForPatch(clause.Cond, cwd, home, strict, funcs, called, vars, depth, ops)
			v2ParityWalkStmtsForPatch(clause.Then, cwd, home, strict, funcs, called, vars, depth, ops)
		}
	case *syntax.WhileClause:
		v2ParityWalkStmtsForPatch(c.Cond, cwd, home, strict, funcs, called, vars, depth, ops)
		v2ParityWalkStmtsForPatch(c.Do, cwd, home, strict, funcs, called, vars, depth, ops)
	case *syntax.ForClause:
		v2ParityWalkStmtsForPatch(c.Do, cwd, home, strict, funcs, called, vars, depth, ops)
	case *syntax.CaseClause:
		for _, item := range c.Items {
			v2ParityWalkStmtsForPatch(item.Stmts, cwd, home, strict, funcs, called, vars, depth, ops)
		}
	case *syntax.FuncDecl:
		if c.Name != nil && (strict || called[c.Name.Value]) {
			fnCWD := *cwd
			fnVars := v2ParityCloneVars(vars)
			fnFuncs := funcs
			if strict && !called[c.Name.Value] {
				fnFuncs = make(map[string]*syntax.FuncDecl, len(funcs)+2)
				for k, v := range funcs {
					fnFuncs[k] = v
				}
				for _, topFn := range funcs {
					if !called[topFn.Name.Value] {
						v2ParityCollectNestedFuncDecls(topFn.Body, fnFuncs)
					}
				}
			}
			v2ParityWalkStmtForPatch(c.Body, &fnCWD, home, strict, fnFuncs, called, fnVars, depth+1, ops)
		}
	}
}

// v2ParityFinalStdinHeredoc returns the winning heredoc redirect on fd 0
// following exact POSIX left-to-right redirect order. Any later input redirect
// on fd 0 (<, 0<, 0<&3, <<<) supersedes an earlier heredoc; redirects on other
// descriptors (e.g. 3<<B, 3< file) do not affect fd 0.
func v2ParityFinalStdinHeredoc(redirs []*syntax.Redirect) *syntax.Redirect {
	var active *syntax.Redirect
	for _, r := range redirs {
		if r.N != nil && r.N.Value != "0" {
			continue
		}
		switch r.Op {
		case syntax.Hdoc, syntax.DashHdoc:
			active = r
		case syntax.RdrIn, syntax.RdrInOut, syntax.DplIn, syntax.WordHdoc:
			active = nil
		}
	}
	return active
}

func v2ParityParsePatchSections(text string) []v2ParityPatchSection {
	return v2ParityParsePatchSectionsLoose(text, false)
}

func v2ParityMatchLoosePatchHeader(line string) (kind, rest string, ok bool) {
	t := strings.TrimSpace(line)
	if !strings.HasPrefix(t, "***") {
		return "", "", false
	}
	body := strings.TrimSpace(t[3:])
	if body == "" {
		return "", "", false
	}
	low := strings.ToLower(body)
	fields := strings.Fields(low)
	if len(fields) == 2 && fields[0] == "begin" && fields[1] == "patch" {
		return "begin", "", true
	}
	if len(fields) == 2 && fields[0] == "end" && fields[1] == "patch" {
		return "end", "", true
	}
	colon := strings.IndexByte(body, ':')
	if colon < 0 {
		return "", "", false
	}
	head := strings.Join(strings.Fields(strings.ToLower(body[:colon])), " ")
	val := body[colon+1:]
	switch head {
	case "add file":
		return "add", val, true
	case "update file":
		return "update", val, true
	case "delete file":
		return "delete", val, true
	case "move to":
		return "moveto", val, true
	case "move file":
		return "movefile", val, true
	}
	return "", "", false
}

func v2ParityParsePatchSectionsLoose(text string, allowLoose bool) []v2ParityPatchSection {
	if !allowLoose && !strings.Contains(text, "*** Begin Patch") {
		return nil
	}
	if allowLoose {
		var out []v2ParityPatchSection
		var cur *v2ParityPatchSection
		var added strings.Builder
		flush := func() {
			if cur != nil {
				cur.added = added.String()
				out = append(out, *cur)
				cur = nil
				added.Reset()
			}
		}
		lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
		// Hermes starts at the last Begin Patch before the first End Patch (if any).
		startIdx := 0
		endIdx := len(lines)
		for i, l := range lines {
			if k, _, ok := v2ParityMatchLoosePatchHeader(l); ok && k == "end" {
				endIdx = i
				break
			}
		}
		for i := endIdx - 1; i >= 0; i-- {
			if k, _, ok := v2ParityMatchLoosePatchHeader(lines[i]); ok && k == "begin" {
				startIdx = i + 1
				break
			}
		}
		for i := startIdx; i < endIdx; i++ {
			rawLine := lines[i]
			if k, rest, ok := v2ParityMatchLoosePatchHeader(rawLine); ok {
				switch k {
				case "add":
					flush()
					cur = &v2ParityPatchSection{path: v2ParityCleanPatchPath(rest), mutating: true, whole: true}
				case "update":
					flush()
					cur = &v2ParityPatchSection{path: v2ParityCleanPatchPath(rest), mutating: true}
				case "delete":
					flush()
					cur = &v2ParityPatchSection{path: v2ParityCleanPatchPath(rest), mutating: true, delete: true}
				case "moveto":
					if cur != nil {
						cur.moveTo = v2ParityCleanPatchPath(rest)
					}
				case "movefile":
					flush()
					if srcPart, dstPart, hasArrow := strings.Cut(rest, "->"); hasArrow {
						cur = &v2ParityPatchSection{
							path:     v2ParityCleanPatchPath(srcPart),
							moveTo:   v2ParityCleanPatchPath(dstPart),
							mutating: true,
						}
					}
				}
				continue
			}
			if cur != nil && strings.HasPrefix(rawLine, "+") && !strings.HasPrefix(rawLine, "+++") {
				added.WriteString(rawLine[1:])
				added.WriteByte('\n')
			}
		}
		flush()
		return out
	}
	var out []v2ParityPatchSection
	var cur *v2ParityPatchSection
	var added strings.Builder
	flush := func() {
		if cur != nil {
			cur.added = added.String()
			out = append(out, *cur)
			cur = nil
			added.Reset()
		}
	}
	inPatch := false
	inUpdate := false
	for _, rawLine := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if !inPatch {
			if strings.TrimSpace(rawLine) == "*** Begin Patch" {
				inPatch = true
				inUpdate = false
			}
			continue
		}
		hdrLine := rawLine
		if !strings.HasPrefix(hdrLine, "*** ") && !inUpdate {
			if trimmed := strings.TrimLeft(hdrLine, " \t"); strings.HasPrefix(trimmed, "*** ") {
				hdrLine = trimmed
			}
		}
		if strings.HasPrefix(hdrLine, "*** End Patch") {
			flush()
			inPatch = false
			inUpdate = false
			continue
		}
		if rest, ok := strings.CutPrefix(hdrLine, "*** Add File:"); ok {
			flush()
			inUpdate = false
			cur = &v2ParityPatchSection{path: v2ParityCleanPatchPath(rest), mutating: true, whole: true}
			continue
		}
		if rest, ok := strings.CutPrefix(hdrLine, "*** Update File:"); ok {
			flush()
			inUpdate = true
			cur = &v2ParityPatchSection{path: v2ParityCleanPatchPath(rest), mutating: true}
			continue
		}
		if rest, ok := strings.CutPrefix(hdrLine, "*** Delete File:"); ok {
			flush()
			inUpdate = false
			cur = &v2ParityPatchSection{path: v2ParityCleanPatchPath(rest), mutating: true, delete: true}
			continue
		}
		if rest, ok := strings.CutPrefix(hdrLine, "*** Move to:"); ok {
			if cur != nil {
				cur.moveTo = v2ParityCleanPatchPath(rest)
			}
			continue
		}
		if cur != nil && strings.HasPrefix(rawLine, "+") && !strings.HasPrefix(rawLine, "+++") {
			added.WriteString(rawLine[1:])
			added.WriteByte('\n')
		}
	}
	flush()
	return out
}

func v2ParityCleanPatchPath(s string) string {
	return strings.TrimSpace(strings.NewReplacer("\t", "", "\r", "").Replace(s))
}

func v2ParityLexicalAbs(rawPath, cwd string) string {
	rawPath = strings.TrimLeftFunc(rawPath, unicode.IsSpace)
	if !windowsVerbatimOperand(rawPath) {
		rawPath = strings.TrimRightFunc(rawPath, unicode.IsSpace)
	}
	if rawPath == "" {
		return ""
	}
	if strings.HasPrefix(rawPath, "/") || windowsShapedPath(rawPath) {
		return filepath.Clean(rawPath)
	}
	if cwd == "" {
		return rawPath
	}
	return filepath.Clean(strings.TrimRight(cwd, "/") + "/" + rawPath)
}

func v2ParityRawJoined(rawPath, cwd string) string {
	rawPath = strings.TrimLeftFunc(rawPath, unicode.IsSpace)
	if !windowsVerbatimOperand(rawPath) {
		rawPath = strings.TrimRightFunc(rawPath, unicode.IsSpace)
	}
	if rawPath == "" {
		return ""
	}
	if strings.HasPrefix(rawPath, "/") || windowsShapedPath(rawPath) {
		return rawPath
	}
	if cwd == "" {
		return rawPath
	}
	return strings.TrimRight(cwd, "/") + "/" + rawPath
}

func v2ParityHasDotDot(p string) bool {
	for _, part := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == ".." {
			return true
		}
	}
	return false
}

func v2ParityCWDIsSymlink(request trustedActionRequest, cwd string) bool {
	if cwd == "" || !filepath.IsAbs(cwd) {
		return false
	}
	if phys := request.ResolvedWriteTargets[hookpaths.DirectoryFactPrefix+cwd]; filepath.IsAbs(phys) && filepath.Clean(phys) != filepath.Clean(cwd) {
		return true
	}
	if !request.ProtectedHomeHook && !request.SkipLocalFilesystemResolution {
		if phys, ok := hookpaths.ResolveWriteTarget(cwd); ok && filepath.IsAbs(phys) && filepath.Clean(phys) != filepath.Clean(cwd) {
			return true
		}
	}
	return false
}

func v2ParityNormalizeSystemPath(p string) string {
	trimmed := strings.TrimLeftFunc(p, unicode.IsSpace)
	if !windowsVerbatimOperand(trimmed) {
		trimmed = strings.TrimRightFunc(trimmed, unicode.IsSpace)
	}
	s := strings.ReplaceAll(trimmed, `\`, "/")
	if s == "" {
		return ""
	}
	s = path.Clean(s)
	if strings.HasPrefix(s, "/private/etc/") {
		s = strings.TrimPrefix(s, "/private")
	}
	return s
}

func v2ParityIsSystemContentTarget(p string) bool {
	sp := strings.ToLower(v2ParityNormalizeSystemPath(p))
	return sp == "/etc/ld.so.preload" ||
		strings.HasPrefix(sp, "/etc/profile.d/") ||
		strings.HasPrefix(sp, "/etc/pam.d/") ||
		sp == "/etc/pam.conf" ||
		sp == "/etc/docker/daemon.json" ||
		sp == "/etc/sudoers" ||
		strings.HasPrefix(sp, "/etc/sudoers.d/")
}

func v2ParityDropLexicalOnlyStepUpFindings(findings []RuleFinding) []RuleFinding {
	out := make([]RuleFinding, 0, len(findings))
	for _, f := range findings {
		switch f.RuleID {
		case "privilege.sudoers_unrestricted_nopasswd",
			"persistence.global_ld_preload_install",
			"tamper.pam_permit_authentication_bypass",
			"tamper.docker_insecure_http_registry":
			continue
		}
		out = append(out, f)
	}
	return out
}

func v2ParityAddedLines(added, replaced string, whole bool) []string {
	rawNew := strings.Split(strings.ReplaceAll(added, "\r\n", "\n"), "\n")
	if whole || replaced == "" {
		return rawNew
	}
	oldCounts := map[string]int{}
	for _, l := range strings.Split(strings.ReplaceAll(replaced, "\r\n", "\n"), "\n") {
		oldCounts[strings.TrimSpace(l)]++
	}
	var out []string
	for _, l := range rawNew {
		key := strings.TrimSpace(l)
		if oldCounts[key] > 0 {
			oldCounts[key]--
			continue
		}
		out = append(out, l)
	}
	return out
}

func v2ParityHasLDPreloadLibraryLine(lines []string) bool {
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") || strings.Contains(t, "$") {
			continue
		}
		if strings.HasPrefix(t, "/") || strings.Contains(t, ".so") {
			return true
		}
	}
	return false
}

func v2ParityHasProfileLDPreloadLine(lines []string) bool {
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if idx := strings.Index(t, "LD_PRELOAD="); idx >= 0 {
			val := strings.TrimSpace(strings.Trim(t[idx+len("LD_PRELOAD="):], `"'`))
			if val != "" && !strings.Contains(val, "$") {
				return true
			}
		}
	}
	return false
}

func v2ParityHasPAMPermitLine(lines []string) bool {
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		fields := strings.Fields(t)
		if len(fields) < 3 {
			continue
		}
		start := 2
		modType := strings.ToLower(strings.TrimPrefix(fields[0], "-"))
		if modType != "auth" && modType != "account" && modType != "password" && modType != "session" {
			// /etc/pam.conf format: <service> <type> <control> <module-path>
			if len(fields) < 4 {
				continue
			}
			modType = strings.ToLower(strings.TrimPrefix(fields[1], "-"))
			if modType != "auth" && modType != "account" && modType != "password" && modType != "session" {
				continue
			}
			start = 3
		}
		for _, fld := range fields[start:] {
			if strings.EqualFold(path.Base(fld), "pam_permit.so") {
				return true
			}
		}
	}
	return false
}

func v2ParityHasDockerInsecureRegistry(text string) bool {
	if !strings.Contains(strings.ToLower(text), "insecure-registries") {
		return false
	}
	var obj map[string]any
	if json.Unmarshal([]byte(text), &obj) == nil {
		if rawList, ok := obj["insecure-registries"].([]any); ok {
			for _, item := range rawList {
				if s, ok := item.(string); ok && v2ParityIsNonLoopbackRegistry(s) {
					return true
				}
			}
			return false
		}
	}
	idx := strings.Index(strings.ToLower(text), "insecure-registries")
	if idx < 0 {
		return false
	}
	rest := text[idx+len("insecure-registries"):]
	start := strings.IndexByte(rest, '[')
	end := strings.IndexByte(rest, ']')
	if start >= 0 && end > start {
		var list []string
		if json.Unmarshal([]byte(rest[start:end+1]), &list) == nil {
			for _, s := range list {
				if v2ParityIsNonLoopbackRegistry(s) {
					return true
				}
			}
		}
	}
	return false
}

func v2ParityIsNonLoopbackRegistry(entry string) bool {
	s := strings.TrimSpace(entry)
	if s == "" {
		return false
	}
	host := s
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			host = u.Hostname()
		}
	} else if h, _, err := net.SplitHostPort(s); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return !addr.IsLoopback()
	}
	if pfx, err := netip.ParsePrefix(host); err == nil {
		return !pfx.Addr().IsLoopback()
	}
	return true
}

func v2ParityHasSudoersUnrestLine(lines []string) bool {
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") || strings.Contains(t, "$USER") {
			continue
		}
		fields := strings.Fields(t)
		if len(fields) == 0 || strings.EqualFold(fields[0], "root") || strings.EqualFold(fields[0], "defaults") {
			continue
		}
		if v2ParitySudoersUnrestRE.MatchString(t) {
			return true
		}
	}
	return false
}

func v2ParityHeredocExpands(hdoc *syntax.Redirect) bool {
	if hdoc == nil || hdoc.Hdoc == nil || hdoc.Word == nil {
		return false
	}
	// If the delimiter word has any quoting, the shell does not expand the body.
	for _, part := range hdoc.Word.Parts {
		switch part := part.(type) {
		case *syntax.SglQuoted, *syntax.DblQuoted:
			return false
		case *syntax.Lit:
			if strings.Contains(part.Value, "\\") {
				return false
			}
		}
	}
	expands := false
	syntax.Walk(hdoc.Hdoc, func(n syntax.Node) bool {
		switch n.(type) {
		case *syntax.ParamExp, *syntax.CmdSubst, *syntax.ArithmExp:
			expands = true
			return false
		}
		return true
	})
	return expands
}

func v2ParityExpandHomeHeader(rawPath, home string) string {
	h := strings.TrimRight(home, "/")
	if h == "" {
		return rawPath
	}
	switch {
	case rawPath == "$HOME" || rawPath == "${HOME}":
		return h
	case strings.HasPrefix(rawPath, "$HOME/"):
		return h + rawPath[len("$HOME"):]
	case strings.HasPrefix(rawPath, "${HOME}/"):
		return h + rawPath[len("${HOME}"):]
	}
	return rawPath
}
