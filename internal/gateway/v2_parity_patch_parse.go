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

	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

var v2ParitySudoersUnrestRE = regexp.MustCompile(`(?i)\bALL\s*=\s*\(\s*ALL(?:\s*:\s*ALL)?\s*\)\s+NOPASSWD\s*:\s*ALL\b`)

type v2ParityFileOp struct {
	rawPath  string
	cwd      string
	mutating bool
	delete    bool
	expanding bool
	read      bool
	added    string
	replaced string
	whole    bool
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

func v2ParityExtractShellApplyPatchOps(command, baseCWD, home string, strict bool) []v2ParityFileOp {
	file, err := shellparse.ParseBashErr(command)
	if err != nil {
		return nil
	}

	funcs := map[string]*syntax.FuncDecl{}
	called := map[string]bool{}
	for _, stmt := range file.Stmts {
		v2ParityCollectFuncDecls(stmt, funcs)
	}
	for _, stmt := range file.Stmts {
		v2ParityCollectCallsInNode(stmt, funcs, called)
	}
	for changed := true; changed; {
		changed = false
		for name, fn := range funcs {
			if !called[name] {
				continue
			}
			before := len(called)
			v2ParityCollectCallsInNode(fn.Body, funcs, called)
			if len(called) > before {
				changed = true
			}
		}
	}

	var ops []v2ParityFileOp
	curCWD := baseCWD
	v2ParityWalkStmtsForPatch(file.Stmts, &curCWD, home, strict, called, &ops)
	return ops
}

func v2ParityCollectFuncDecls(node syntax.Node, funcs map[string]*syntax.FuncDecl) {
	syntax.Walk(node, func(n syntax.Node) bool {
		if fn, ok := n.(*syntax.FuncDecl); ok && fn.Name != nil {
			funcs[fn.Name.Value] = fn
		}
		return true
	})
}

func v2ParityCollectCallsInNode(node syntax.Node, funcs map[string]*syntax.FuncDecl, called map[string]bool) {
	syntax.Walk(node, func(n syntax.Node) bool {
		if _, isFn := n.(*syntax.FuncDecl); isFn {
			return false
		}
		if ce, ok := n.(*syntax.CallExpr); ok && len(ce.Args) > 0 {
			if lit := ce.Args[0].Lit(); lit != "" {
				if _, exists := funcs[lit]; exists {
					called[lit] = true
				}
			}
		}
		return true
	})
}

func v2ParityWalkStmtsForPatch(stmts []*syntax.Stmt, cwd *string, home string, strict bool, called map[string]bool, ops *[]v2ParityFileOp) {
	for _, stmt := range stmts {
		v2ParityWalkStmtForPatch(stmt, cwd, home, strict, called, ops)
	}
}

func v2ParityWalkStmtForPatch(stmt *syntax.Stmt, cwd *string, home string, strict bool, called map[string]bool, ops *[]v2ParityFileOp) {
	if stmt == nil || stmt.Cmd == nil {
		return
	}
	switch c := stmt.Cmd.(type) {
	case *syntax.CallExpr:
		if len(c.Args) == 0 {
			return
		}
		prog, ok := hookpaths.StaticWord(c.Args[0], home)
		if !ok {
			prog = c.Args[0].Lit()
		}
		base := path.Base(strings.ReplaceAll(prog, `\`, "/"))
		if base == "cd" && len(c.Args) >= 2 {
			if dir, ok := hookpaths.StaticWord(c.Args[1], home); ok && dir != "" {
				if filepath.IsAbs(dir) {
					*cwd = filepath.Clean(dir)
				} else if *cwd != "" {
					*cwd = filepath.Clean(strings.TrimRight(*cwd, "/") + "/" + dir)
				}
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
		v2ParityWalkStmtForPatch(c.X, cwd, home, strict, called, ops)
		v2ParityWalkStmtForPatch(c.Y, cwd, home, strict, called, ops)
	case *syntax.Block:
		v2ParityWalkStmtsForPatch(c.Stmts, cwd, home, strict, called, ops)
	case *syntax.Subshell:
		subCWD := *cwd
		v2ParityWalkStmtsForPatch(c.Stmts, &subCWD, home, strict, called, ops)
	case *syntax.IfClause:
		for clause := c; clause != nil; clause = clause.Else {
			v2ParityWalkStmtsForPatch(clause.Cond, cwd, home, strict, called, ops)
			v2ParityWalkStmtsForPatch(clause.Then, cwd, home, strict, called, ops)
		}
	case *syntax.WhileClause:
		v2ParityWalkStmtsForPatch(c.Cond, cwd, home, strict, called, ops)
		v2ParityWalkStmtsForPatch(c.Do, cwd, home, strict, called, ops)
	case *syntax.ForClause:
		v2ParityWalkStmtsForPatch(c.Do, cwd, home, strict, called, ops)
	case *syntax.CaseClause:
		for _, item := range c.Items {
			v2ParityWalkStmtsForPatch(item.Stmts, cwd, home, strict, called, ops)
		}
	case *syntax.FuncDecl:
		if c.Name != nil && (strict || called[c.Name.Value]) {
			fnCWD := *cwd
			v2ParityWalkStmtForPatch(c.Body, &fnCWD, home, strict, called, ops)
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
	if !strings.Contains(text, "*** Begin Patch") {
		return nil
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
	for _, rawLine := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if !inPatch {
			if strings.TrimSpace(rawLine) == "*** Begin Patch" {
				inPatch = true
			}
			continue
		}
		if strings.HasPrefix(rawLine, "*** End Patch") {
			flush()
			inPatch = false
			continue
		}
		if rest, ok := strings.CutPrefix(rawLine, "*** Add File:"); ok {
			flush()
			cur = &v2ParityPatchSection{path: strings.TrimSpace(rest), mutating: true, whole: true}
			continue
		}
		if rest, ok := strings.CutPrefix(rawLine, "*** Update File:"); ok {
			flush()
			cur = &v2ParityPatchSection{path: strings.TrimSpace(rest), mutating: true}
			continue
		}
		if rest, ok := strings.CutPrefix(rawLine, "*** Delete File:"); ok {
			flush()
			cur = &v2ParityPatchSection{path: strings.TrimSpace(rest), mutating: true, delete: true}
			continue
		}
		if rest, ok := strings.CutPrefix(rawLine, "*** Move to:"); ok {
			if cur != nil {
				cur.moveTo = strings.TrimSpace(rest)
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

func v2ParityLexicalAbs(rawPath, cwd string) string {
	rawPath = strings.TrimSpace(rawPath)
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
	rawPath = strings.TrimSpace(rawPath)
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
	s := strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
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
		switch part.(type) {
		case *syntax.SglQuoted, *syntax.DblQuoted:
			return false
		case *syntax.Lit:
			if strings.Contains(part.(*syntax.Lit).Value, "\\") {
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
