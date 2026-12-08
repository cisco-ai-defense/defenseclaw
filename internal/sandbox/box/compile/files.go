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

package compile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/workspace"
)

// FilePlan is a host-validated workspace view immediately before Box starts.
// Masked paths are relative to Workspace, while every other path is absolute.
// A caller creates CreateProtected directories before launching Box.
type FilePlan struct {
	GOOS         string
	OperatorHome string
	DataDir      string
	Workspace    string
	SandboxHome  string
	HookFailures string
	BoxDir       string
	PrivateDir   string
	ReadOnly     []string
	// ManagedPolicyDir exists only in the per-session /etc overlay. It is
	// readable by the harness but never writable or executable by the agent.
	ManagedPolicyDir  string
	Executables       []string
	DeniedExecutables []string
	ShellBuiltins     []string
	Masked            []workspace.MaskedPath
	Protected         []string
}

// NativeFiles are the [agent.filesystem] grants and denials in box.toml.
// Each tool has to receive its own corresponding subset from the runtime.
type NativeFiles struct {
	Read      []string
	Write     []string
	List      []string
	Exec      []string
	Deny      []string
	DenyWrite []string
}

// FilePolicy has both enforcement layers: native file grants and Dogwood
// rules for hosted shell and Python operations.
type FilePolicy struct {
	Native          NativeFiles
	Policy          string
	CreateProtected []string
	Warnings        []string
}

// CompileFiles renders the two Box filesystem layers from a concrete
// workspace scan. A missing mask is still forbidden by policy; Linux cannot
// place an absent path in [agent.filesystem] deny.
func CompileFiles(eff *packs.Effective, plan FilePlan) (FilePolicy, error) {
	if err := Check(eff); err != nil {
		return FilePolicy{}, err
	}
	if plan.GOOS != "linux" && plan.GOOS != "darwin" {
		return FilePolicy{}, ruleUnenforceable(eff, "workspace.platform")
	}
	if plan.ManagedPolicyDir != "" && (plan.GOOS != "linux" ||
		(plan.ManagedPolicyDir != "/etc/claude-code" && plan.ManagedPolicyDir != "/etc/codex") ||
		!slices.Contains(plan.ReadOnly, plan.ManagedPolicyDir) ||
		slices.Contains(plan.Executables, plan.ManagedPolicyDir)) {
		return FilePolicy{}, ruleUnenforceable(eff, "workspace.managed_policy")
	}
	for _, p := range []string{plan.OperatorHome, plan.DataDir, plan.Workspace, plan.SandboxHome, plan.HookFailures, plan.BoxDir, plan.PrivateDir} {
		if !absoluteClean(p) || pathHasSymlink(p) {
			return FilePolicy{}, ruleUnenforceable(eff, "workspace.paths")
		}
	}
	// Box owns every path beneath box_dir as trusted state, including its
	// bin, run, trust and private directories. Agent-writable paths live in
	// a sibling so Box can accept HOME and cannot expose its own state.
	agentDir := filepath.Join(filepath.Dir(plan.BoxDir), "agent")
	if pathsOverlap(plan.Workspace, plan.DataDir) || pathsOverlap(plan.Workspace, plan.BoxDir) ||
		filepath.Base(plan.BoxDir) != "view" ||
		plan.PrivateDir != filepath.Join(filepath.Dir(plan.BoxDir), "private") ||
		pathsOverlap(plan.Workspace, agentDir) ||
		!pathContains(agentDir, plan.SandboxHome) || !pathContains(agentDir, plan.HookFailures) ||
		plan.SandboxHome == agentDir || plan.HookFailures == agentDir ||
		pathsOverlap(plan.SandboxHome, plan.HookFailures) ||
		pathsOverlap(plan.PrivateDir, plan.BoxDir) ||
		pathsOverlap(plan.PrivateDir, plan.Workspace) {
		return FilePolicy{}, ruleUnenforceable(eff, "workspace.box_dir")
	}
	roots := []string{plan.Workspace, plan.SandboxHome, plan.HookFailures}
	out := FilePolicy{Native: NativeFiles{
		Read:  slices.Clone(roots),
		Write: slices.Clone(roots),
		Exec:  slices.Clone(plan.Executables),
	}}
	if plan.GOOS == "darwin" {
		out.Native.List = slices.Clone(roots)
	}
	for _, p := range append(slices.Clone(plan.ReadOnly), plan.Executables...) {
		managedRead := p == plan.ManagedPolicyDir && slices.Contains(plan.ReadOnly, p)
		if !absoluteClean(p) || pathHasSymlink(p) || pathsOverlap(p, plan.PrivateDir) ||
			pathsOverlap(p, plan.BoxDir) ||
			pathsOverlap(p, plan.DataDir) && !pathContains(agentDir, p) ||
			pathsOverlap(p, filepath.Join(plan.OperatorHome, ".claude")) ||
			pathsOverlap(p, filepath.Join(plan.OperatorHome, ".codex")) ||
			pathsOverlap(p, "/etc/claude-code") && !managedRead ||
			pathsOverlap(p, "/etc/codex") && !managedRead {
			return FilePolicy{}, ruleUnenforceable(eff, "workspace.grants")
		}
		if slices.Contains(plan.ReadOnly, p) && !pathContains(agentDir, p) && !managedRead {
			return FilePolicy{}, ruleUnenforceable(eff, "workspace.read_only")
		}
		out.Native.Read = append(out.Native.Read, p)
	}
	var b strings.Builder
	moveAncestors := make(map[string]bool)
	add := func(id, effect, actions, condition string) {
		fmt.Fprintf(&b, "@id(%s)\n%s (principal, action %s, resource)\nwhen { %s };\n\n",
			strconv.Quote(id), effect, actions, condition)
	}
	readRoots := append(slices.Clone(roots), plan.ReadOnly...)
	// Hosted shell programs commonly redirect to the virtual null device.
	// This grants that one device path, not any host filesystem tree.
	add("dev_null", "permit", `in [Box::Action::"fs:read", Box::Action::"fs:write"]`,
		`context.input.path == "/dev/null"`)
	for i, p := range readRoots {
		add(fmt.Sprintf("file_read_%d", i), "permit", `== Box::Action::"fs:read"`,
			pathWithin(plan.OperatorHome, p))
	}
	for i, p := range roots {
		// The root directory itself is read-only; a hosted program may
		// change its children, subject to masks and protected forbids.
		child := pathBelow(plan.OperatorHome, p)
		add(fmt.Sprintf("file_write_%d", i), "permit", `== Box::Action::"fs:write"`, child)
		add(fmt.Sprintf("file_delete_%d", i), "permit", `== Box::Action::"fs:delete"`, child)
		add(fmt.Sprintf("file_move_%d", i), "permit", `== Box::Action::"fs:move"`, child)
	}
	for i, p := range plan.Executables {
		info, err := os.Lstat(p)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || (!info.IsDir() && !info.Mode().IsRegular()) ||
			info.IsDir() && (isSystemExecRoot(p) || pathContains(p, plan.OperatorHome)) {
			return FilePolicy{}, ruleUnenforceable(eff, "commands.exec")
		}
		condition := fieldAt(plan.OperatorHome, p, "program_path")
		if info.IsDir() {
			condition = fieldBelow(plan.OperatorHome, p, "program_path")
		}
		add(fmt.Sprintf("command_spawn_%d", i), "permit", `== Box::Action::"shell:spawn"`, condition)
	}
	for i, name := range plan.ShellBuiltins {
		if !simpleProgramName(name) {
			return FilePolicy{}, ruleUnenforceable(eff, "commands.shell")
		}
		add(fmt.Sprintf("command_builtin_%d", i), "permit", `== Box::Action::"shell:exec"`,
			"context.input.program == "+strconv.Quote(name))
	}
	for i, p := range plan.DeniedExecutables {
		if !absoluteClean(p) || pathHasSymlink(p) || pathsOverlap(p, plan.PrivateDir) {
			return FilePolicy{}, ruleUnenforceable(eff, "commands.deny")
		}
		info, err := os.Lstat(p)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || (!info.IsDir() && !info.Mode().IsRegular()) {
			return FilePolicy{}, ruleUnenforceable(eff, "commands.deny")
		}
		out.Native.Deny = append(out.Native.Deny, p)
		condition := fieldAt(plan.OperatorHome, p, "program_path")
		if info.IsDir() {
			condition = fieldWithin(plan.OperatorHome, p, "program_path")
		}
		add(fmt.Sprintf("command_deny_%d", i), "forbid", `== Box::Action::"shell:spawn"`, condition)
	}
	for i, mask := range plan.Masked {
		rel := filepath.Clean(filepath.FromSlash(mask.Rel))
		if mask.Rel == "" || filepath.IsAbs(rel) || rel == "." || rel == ".." ||
			strings.HasPrefix(rel, ".."+string(filepath.Separator)) || mask.Hardlinked {
			return FilePolicy{}, ruleUnenforceable(eff, "workspace.masks")
		}
		p := filepath.Join(plan.Workspace, rel)
		if !absoluteClean(p) || !pathContains(plan.Workspace, p) || pathHasSymlink(p) {
			return FilePolicy{}, ruleUnenforceable(eff, "workspace.masks")
		}
		condition := pathAt(plan.OperatorHome, p)
		if mask.Dir {
			condition = pathWithin(plan.OperatorHome, p)
		}
		add(fmt.Sprintf("mask_%d", i), "forbid",
			`in [Box::Action::"fs:read", Box::Action::"fs:write", Box::Action::"fs:delete", Box::Action::"fs:move"]`,
			condition)
		for ancestor := filepath.Dir(p); ancestor != plan.Workspace; ancestor = filepath.Dir(ancestor) {
			moveAncestors[ancestor] = true
		}
		info, err := os.Lstat(p)
		switch {
		case err == nil && info.Mode()&os.ModeSymlink != 0:
			return FilePolicy{}, ruleUnenforceable(eff, "workspace.masks")
		case err == nil && info.IsDir() != mask.Dir:
			return FilePolicy{}, ruleUnenforceable(eff, "workspace.masks")
		case err == nil:
			out.Native.Deny = append(out.Native.Deny, p)
		case !errorsIsNotExist(err):
			return FilePolicy{}, err
		default:
			out.Warnings = append(out.Warnings, "Box cannot natively mask a file absent at launch: "+mask.Rel)
		}
	}
	// The agent's project hook sources are always protected. The renderer may
	// add further pack and repository control directories, but omitting a
	// standard harness directory cannot silently make its hook settings
	// writable in a newly registered Box backend.
	protected := make([]string, 0, len(plan.Protected)+3)
	for _, name := range []string{".git", ".claude", ".codex"} {
		protected = append(protected, filepath.Join(plan.Workspace, name))
	}
	for _, p := range plan.Protected {
		if !slices.Contains(protected, p) {
			protected = append(protected, p)
		}
	}
	for i, p := range protected {
		if !absoluteClean(p) || !pathContains(plan.Workspace, p) || p == plan.Workspace || pathHasSymlink(p) {
			return FilePolicy{}, ruleUnenforceable(eff, "workspace.protected")
		}
		if info, err := os.Lstat(p); err == nil {
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return FilePolicy{}, ruleUnenforceable(eff, "workspace.protected")
			}
		} else if errorsIsNotExist(err) {
			if filepath.Base(p) != ".git" {
				out.CreateProtected = append(out.CreateProtected, p)
				out.Native.DenyWrite = append(out.Native.DenyWrite, p)
			}
		} else {
			return FilePolicy{}, err
		}
		if info, err := os.Lstat(p); err == nil && info.IsDir() {
			out.Native.DenyWrite = append(out.Native.DenyWrite, p)
		}
		add(fmt.Sprintf("protect_%d", i), "forbid",
			`in [Box::Action::"fs:write", Box::Action::"fs:delete", Box::Action::"fs:move"]`,
			pathWithin(plan.OperatorHome, p))
		for ancestor := filepath.Dir(p); ancestor != plan.Workspace; ancestor = filepath.Dir(ancestor) {
			moveAncestors[ancestor] = true
		}
	}
	ancestors := make([]string, 0, len(moveAncestors))
	for p := range moveAncestors {
		ancestors = append(ancestors, p)
	}
	slices.Sort(ancestors)
	for i, p := range ancestors {
		add(fmt.Sprintf("protect_parent_move_%d", i), "forbid", `== Box::Action::"fs:move"`, pathAt(plan.OperatorHome, p))
	}
	out.Policy = b.String()
	return out, nil
}

func errorsIsNotExist(err error) bool { return errors.Is(err, fs.ErrNotExist) }

// pathHasSymlink rejects a link in any existing component. A missing tail is
// allowed because protected directories can be prepared before Box starts.
func pathHasSymlink(p string) bool {
	for cur := p; ; {
		info, err := os.Lstat(cur)
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			return true
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return false
}

func absoluteClean(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && p != string(filepath.Separator)
}

func pathsOverlap(a, b string) bool {
	return pathContains(a, b) || pathContains(b, a)
}

func pathContains(a, b string) bool {
	rel, err := filepath.Rel(a, b)
	return err == nil && (rel == "." || rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func boxPolicyPath(home, p string) string {
	rel, err := filepath.Rel(home, p)
	if err == nil {
		if rel == "." {
			return "~"
		}
		if rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "~/" + filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(p)
}

func pathAt(home, p string) string {
	return fieldAt(home, p, "path")
}

func pathBelow(home, p string) string {
	return fieldBelow(home, p, "path")
}

func pathWithin(home, p string) string {
	return fieldWithin(home, p, "path")
}

func fieldAt(home, p, field string) string {
	return "context.input." + field + " == " + strconv.Quote(boxPolicyPath(home, p))
}

func fieldBelow(home, p, field string) string {
	return "context.input." + field + " like " + strconv.Quote(boxPolicyPath(home, p)+"/*")
}

func fieldWithin(home, p, field string) string {
	return "(" + fieldAt(home, p, field) + " || " + fieldBelow(home, p, field) + ")"
}

func isSystemExecRoot(p string) bool {
	for _, root := range []string{
		"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin",
		"/opt/homebrew/bin", "/opt/homebrew/sbin", "/System", "/Library", "/Applications",
	} {
		if pathContains(p, root) {
			return true
		}
	}
	return false
}

func simpleProgramName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if r != '-' && r != '_' && (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}
