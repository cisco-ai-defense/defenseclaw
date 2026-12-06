// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package kernelpolicy

import (
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	kernel "github.com/defenseclaw/defenseclaw/policies/kernel"
)

// Scope selects the users and connectors of one controls-family policy.
type Scope struct {
	// Mode is the mode the policy is loaded in.
	Mode PolicyMode
	// UIDs are the users the policy covers. Both the uid condition and every
	// path come from exactly these users.
	UIDs []int
	// Connectors limits which enrolled connectors are anchored; nil means
	// every enrolled CLI connector.
	Connectors map[string]bool
}

func (s Scope) allows(connector string) bool {
	if !IsCLIConnector(connector) {
		return false
	}
	return s.Connectors == nil || s.Connectors[connector]
}

// Input is everything Compile reads.
type Input struct {
	Enrollment Enrollment
	Installs   []Install
	Roots      []Root
	FS         FS
	// Observe and Connect select the two post-only policies.
	Observe bool
	Connect bool
	// Controls and Burnin select the controls families; nil omits the family.
	// Compile also adds ready users without a safe enforcing anchor to Burnin,
	// unless an operator deleted that family.
	Controls      *Scope
	Burnin        *Scope
	BurninDeleted bool
	// OptIn are the opt-in control ids the intent turns on. With any,
	// Descendants mirrors Controls (its mode can differ by an operator
	// override) and the descendants-burnin policy mirrors the burn-in one,
	// unless DescendantsBurninDeleted.
	OptIn                    []string
	Descendants              *Scope
	DescendantsBurninDeleted bool
}

// Compiled is the result of a Compile.
type Compiled struct {
	Policies []Policy
	// Notes explain what was left out and why (no anchors, a path outside its
	// home, a lint finding), for status.
	Notes []string
	// OverLimit counts roots left out of a pid anchor by the PID budget, and
	// OverLimitPIDs are their pids: they are not waiting for a policy load
	// (kernel_session_policy_pending), they do not fit (GAP-0089).
	OverLimit     int
	OverLimitPIDs []int
	// Anchored counts roots in a pid anchor per uid.
	Anchored map[int]int
}

// Compile renders the policies Input asks for. It never widens: a path that
// does not resolve inside its home is left out, an empty anchor list is never
// emitted (a selector without values would match far more than intended), and
// a lint finding drops the selector, or the policy, that caused it.
func Compile(in Input) (Compiled, error) {
	set, err := kernel.Load()
	if err != nil {
		return Compiled{}, err
	}
	fsys := in.FS
	if fsys == nil {
		fsys = OSFS()
	}
	out := Compiled{Anchored: map[int]int{}}
	homes, notes := resolveHomes(fsys, in.Enrollment)
	out.Notes = append(out.Notes, notes...)
	// A descendants policy's header names the digest the helper approves for
	// the opt-in selection it renders. The built-in policies keep the
	// built-in digest, so turning an opt-in on never rewrites (and reloads)
	// them.
	optInDigest := kernel.DigestOf(kernel.Selection{Controls: in.OptIn})
	add := func(family Family, mode PolicyMode, tp tracingPolicy, meta Policy, lintOpts LintOptions) error {
		if family == FamilyDescendants || family == FamilyDescendantsBurnin {
			meta.digest = optInDigest
		}
		policy, dropped, err := finalize(family, mode, tp, meta, lintOpts)
		out.Notes = append(out.Notes, dropped...)
		if err != nil {
			return err
		}
		if policy != nil {
			out.Policies = append(out.Policies, *policy)
		}
		return nil
	}
	lintOpts := LintOptions{Homes: homeList(homes), FS: fsys}

	if in.Observe {
		tp, meta, notes := compileObserve(fsys, set, homes)
		out.Notes = append(out.Notes, notes...)
		if err := add(FamilyObserve, "", tp, meta, lintOpts); err != nil {
			return Compiled{}, err
		}
	}
	if in.Connect {
		tp := compileConnect(set)
		if err := add(FamilyConnect, "", tp, Policy{}, lintOpts); err != nil {
			return Compiled{}, err
		}
	}
	compileFamily := func(family Family, scope *Scope) error {
		if scope == nil {
			return nil
		}
		tp, meta, notes, over := compileControls(fsys, set, in, *scope, homes)
		out.Notes = append(out.Notes, notes...)
		out.OverLimit += len(over)
		out.OverLimitPIDs = append(out.OverLimitPIDs, over...)
		if len(tp.Spec.LsmHooks) == 0 {
			return nil
		}
		return add(family, scope.Mode, tp, meta, lintOpts)
	}
	if err := compileFamily(FamilyControls, in.Controls); err != nil {
		return Compiled{}, err
	}
	burnin := in.Burnin
	if in.BurninDeleted {
		burnin = nil
	}
	if in.Controls != nil && in.Controls.Mode == PolicyEnforce && !in.BurninDeleted {
		// The enforcing policy has at most one binary uid. Ready users it
		// cannot safely deny stay measured by the monitor-only family.
		enforced := map[int]bool{}
		for _, policy := range out.Policies {
			if policy.Family == FamilyControls && policy.Mode == PolicyEnforce {
				for _, uid := range policy.UIDs {
					enforced[uid] = true
				}
			}
		}
		potential := map[int]bool{}
		for _, root := range in.Roots {
			if in.Controls.allows(root.Connector) {
				potential[root.UID] = true
			}
		}
		for _, install := range in.Installs {
			if in.Controls.allows(install.Connector) && len(install.Native) > 0 {
				potential[install.UID] = true
			}
		}
		var monitorUIDs []int
		for _, uid := range in.Controls.UIDs {
			if !enforced[uid] && potential[uid] {
				monitorUIDs = append(monitorUIDs, uid)
			}
		}
		if len(monitorUIDs) > 0 {
			if burnin == nil {
				copyScope := *in.Controls
				copyScope.Mode, copyScope.UIDs = PolicyMonitor, monitorUIDs
				burnin = &copyScope
			} else {
				copyScope := *burnin
				copyScope.UIDs = dedupeInts(append(append([]int(nil), burnin.UIDs...), monitorUIDs...))
				copyScope.Connectors = unionConnectors(burnin.Connectors, in.Controls.Connectors)
				burnin = &copyScope
			}
		}
	}
	if err := compileFamily(FamilyBurnin, burnin); err != nil {
		return Compiled{}, err
	}
	if len(in.OptIn) > 0 {
		var optin []kernel.Control
		for _, id := range in.OptIn {
			if control, ok := set.OptInControl(id); ok {
				optin = append(optin, control)
			}
		}
		descendantsBurnin := burnin
		if in.DescendantsBurninDeleted {
			descendantsBurnin = nil
		}
		for _, f := range []struct {
			family Family
			scope  *Scope
		}{{FamilyDescendants, in.Descendants}, {FamilyDescendantsBurnin, descendantsBurnin}} {
			if f.scope == nil {
				continue
			}
			tp, meta, notes := compileDescendants(fsys, in, *f.scope, homes, optin)
			out.Notes = append(out.Notes, notes...)
			if len(tp.Spec.LsmHooks) == 0 {
				continue
			}
			if err := add(f.family, f.scope.Mode, tp, meta, lintOpts); err != nil {
				return Compiled{}, err
			}
		}
	}
	countAnchored(&out, in)
	sort.SliceStable(out.Policies, func(i, j int) bool {
		return familyRank(out.Policies[i].Family) < familyRank(out.Policies[j].Family)
	})
	return out, nil
}

func dedupeInts(values []int) []int {
	seen := map[int]bool{}
	for _, value := range values {
		seen[value] = true
	}
	out := make([]int, 0, len(seen))
	for value := range seen {
		out = append(out, value)
	}
	sort.Ints(out)
	return out
}

func unionConnectors(a, b map[string]bool) map[string]bool {
	if a == nil || b == nil {
		return nil
	}
	out := make(map[string]bool, len(a)+len(b))
	for connector, enabled := range a {
		if enabled {
			out[connector] = true
		}
	}
	for connector, enabled := range b {
		if enabled {
			out[connector] = true
		}
	}
	return out
}

func familyRank(f Family) int {
	for i, family := range Families {
		if family == f {
			return i
		}
	}
	return len(Families)
}

// countAnchored records how many roots each user has in a pid anchor.
func countAnchored(out *Compiled, in Input) {
	for _, policy := range out.Policies {
		if policy.Family != FamilyControls && policy.Family != FamilyBurnin {
			continue
		}
		anchored := map[int]bool{}
		for _, pid := range policy.PIDs {
			anchored[pid] = true
		}
		for _, root := range in.Roots {
			if anchored[root.PID] {
				out.Anchored[root.UID]++
			}
		}
	}
}

func homeList(homes map[int]string) []string {
	seen := map[string]bool{}
	for _, home := range homes {
		seen[home] = true
	}
	return sortedKeys(seen)
}

// resolveHomes resolves each enrolled uid's home once.
func resolveHomes(fsys FS, e Enrollment) (map[int]string, []string) {
	homes := map[int]string{}
	var notes []string
	for _, uid := range e.UIDs() {
		home := e.HomeOf(uid)
		real, err := fsys.EvalSymlinks(home)
		if err != nil || !filepath.IsAbs(real) || real == "/" {
			notes = append(notes, fmt.Sprintf("home_unresolved:%d", uid))
			continue
		}
		if info, err := fsys.Stat(real); err != nil || !info.IsDir() {
			notes = append(notes, fmt.Sprintf("home_unresolved:%d", uid))
			continue
		}
		homes[uid] = real
	}
	return homes, notes
}

// resolveUnder resolves a home-relative name to the path the kernel will
// report when it is opened: symlinks resolved, and only when the result stays
// strictly inside the home. A name that does not exist yet keeps its name
// below its deepest existing ancestor, so a file created later is still named.
func resolveUnder(fsys FS, home, rel string, dir bool) (string, bool) {
	full := filepath.Join(home, rel)
	if real, err := fsys.EvalSymlinks(full); err == nil {
		if !inside(home, real) || real == home {
			return "", false
		}
		full = real
	} else {
		ancestor, rest := filepath.Dir(full), filepath.Base(full)
		for ancestor != home && ancestor != "/" && ancestor != "." {
			if real, err := fsys.EvalSymlinks(ancestor); err == nil {
				if !inside(home, real) {
					return "", false
				}
				full = filepath.Join(real, rest)
				break
			}
			rest = filepath.Join(filepath.Base(ancestor), rest)
			ancestor = filepath.Dir(ancestor)
		}
	}
	if dir {
		full += "/"
	}
	return full, true
}

// maxResolvedPath bounds a resolved path. The user controls what a link in
// the home points to; a value Tetragon would refuse to load must drop that
// one path, not the policy every other user shares.
const maxResolvedPath = 512

// usablePath reports whether a resolved path may become a policy value. For an
// Override selector it also refuses the paths lint rule 4 forbids, which a
// user could reach by pointing a key name at, say, a provider credential.
// Each refusal drops the one path and is reported; it never changes what the
// other users are protected from.
func usablePath(resolved string, override bool) bool {
	if len(resolved) > maxResolvedPath || !utf8.ValidString(resolved) {
		return false
	}
	for _, r := range resolved {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return !override || forbiddenOverride(resolved) == ""
}

// homeRooted reports whether value lies in the state root fragment names
// directly under one of homes: /home/u/.kube/x for "/.kube/", never
// /home/u/src/.kube/x.
func homeRooted(value, fragment string, homes []string) bool {
	lower := strings.ToLower(value)
	if !strings.HasSuffix(lower, "/") {
		lower += "/"
	}
	for _, home := range homes {
		if strings.HasPrefix(lower, strings.ToLower(strings.TrimSuffix(home, "/"))+fragment) {
			return true
		}
	}
	return false
}

// descendantsWaived reports whether rule 4 lets a descendants Override name
// value: its forbidden fragment is one the opt-in controls protect, it names
// no other forbidden fragment, and it lies in that state root directly under
// an enrolled home. Compile and lint use this one test, so lint never drops a
// selector over a path compile kept.
func descendantsWaived(value string, homes []string) bool {
	fragment := forbiddenOverride(value)
	return fragment != "" && descendantsWaivable[fragment] && waivableOnly(value) && homeRooted(value, fragment, homes)
}

// descendantsUsable reports whether the path a catalog name (home/rel)
// resolves to may become a value of a descendants Override: a usable path
// that names no fragment rule 4 forbids, or one in the same state root as the
// name (~/.kube/config linked to ~/.kube/configs/prod.yaml stays denied). A
// user who points a protected name elsewhere (into ~/.git, or into another
// agent's state root) drops that one path with a note, never the selector
// every other path shares.
func descendantsUsable(home, rel, resolved string) bool {
	if !usablePath(resolved, false) {
		return false
	}
	fragment := forbiddenOverride(resolved)
	if fragment == "" {
		return true
	}
	homes := []string{home}
	return descendantsWaived(resolved, homes) && forbiddenOverride(path.Join(home, rel)) == fragment
}

// linkReader is an FS that reads a symlink's own target.
type linkReader interface {
	Readlink(path string) (string, error)
}

// maxLinkHops bounds the links followed from one catalog name (the
// kernel's own limit is 40).
const maxLinkHops = 40

// linkNamesOf are the symlinks on the way from each enrolled home to a
// write control's file whose resolved path was kept: ~/.cursor/hooks.json
// linked to ~/.cursor/hooks.d/real.json, ~/.cursor itself linked to a
// dotfiles folder, and every link in a chain (~/.cursor/hooks.json to
// ~/dotfiles/cursor/hooks.json with ~/dotfiles linked to ~/src/dotfiles).
// A value of the open selector names the file a chain ends at, never a link,
// so removing or replacing a link would free a name at which a new file
// matches no selector. Each link is named the way Tetragon names its dentry:
// its real folder and its own name. A link that cannot be named (outside
// the home, in a root rule 4 does not waive, unreadable, dangling, or past
// maxLinkHops) is reported with NoteSymlinkedName for its catalog name; the
// file it points to stays denied.
func linkNamesOf(fsys FS, homes []string, rels []string, kept map[string]bool) (names, notes []string) {
	seen := map[string]bool{}
	reader, canRead := fsys.(linkReader)
	for _, home := range homes {
		home = strings.TrimSuffix(home, "/")
		for _, rel := range rels {
			if resolved, ok := resolveUnder(fsys, home, rel, false); !ok || !kept[resolved] {
				continue
			}
			uncovered, hops := false, 0
			visited := map[string]bool{}
			queue := []string{path.Join(home, rel)}
			for len(queue) > 0 && !uncovered {
				p := queue[0]
				queue = queue[1:]
				if !inside(home, p) || p == home {
					// The chain left the home: its links cannot be values.
					uncovered = true
					break
				}
				for q := p; q != home && inside(home, q); q = path.Dir(q) {
					parent, err := fsys.EvalSymlinks(path.Dir(q))
					if err != nil {
						continue
					}
					dn := path.Join(parent, path.Base(q))
					info, err := fsys.Lstat(dn)
					if err != nil || info.Mode()&fs.ModeSymlink == 0 || visited[dn] {
						continue
					}
					visited[dn] = true
					if !inside(home, dn) || !usablePath(dn, false) || (forbiddenOverride(dn) != "" && !descendantsWaived(dn, homes)) {
						uncovered = true
						break
					}
					seen[dn] = true
					target, err := "", error(nil)
					if canRead {
						target, err = reader.Readlink(dn)
					}
					if hops++; !canRead || err != nil || hops > maxLinkHops {
						uncovered = true
						break
					}
					if !path.IsAbs(target) {
						target = path.Join(path.Dir(dn), target)
					}
					// As written: an absolute target may end in a slash.
					target = path.Clean(target)
					// A dangling link: the file it would lead to is not
					// made yet, and no value names where it would be.
					if !linkTargetExists(fsys, target) {
						uncovered = true
						break
					}
					// The link replaces q in p: walk what the rest of p now
					// goes through.
					queue = append(queue, path.Clean(target+strings.TrimPrefix(p, q)))
				}
			}
			if uncovered {
				notes = append(notes, NoteSymlinkedName+":"+path.Join(home, rel))
			}
		}
	}
	return sortedKeys(seen), notes
}

// linkTargetExists reports whether a link's target exists, itself a link or
// not: its folder resolves and its own name is there.
func linkTargetExists(fsys FS, target string) bool {
	parent, err := fsys.EvalSymlinks(path.Dir(target))
	if err != nil {
		return false
	}
	_, err = fsys.Lstat(path.Join(parent, path.Base(target)))
	return err == nil
}

// DescendantPaths resolves a catalog control's per-home file names and
// the directory entries used by name-changing operations. Homes must already
// be resolved. Both kernel backends use this to apply the same home boundary
// and symlink rules before translating paths into their own match format.
func DescendantPaths(fsys FS, homes []string, control kernel.Control) (files, links, folders, notes []string) {
	files, _, notes = pathsWith(fsys, homes, control.Files, nil, descendantsUsable)
	if control.Access == kernel.AccessWrite {
		// Removing or replacing a link frees the name the agent reads.
		var linkNotes []string
		links, linkNotes = linkNamesOf(fsys, homes, control.Files, toSet(files))
		notes = append(notes, linkNotes...)
	}
	folders = foldersOf(append(append([]string(nil), files...), links...), homes)
	return
}

// descendantsHomes are the homes the opt-in controls name. Enforce scope
// already names one home (the binary user's). A monitor scope names only the
// homes of the users its anchor follows: the owners of its live root pids, or
// the binary user. Every other home names files no anchored process is
// matched on, and listing every enrolled home overflowed the 512-value lists
// past about eight users, which dropped the rename selector from burn-in.
// At most MaxPIDs homes, so each list stays far under maxValues.
func descendantsHomes(in Input, a anchorSet, homes map[int]string) []string {
	owners := map[int]bool{}
	switch {
	case len(a.pids) > 0:
		for _, root := range in.Roots {
			if slices.Contains(a.pids, root.PID) {
				owners[root.UID] = true
			}
		}
	case len(a.binList) > 0:
		owners[a.binaryUID] = true
	}
	var dirs []string
	for _, uid := range a.uids {
		if owners[uid] && homes[uid] != "" {
			dirs = append(dirs, homes[uid])
		}
	}
	return dirs
}

// foldersOf are the folders between each resolved file and the enrolled home
// it is in: renaming one moves the file out from under the name the open
// selector matches. They come from the resolved path, so with ~/.aws linked
// to ~/dotfiles/aws, ~/dotfiles is one of them. A folder rule 4 forbids is
// kept only when descendantsWaived allows it.
func foldersOf(files, homes []string) []string {
	seen := map[string]bool{}
	for _, file := range files {
		for _, home := range homes {
			home = strings.TrimSuffix(home, "/")
			if !strings.HasPrefix(file, home+"/") {
				continue
			}
			for dir := path.Dir(file); dir != home && strings.HasPrefix(dir, home+"/"); dir = path.Dir(dir) {
				if usablePath(dir, false) && (forbiddenOverride(dir) == "" || descendantsWaived(dir, homes)) {
					seen[dir] = true
				}
			}
		}
	}
	return sortedKeys(seen)
}

// pathsFor resolves a control's exact files and directories for every home.
func pathsFor(fsys FS, homes []string, files, dirs []string, override bool) (exact, prefixes, notes []string) {
	return pathsWith(fsys, homes, files, dirs, func(_, _, resolved string) bool { return usablePath(resolved, override) })
}

// pathsWith is pathsFor with the test a path must pass: the home, the
// home-relative name and what it resolves to.
func pathsWith(fsys FS, homes []string, files, dirs []string, usable func(home, rel, resolved string) bool) (exact, prefixes, notes []string) {
	one := func(home, rel string, dir bool) (string, bool) {
		resolved, ok := resolveUnder(fsys, home, strings.TrimSuffix(rel, "/"), dir)
		switch {
		case !ok:
			notes = append(notes, "path_outside_home:"+filepath.Join(home, rel))
		case !usable(home, rel, resolved):
			notes = append(notes, "path_not_usable:"+filepath.Join(home, rel))
			ok = false
		}
		return resolved, ok
	}
	for _, home := range homes {
		for _, rel := range files {
			if resolved, ok := one(home, rel, false); ok {
				exact = append(exact, resolved)
			}
		}
		for _, rel := range dirs {
			if resolved, ok := one(home, rel, true); ok {
				prefixes = append(prefixes, resolved)
			}
		}
	}
	return dedupe(exact), dedupe(prefixes), notes
}

func toSet(values []string) map[string]bool {
	set := make(map[string]bool, len(values))
	for _, value := range values {
		set[value] = true
	}
	return set
}

func dedupe(values []string) []string {
	seen := map[string]bool{}
	for _, value := range values {
		seen[value] = true
	}
	return sortedKeys(seen)
}

func hostNS() []tpNamespace {
	return []tpNamespace{{Namespace: "Pid", Operator: "In", Values: []string{hostNamespace}}}
}

func basePolicy() tracingPolicy {
	return tracingPolicy{APIVersion: apiVersion, Kind: kindPolicy}
}

// fileArgs are the arguments of the file_open hook: the opened file, its
// open mode and the opener's uid. The uid is read from the open's credentials,
// so it names the user whose process opened the file, not a file owner.
func fileArgs(withUID bool) []tpArg {
	args := []tpArg{
		{Index: 0, Type: "file"},
		{Index: 0, Type: "uint32", Resolve: "f_mode", Label: "f_mode"},
	}
	if withUID {
		args = append(args, tpArg{Index: 0, Type: "uint32", Resolve: "f_cred.uid.val", Label: "opener_uid"})
	}
	return args
}

const writeMask = "2" // FMODE_WRITE: refused before O_TRUNC truncates (trunc_check.out)

func postAction(rateLimit string) tpAction {
	return tpAction{Action: "Post", RateLimit: rateLimit, RateLimitScope: "process"}
}

func compileObserve(fsys FS, set kernel.Set, homes map[int]string) (tracingPolicy, Policy, []string) {
	homeDirs := homeList(homes)
	tp := basePolicy()
	// One selector per operator and access, all in one file_open hook:
	// Tetragon 1.7.0 keeps only the last lsmhooks entry of a hook name in a
	// policy (oneHookPerName), so a second file_open entry would silently
	// replace the first.
	type bucket struct {
		operator string
		write    bool
	}
	order := []bucket{{"Equal", false}, {"Prefix", false}, {"Equal", true}, {"Prefix", true}}
	values := map[bucket][]string{}
	var notes []string
	for _, group := range set.Observe.Groups {
		files, dirs, access := group.Files, group.Dirs, group.Access
		if group.FromControl != "" {
			control, _ := set.Control(group.FromControl)
			files, dirs = control.Files, control.Dirs
		}
		var exact, prefixes []string
		if group.Scope == "system" {
			exact = append(exact, files...)
			prefixes = append(prefixes, dirs...)
		} else {
			var n []string
			exact, prefixes, n = pathsFor(fsys, homeDirs, files, dirs, false)
			notes = append(notes, n...)
		}
		write := access == kernel.AccessWrite
		values[bucket{"Equal", write}] = append(values[bucket{"Equal", write}], exact...)
		values[bucket{"Prefix", write}] = append(values[bucket{"Prefix", write}], prefixes...)
	}
	hook := tpLsm{Hook: "file_open", Args: fileArgs(false)}
	for _, b := range order {
		paths := dedupe(values[b])
		// A very large enrollment splits a list rather than overflow one
		// selector; more selectors than a hook takes fail lint, which drops
		// the policy and says so.
		for len(paths) > 0 {
			n := min(len(paths), maxValues)
			sel := tpSelector{
				MatchNamespaces: hostNS(),
				MatchArgs:       []tpMatchArg{{Args: []int{0}, Operator: b.operator, Values: paths[:n]}},
				MatchActions:    []tpAction{postAction(set.Observe.RateLimit)},
			}
			if b.write {
				sel.MatchArgs = append(sel.MatchArgs, tpMatchArg{Args: []int{1}, Operator: "Mask", Values: []string{writeMask}})
			}
			hook.Selectors = append(hook.Selectors, sel)
			paths = paths[n:]
		}
	}
	if len(hook.Selectors) > 0 {
		tp.Spec.LsmHooks = []tpLsm{hook}
	}
	return tp, Policy{}, notes
}

func compileConnect(set kernel.Set) tracingPolicy {
	tp := basePolicy()
	tp.Spec.Kprobes = []tpKprobe{{
		Call:    "tcp_connect",
		Syscall: false,
		Args:    []tpArg{{Index: 0, Type: "sock"}},
		Selectors: []tpSelector{{
			MatchArgs:    []tpMatchArg{{Args: []int{0}, Operator: "NotDAddr", Values: append([]string(nil), set.Connect.ExcludeDestinations...)}},
			MatchActions: []tpAction{postAction(set.Connect.RateLimit)},
		}},
	}}
	return tp
}

func validBinary(p string) bool {
	return p != "" && len(p) <= maxBinaryLen && path.IsAbs(p) && path.Clean(p) == p && !strings.ContainsRune(p, 0)
}

// anchorSet is who a controls-family policy covers and how it is anchored:
// the enrolled users of the scope, the binaries of one uid (binaryUID) or a
// group of live root pids (monitor only), and the homes its paths come from.
// The controls policy and its opt-in mirror (descendants) share it, so both
// cover exactly the same sessions.
type anchorSet struct {
	uids      []int
	binList   []string
	binaryUID int
	pids      []int
	over      []int
	homeDirs  []string
	notes     []string
}

func anchorsFor(in Input, scope Scope, homes map[int]string) anchorSet {
	var notes []string
	uidSet := map[int]bool{}
	for _, uid := range scope.UIDs {
		if _, ok := homes[uid]; ok && in.Enrollment.Has(uid) {
			uidSet[uid] = true
		}
	}
	uids := make([]int, 0, len(uidSet))
	for uid := range uidSet {
		uids = append(uids, uid)
	}
	sort.Ints(uids)
	if len(uids) == 0 {
		return anchorSet{notes: append(notes, "controls: no enrolled user")}
	}
	// A binary selector can carry only one uid set. Keep its binaries from
	// one uid: taking the union of both would deny one enrolled user's
	// ordinary process when it runs the other user's agent binary. The PID
	// selector covers verified roots only in monitor mode: a numeric PID can
	// be recycled between reconciles, so it must never cause an Override.
	binsByUID := map[int]map[string]bool{}
	addBin := func(uid int, native string) {
		if !validBinary(native) {
			return
		}
		if binsByUID[uid] == nil {
			binsByUID[uid] = map[string]bool{}
		}
		binsByUID[uid][native] = true
	}
	for _, install := range in.Installs {
		if uidSet[install.UID] && scope.allows(install.Connector) {
			for _, native := range install.NativeLaunches {
				addBin(install.UID, native)
			}
			// Native is part of NativeLaunches for a resolved install; it is
			// added too so an Install that names no launch path still anchors.
			for _, native := range install.Native {
				addBin(install.UID, native)
			}
		}
	}
	var pids, over []int
	pidOnly := false
	for _, root := range in.Roots {
		if !uidSet[root.UID] || !scope.allows(root.Connector) {
			continue
		}
		if root.Native {
			addBin(root.UID, root.Exe)
			addBin(root.UID, root.Launch)
		} else {
			pidOnly = true
		}
		if scope.Mode == PolicyEnforce {
			continue
		}
		if len(pids) >= MaxPIDs {
			over = append(over, root.PID)
			continue
		}
		pids = append(pids, root.PID)
	}
	sort.Ints(pids)
	binaryUID := 0
	for _, uid := range uids {
		if len(binsByUID[uid]) > 0 {
			binaryUID = uid
			break
		}
	}
	if len(binsByUID) > 1 && scope.Mode == PolicyEnforce {
		notes = append(notes, WarnBinaryScopeLimited)
	}
	binList := sortedKeys(binsByUID[binaryUID])
	// A monitor policy with live roots uses disjoint PID groups. Keeping the
	// binary selector as well would count an open twice when followChildren
	// and followForks both recognize the same descendant.
	if scope.Mode != PolicyEnforce && len(pids) > 0 {
		binList = nil
		binaryUID = 0
	}
	if len(over) > 0 {
		notes = append(notes, fmt.Sprintf("%s:%d", WarnRootsOverLimit, len(over)))
	}
	// Only a session the binaries cannot cover is left to monitor; a native
	// root of the binary uid is denied through its binary.
	if scope.Mode == PolicyEnforce && pidOnly {
		notes = append(notes, WarnPIDMonitorOnly)
	}
	var homeDirs []string
	if scope.Mode == PolicyEnforce {
		if len(binList) > 0 {
			homeDirs = append(homeDirs, homes[binaryUID])
		}
	} else {
		for _, uid := range uids {
			homeDirs = append(homeDirs, homes[uid])
		}
	}
	return anchorSet{uids: uids, binList: binList, binaryUID: binaryUID, pids: pids, over: over, homeDirs: homeDirs, notes: notes}
}

// compileControls renders one controls-family policy.
//
// Every selector shares one file_open hook: Tetragon 1.7.0 keeps only the
// last lsmhooks entry of a hook name in a policy, so a second file_open entry
// silently replaced the first, and the SSH key and shell profile selectors
// never ran (GAP-0218, cilium/tetragon#4578). Equal and Prefix cannot share
// one matchArgs entry, so the exact files and the directories are separate
// selectors of that hook. An enforcing policy, or a monitor policy with no
// live root, anchors on binaries; a monitor policy with live roots anchors on
// one group of at most MaxPIDs pids instead. The SSH NoPost exemption comes
// first. That is at most four selectors, within MaxSelectors.
func compileControls(fsys FS, set kernel.Set, in Input, scope Scope, homes map[int]string) (tracingPolicy, Policy, []string, []int) {
	a := anchorsFor(in, scope, homes)
	tp := basePolicy()
	if len(a.uids) == 0 {
		return tp, Policy{}, a.notes, nil
	}
	notes, uids, binList, binaryUID, pids, over, homeDirs := a.notes, a.uids, a.binList, a.binaryUID, a.pids, a.over, a.homeDirs

	ssh, _ := set.Control(kernel.ControlSSHPrivateKeyRead)
	persist, _ := set.Control(kernel.ControlPersistenceWrite)
	keys, _ := set.Control(kernel.ControlSSHAuthorizedKeysWrite)
	sshFiles, _, n1 := pathsFor(fsys, homeDirs, ssh.Files, nil, true)
	persistFiles, persistDirs, n2 := pathsFor(fsys, homeDirs, persist.Files, persist.Dirs, true)
	keyFiles, _, n3 := pathsFor(fsys, homeDirs, keys.Files, nil, true)
	keyDirs, _, n4 := pathsFor(fsys, homeDirs, trimSlashes(keys.RenameDirs), nil, true)
	notes = append(notes, n1...)
	notes = append(notes, n2...)
	notes = append(notes, n3...)
	notes = append(notes, n4...)
	notes = append(notes, extraLinkNotes(fsys, append(append([]string(nil), keyFiles...), persistFiles...))...)
	// The persistence and authorized keys files share one write selector:
	// both are exact names opened for writing, and the path index below
	// names the control of each path.
	writeFiles := dedupe(append(append([]string(nil), persistFiles...), keyFiles...))

	uidValues := make([]string, len(uids))
	for i, uid := range uids {
		uidValues[i] = strconv.Itoa(uid)
	}
	override := func(anchor string, pidValues []int, pathAt int, operator string, paths []string, write bool) tpSelector {
		sel := tpSelector{MatchNamespaces: hostNS()}
		switch anchor {
		case "binaries":
			sel.MatchBinaries = []tpBinaries{{Operator: "In", Values: binList, FollowChildren: true}}
		default:
			sel.MatchPIDs = []tpPIDs{{Operator: "In", FollowForks: true, Values: pidValues}}
		}
		sel.MatchArgs = []tpMatchArg{{Args: []int{pathAt}, Operator: operator, Values: paths}}
		if write {
			sel.MatchArgs = append(sel.MatchArgs, tpMatchArg{Args: []int{1}, Operator: "Mask", Values: []string{writeMask}})
		}
		// The binaries anchor names one uid. The pid anchor names every user
		// in scope, and Tetragon's Equal on a number carries at most 4 values
		// (MAX_MATCH_VALUES): a fifth user made the whole policy fail to load
		// (GAP-0049). InMap keeps the list in a BPF hash map with no such
		// limit.
		uidMatch := tpMatchArg{Args: []int{2}, Operator: "InMap", Values: uidValues}
		if anchor == "binaries" {
			uidMatch = tpMatchArg{Args: []int{2}, Operator: "Equal", Values: []string{strconv.Itoa(binaryUID)}}
		}
		sel.MatchArgs = append(sel.MatchArgs, uidMatch)
		eperm := eperm
		sel.MatchActions = []tpAction{{Action: "Override", ArgError: &eperm}, {Action: "Post"}}
		return sel
	}
	anchoredAt := func(pathAt int, operator string, paths []string, write bool) []tpSelector {
		if len(paths) == 0 {
			return nil
		}
		var out []tpSelector
		if len(binList) > 0 {
			out = append(out, override("binaries", nil, pathAt, operator, paths, write))
		}
		if len(pids) > 0 {
			out = append(out, override("pids", pids, pathAt, operator, paths, write))
		}
		return out
	}
	anchored := func(operator string, paths []string, write bool) []tpSelector {
		return anchoredAt(0, operator, paths, write)
	}

	hook := tpLsm{Hook: "file_open", Args: fileArgs(true)}
	sshSelectors := anchored("Equal", sshFiles, false)
	exempt := resolveExempt(fsys, ssh.ExemptBinaries)
	if len(sshSelectors) > 0 && len(exempt) > 0 {
		// The exemption comes first: a NoPost selector that matches wins over
		// the Override selectors after it (exempt_order.out).
		hook.Selectors = append(hook.Selectors, tpSelector{
			MatchBinaries: []tpBinaries{{Operator: "In", Values: exempt}},
			MatchArgs:     []tpMatchArg{{Args: []int{0}, Operator: "Equal", Values: sshFiles}},
			MatchActions:  []tpAction{{Action: "NoPost"}},
		})
	}
	hook.Selectors = append(hook.Selectors, sshSelectors...)
	hook.Selectors = append(hook.Selectors, anchored("Equal", writeFiles, true)...)
	hook.Selectors = append(hook.Selectors, anchored("Prefix", persistDirs, true)...)
	if len(hook.Selectors) > 0 {
		tp.Spec.LsmHooks = []tpLsm{hook}
	}
	// A write through another name of an authorized keys file is not an
	// open of that name. path_link refuses a new hard link to the files or
	// at their names; path_rename refuses a rename onto or away from them
	// and of the .ssh directory; path_symlink refuses a symlink made at
	// their names (after an unlink). They read dentries, which Tetragon names
	// within their own mount only, so a path on a home that is not on the
	// root mount is left out and said so (its open control still applies).
	if keys.Links {
		linkFiles, n5 := dentryPaths(fsys, keyFiles)
		renamePaths, n6 := dentryPaths(fsys, dedupe(append(append([]string(nil), keyFiles...), keyDirs...)))
		notes = append(notes, n5...)
		notes = append(notes, n6...)
		for _, h := range []struct {
			name    string
			paths   []string
			args    []tpArg
			targets []int
		}{
			{"path_link", linkFiles, dentryArgs(0, 2), []int{0, 1}},
			{"path_rename", renamePaths, dentryArgs(1, 3), []int{0, 1}},
			{"path_symlink", linkFiles, symlinkArgs(), []int{0}},
		} {
			lsm := tpLsm{Hook: h.name, Args: h.args}
			for _, at := range h.targets {
				lsm.Selectors = append(lsm.Selectors, anchoredAt(at, "Equal", h.paths, false)...)
			}
			if len(lsm.Selectors) > 0 {
				tp.Spec.LsmHooks = append(tp.Spec.LsmHooks, lsm)
			}
		}
	}
	if len(tp.Spec.LsmHooks) == 0 {
		return tp, Policy{}, append(notes, ReasonNoAnchors), over
	}
	policyUIDs := uids
	if scope.Mode == PolicyEnforce {
		policyUIDs = []int{binaryUID}
	}
	meta := Policy{UIDs: policyUIDs, PIDs: pids, BinaryUID: binaryUID, Binaries: binList, Paths: PathIndex{Exact: map[string]string{}, Prefixes: map[string]string{}}}
	for _, p := range sshFiles {
		meta.Paths.Exact[p] = kernel.ControlSSHPrivateKeyRead
	}
	for _, p := range persistFiles {
		meta.Paths.Exact[p] = kernel.ControlPersistenceWrite
	}
	for _, p := range persistDirs {
		meta.Paths.Prefixes[p] = kernel.ControlPersistenceWrite
	}
	for _, p := range append(append([]string(nil), keyFiles...), keyDirs...) {
		meta.Paths.Exact[p] = kernel.ControlSSHAuthorizedKeysWrite
	}
	return tp, meta, notes, over
}

// compileDescendants renders the opt-in controls into one descendants-family
// policy with the anchors of the controls policy of the same scope. Every
// hook starts with a NoPost selector for the agent process itself (its
// binaries without followChildren, or its pids without followForks), so only
// the processes it starts and their children are denied: the agent's own
// in-process reads of its provider credentials and its writes of its own
// settings never are (design 5.2). Lint refuses a provider-credential or
// agent-state path in an Override selector unless that exemption leads the
// hook. Selector budget per hook: the exemption plus at most four.
func compileDescendants(fsys FS, in Input, scope Scope, homes map[int]string, optin []kernel.Control) (tracingPolicy, Policy, []string) {
	a := anchorsFor(in, scope, homes)
	tp := basePolicy()
	if len(a.uids) == 0 || len(optin) == 0 {
		return tp, Policy{}, nil
	}
	notes := []string(nil)
	meta := Policy{UIDs: a.uids, PIDs: a.pids, BinaryUID: a.binaryUID, Binaries: a.binList,
		Paths: PathIndex{Exact: map[string]string{}, Prefixes: map[string]string{}, Postfixes: map[string]string{}}}
	if scope.Mode == PolicyEnforce {
		meta.UIDs = []int{a.binaryUID}
	}
	homeDirs := descendantsHomes(in, a, homes)
	var readFiles, writeFiles, writePostfixes, folders, linkNames []string
	for _, control := range optin {
		exact, names, dirs, n := DescendantPaths(fsys, homeDirs, control)
		notes = append(notes, n...)
		for _, p := range exact {
			meta.Paths.Exact[p] = control.ID
		}
		for _, p := range names {
			meta.Paths.Exact[p] = control.ID
		}
		linkNames = append(linkNames, names...)
		for _, p := range dirs {
			if _, named := meta.Paths.Exact[p]; !named {
				meta.Paths.Exact[p] = control.ID
			}
		}
		folders = append(folders, dirs...)
		for _, p := range control.Postfixes {
			meta.Paths.Postfixes[p] = control.ID
		}
		if control.Access == kernel.AccessWrite {
			writeFiles = append(writeFiles, exact...)
			writePostfixes = append(writePostfixes, control.Postfixes...)
		} else {
			readFiles = append(readFiles, exact...)
		}
	}
	readFiles, writeFiles, writePostfixes = dedupe(readFiles), dedupe(writeFiles), dedupe(writePostfixes)
	uidValues := make([]string, len(a.uids))
	for i, uid := range a.uids {
		uidValues[i] = strconv.Itoa(uid)
	}
	eperm := eperm
	// root is the exemption of the agent process itself.
	root := func() []tpSelector {
		noPost := []tpAction{{Action: "NoPost"}}
		switch {
		case len(a.binList) > 0:
			return []tpSelector{{MatchNamespaces: hostNS(), MatchBinaries: []tpBinaries{{Operator: "In", Values: a.binList}}, MatchActions: noPost}}
		case len(a.pids) > 0:
			return []tpSelector{{MatchNamespaces: hostNS(), MatchPIDs: []tpPIDs{{Operator: "In", Values: a.pids}}, MatchActions: noPost}}
		}
		return nil
	}
	// deny is one Override selector on the path argument at pathAt of a hook
	// whose uid argument is at uidAt.
	deny := func(pathAt, uidAt int, operator string, paths []string, write bool) []tpSelector {
		if len(paths) == 0 {
			return nil
		}
		sel := tpSelector{MatchNamespaces: hostNS()}
		uidMatch := tpMatchArg{Args: []int{uidAt}, Operator: "InMap", Values: uidValues}
		switch {
		case len(a.binList) > 0:
			sel.MatchBinaries = []tpBinaries{{Operator: "In", Values: a.binList, FollowChildren: true}}
			uidMatch = tpMatchArg{Args: []int{uidAt}, Operator: "Equal", Values: []string{strconv.Itoa(a.binaryUID)}}
		case len(a.pids) > 0:
			sel.MatchPIDs = []tpPIDs{{Operator: "In", FollowForks: true, Values: a.pids}}
		default:
			return nil
		}
		sel.MatchArgs = []tpMatchArg{{Args: []int{pathAt}, Operator: operator, Values: paths}}
		if write {
			sel.MatchArgs = append(sel.MatchArgs, tpMatchArg{Args: []int{1}, Operator: "Mask", Values: []string{writeMask}})
		}
		sel.MatchArgs = append(sel.MatchArgs, uidMatch)
		sel.MatchActions = []tpAction{{Action: "Override", ArgError: &eperm}, {Action: "Post"}}
		return []tpSelector{sel}
	}
	hook := func(name string, args []tpArg, selectors []tpSelector) {
		if len(selectors) == 0 {
			return
		}
		tp.Spec.LsmHooks = append(tp.Spec.LsmHooks, tpLsm{Hook: name, Args: args, Selectors: append(root(), selectors...)})
	}
	var open []tpSelector
	open = append(open, deny(0, 2, "Equal", readFiles, false)...)
	open = append(open, deny(0, 2, "Equal", writeFiles, true)...)
	open = append(open, deny(0, 2, "Postfix", writePostfixes, true)...)
	hook("file_open", fileArgs(true), open)
	// Every opt-in control denies the name changes of its files (the catalog
	// requires links): a new hard link to a file or at its name, a rename
	// onto or away from it or of a folder it is in, a symlink at its name.
	// A credential file renamed or linked elsewhere is the same secret under
	// a name no open selector matches.
	files := dedupe(append(append([]string(nil), readFiles...), writeFiles...))
	// A hard link made before the policy loaded is another name no selector
	// matches: named, like the built-in controls' files.
	notes = append(notes, extraLinkNotes(fsys, files)...)
	linkFiles, n := dentryPaths(fsys, files)
	renamePaths, n2 := dentryPaths(fsys, dedupe(append(append(append([]string(nil), files...), folders...), linkNames...)))
	// A hook file, or a link on the way to it, removed: the agent loses its
	// hooks, and a new file at the name is one no selector matches.
	unlinkPaths, n3 := dentryPaths(fsys, dedupe(append(append([]string(nil), writeFiles...), linkNames...)))
	notes = append(notes, n...)
	notes = append(notes, n2...)
	notes = append(notes, n3...)
	for _, h := range []struct {
		name    string
		paths   []string
		args    []tpArg
		targets []int
		uidAt   int
	}{
		{"path_link", linkFiles, dentryArgs(0, 2), []int{0, 1}, 2},
		{"path_rename", renamePaths, dentryArgs(1, 3), []int{0, 1}, 2},
		// A symlink at a file's name or at a folder on the way to it (a
		// folder not made yet would otherwise lead the name elsewhere).
		{"path_symlink", renamePaths, symlinkArgs(), []int{0}, 2},
		// Delete and truncate(2) of a hook file (an open that truncates is
		// a write open, denied above). Only the write control's files: a
		// credential removed is no secret read.
		{"path_unlink", unlinkPaths, unlinkArgs(), []int{0}, 1},
		{"path_truncate", writeFiles, truncateArgs(), []int{0}, 1},
	} {
		var selectors []tpSelector
		for _, at := range h.targets {
			selectors = append(selectors, deny(at, h.uidAt, "Equal", h.paths, false)...)
		}
		for _, at := range h.targets {
			selectors = append(selectors, deny(at, h.uidAt, "Postfix", writePostfixes, false)...)
		}
		hook(h.name, h.args, selectors)
	}
	// No hook: nothing to anchor, which the controls policy already reports.
	return tp, meta, notes
}

// dentryArgs are the arguments of a path_link or path_rename hook: the
// source dentry, the target dentry and the source inode's owner. The hooks
// carry no credentials; the owner of the existing source is the user whose
// file is linked or renamed (a new name at a protected path is still the
// user's own file when an agent of that user made it).
func dentryArgs(source, target int) []tpArg {
	return []tpArg{
		{Index: source, Type: "dentry"},
		{Index: target, Type: "dentry"},
		{Index: source, Type: "uint32", Resolve: "d_inode.i_uid.val", Label: "owner_uid"},
	}
}

// unlinkArgs are the arguments of a path_unlink hook: the name removed and
// the owner of its inode (the hook carries no credentials). For a symlink
// that is the link's own inode.
func unlinkArgs() []tpArg {
	return []tpArg{
		{Index: 1, Type: "dentry"},
		{Index: 1, Type: "uint32", Resolve: "d_inode.i_uid.val", Label: "owner_uid"},
	}
}

// truncateArgs are the arguments of a path_truncate hook (truncate(2), which
// follows links, so the path is the file itself) and the file's owner.
func truncateArgs() []tpArg {
	return []tpArg{
		{Index: 0, Type: "path"},
		{Index: 0, Type: "uint32", Resolve: "dentry.d_inode.i_uid.val", Label: "owner_uid"},
	}
}

// symlinkArgs are the arguments of a path_symlink hook: the new name, the
// directory it is made in, and that directory's owner (the new name has no
// inode yet).
func symlinkArgs() []tpArg {
	return []tpArg{
		{Index: 1, Type: "dentry"},
		{Index: 0, Type: "path"},
		{Index: 0, Type: "uint32", Resolve: "dentry.d_inode.i_uid.val", Label: "owner_uid"},
	}
}

func trimSlashes(dirs []string) []string {
	out := make([]string, 0, len(dirs))
	for _, dir := range dirs {
		out = append(out, strings.TrimSuffix(dir, "/"))
	}
	return out
}

// mountFS is an FS that knows where its mounts are. Tetragon names a dentry
// by walking to the root of the file system it is on, so the name it
// matches equals the full path only on a file system mounted at "/" from
// its own root.
type mountFS interface {
	DentryPath(path string) (string, bool)
}

// dentryPaths keeps the paths a dentry selector can match by their full
// name. Each path that would be named otherwise is left out with a note,
// never rewritten: a rewritten name would leave the lint's home rule.
func dentryPaths(fsys FS, paths []string) ([]string, []string) {
	mounts, ok := fsys.(mountFS)
	if !ok {
		return paths, nil
	}
	var kept, notes []string
	for _, p := range paths {
		if named, ok := mounts.DentryPath(p); ok && named == p {
			kept = append(kept, p)
			continue
		}
		notes = append(notes, NoteDentryMount+":"+p)
	}
	return kept, notes
}

// linkCounter is an FS that reports a file's hard link count.
type linkCounter interface {
	Links(path string) (uint64, bool)
}

// extraLinkNotes names each protected file that has more than one hard
// link. A link made before the policy loaded is another name of the same
// file that no path selector can match; the administrator removes it.
// Only the protected path is named, never the other name or the contents.
func extraLinkNotes(fsys FS, paths []string) []string {
	counter, ok := fsys.(linkCounter)
	if !ok {
		return nil
	}
	var notes []string
	for _, p := range dedupe(paths) {
		if n, ok := counter.Links(p); ok && n > 1 {
			notes = append(notes, NoteExtraLinks+":"+p)
		}
	}
	return notes
}

// resolveExempt resolves the ssh programs that exist on this host. A program
// that is missing is simply not exempted.
func resolveExempt(fsys FS, candidates []string) []string {
	seen := map[string]bool{}
	for _, candidate := range candidates {
		real, err := fsys.EvalSymlinks(candidate)
		if err != nil {
			continue
		}
		if info, err := fsys.Stat(real); err != nil || !info.Mode().IsRegular() {
			continue
		}
		if validBinary(real) {
			seen[real] = true
		}
	}
	return sortedKeys(seen)
}

// finalize names, renders and lints tp. A selector that breaks a rule is
// removed; if the policy still breaks one, it is dropped. Removing a selector
// can only narrow what is denied, with one exception: the ssh exemption. A
// finding in any NoPost selector therefore drops the whole policy.
func finalize(family Family, mode PolicyMode, tp tracingPolicy, meta Policy, opts LintOptions) (*Policy, []string, error) {
	var dropped []string
	for attempt := 0; attempt < 4; attempt++ {
		if len(tp.Spec.LsmHooks)+len(tp.Spec.Kprobes) == 0 {
			return nil, dropped, nil
		}
		hash, _, err := bodyHash(tp)
		if err != nil {
			return nil, dropped, err
		}
		tp.Metadata.Name = policyName(family, hash)
		data, err := render(family, tp, mode, meta.digest)
		if err != nil {
			return nil, dropped, err
		}
		violations := Lint(data, opts)
		if len(violations) == 0 {
			meta.Family, meta.Name, meta.Mode, meta.YAML, meta.tp = family, tp.Metadata.Name, mode, data, tp
			return &meta, dropped, nil
		}
		remove := map[[2]int]bool{}
		for _, v := range violations {
			dropped = append(dropped, fmt.Sprintf("kernel_policy_lint:%s:%s", family, v))
			if v.Hook < 0 || v.Selector < 0 || (v.Hook >= len(tp.Spec.LsmHooks)) {
				return nil, dropped, nil
			}
			if isNoPost(tp.Spec.LsmHooks[v.Hook].Selectors[v.Selector]) {
				return nil, dropped, nil
			}
			remove[[2]int{v.Hook, v.Selector}] = true
		}
		var hooks []tpLsm
		for h, hook := range tp.Spec.LsmHooks {
			var kept []tpSelector
			for s, selector := range hook.Selectors {
				if !remove[[2]int{h, s}] {
					kept = append(kept, selector)
				}
			}
			if len(kept) > 0 {
				hook.Selectors = kept
				hooks = append(hooks, hook)
			}
		}
		tp.Spec.LsmHooks = hooks
	}
	return nil, dropped, nil
}
