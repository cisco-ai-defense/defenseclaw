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

package contain

import (
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/sensor/tactics"
)

// Exclusion reasons (zero-PII counters in reports).
const (
	ExcludeHeuristic       = "heuristic"           // argv-only or name-pattern root
	ExcludeIDEHosted       = "ide_hosted"          // IDE host or IDE-hosted agent
	ExcludeScript          = "script_unverified"   // interpreter script not an absolute agent script
	ExcludeSessionRoot     = "session_root"        // login/remote session, multiplexer, service manager
	ExcludePID1            = "pid1"                // PID 0/1 (and Windows System)
	ExcludeSelf            = "self_or_ancestor"    // the caller and its ancestors
	ExcludeDefenseClaw     = "defenseclaw"         // DefenseClaw's own binaries and install roots
	ExcludeOwnerUnverified = "owner_unverified"    // no verified owner or start identity
	ExcludePrivileged      = "privileged_owner"    // UID 0, SYSTEM, LocalService, NetworkService
	ExcludeOtherUser       = "other_user"          // OSS own-UID/SID-only containment
	ExcludeChildOwner      = "child_owner_differs" // descendant runs as another account
	ExcludeTreeCap         = "tree_cap"            // tree walk bound reached
)

// sessionRootNames mirrors agentprocess.sessionRootNames (unexported there):
// long-lived processes that are never the agent and are never signaled.
var sessionRootNames = map[string]bool{
	"init": true, "systemd": true, "launchd": true, "login": true, "su": true, "sudo": true,
	"sshd": true, "sshd-session": true, "mosh-server": true, "tmux": true, "tmux: server": true,
	"screen": true, "terminal": true, "iterm2": true, "gnome-terminal-server": true, "konsole": true,
	"xterm": true, "alacritty": true, "kitty": true, "wezterm-gui": true, "tilix": true,
	"system": true, "smss": true, "csrss": true, "wininit": true, "winlogon": true,
	"services": true, "svchost": true, "explorer": true, "lsass": true,
	"windowsterminal": true, "openconsole": true, "conhost": true,
	"(sd-pam)": true, "dbus-daemon": true, "gdm-session-worker": true, "loginwindow": true,
}

// ideHostNames are IDE and editor hosts (and their Electron helpers) that are
// never signaled even when one runs inside an agent's tree: hooks and the
// proxy cover them, and freezing one would freeze the user's whole editor.
// tactics only labels the IDEs its agent pattern names (cursor,
// copilot-language-server); this list covers the rest by executable name.
var ideHostNames = map[string]bool{
	"code": true, "code-insiders": true, "code-oss": true, "codium": true, "code helper": true,
	"code helper (plugin)": true, "code helper (renderer)": true, "code - insiders": true,
	"cursor": true, "cursor helper": true, "cursor helper (plugin)": true,
	"antigravity": true, "kiro": true, "zed": true, "electron": true, "devenv": true,
	"idea": true, "idea64": true, "pycharm": true, "pycharm64": true, "webstorm": true, "webstorm64": true,
	"goland": true, "goland64": true, "clion": true, "clion64": true, "rider": true, "rider64": true,
	"phpstorm": true, "rubymine": true, "datagrip": true, "fleet": true, "studio": true, "studio64": true,
	"copilot-language-server": true,
}

func ideHost(p Proc) bool {
	return ideHostNames[normalizeName(p.Name)] || ideHostNames[normalizeName(baseName(p.Exe))]
}

// privilegedSIDs are Windows service identities that are never signaled.
var privilegedSIDs = map[string]bool{
	"s-1-5-18": true, // LocalSystem
	"s-1-5-19": true, // LocalService
	"s-1-5-20": true, // NetworkService
}

// interpreterNames are runtimes whose own executable path must never confer
// an agent identity (a venv inside a checkout named "claude").
var interpreterNames = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true, "csh": true, "tcsh": true,
	"python": true, "python3": true, "node": true, "nodejs": true, "deno": true, "bun": true,
	"ruby": true, "perl": true, "pwsh": true, "powershell": true, "java": true, "dotnet": true,
	"cmd": true, "env": true, "npx": true, "uv": true, "uvx": true,
}

func isInterpreter(name string) bool {
	n := normalizeName(name)
	return interpreterNames[n] || strings.HasPrefix(n, "python") || strings.HasPrefix(n, "node")
}

// SubjectFacts are the directory facts of one owner (unresolved matches).
type SubjectFacts struct {
	Groups          []string
	GroupsResolved  bool
	Profile         string
	ProfileResolved bool
}

// SelectOptions configures target selection.
type SelectOptions struct {
	// SelfPID is the caller (0 = os.Getpid()); it and its ancestors are never signaled.
	SelfPID int
	// OwnUID / OwnSID restrict selection to one account (OSS per-user mode).
	OwnUID *uint32
	OwnSID string
	// ExcludeUIDs / ExcludeSIDs add service accounts that are never signaled.
	ExcludeUIDs []uint32
	ExcludeSIDs []string
	// ExcludeRoots are DefenseClaw install roots (any executable under one is skipped).
	ExcludeRoots []string
	// Facts resolves an owner's groups and profile (SystemFacts). The
	// process layer signals processes, so an unresolved group or profile
	// never matches: nil, or an owner Facts cannot resolve, keeps a
	// groups- or profiles-scoped directive off that owner's processes
	// instead of widening it to every user on the host.
	Facts func(id Identity, user string) SubjectFacts
}

// Target is one verified process selected for containment.
type Target struct {
	Identity
	PPID      int
	Connector string
	// Depth is the distance from the nearest selected ancestor (0 = agent root).
	Depth        int
	Mode         emergencystop.Mode
	DirectiveID  string
	DirectiveIDs []string
}

// Selection is the result of Select: targets in top-down order.
type Selection struct {
	Targets  []Target
	Excluded map[string]int
}

func (s *Selection) exclude(reason string) {
	if s.Excluded == nil {
		s.Excluded = make(map[string]int)
	}
	s.Excluded[reason]++
}

// Select picks every verified CLI agent tree that an active contain or
// terminate directive covers at now. It never returns an excluded process.
func Select(procs []Proc, snap *emergencystop.Snapshot, now time.Time, opts SelectOptions) Selection {
	var sel Selection
	if snap == nil || snap.Invalid || len(procs) == 0 {
		return sel
	}
	byPID := make(map[int]Proc, len(procs))
	children := make(map[int][]Proc, len(procs))
	for _, p := range procs {
		if p.PID <= 0 {
			continue
		}
		byPID[p.PID] = p
		if p.PPID > 0 && p.PPID != p.PID {
			children[p.PPID] = append(children[p.PPID], p)
		}
	}
	self := selfAndAncestors(byPID, opts.SelfPID)
	opts.Facts = sweepFacts(snap, now, opts.Facts)

	chosen := make(map[int]Target)
	for _, p := range procs {
		if p.PID <= 0 {
			continue
		}
		connector, reason := classifyRoot(p)
		if connector == "" && reason == "" {
			continue // not an agent at all
		}
		if reason == "" {
			reason = excludeReason(p, opts, self)
		}
		if reason != "" {
			sel.exclude(reason)
			continue
		}
		dec, ok := decide(snap, connector, p.identity(), p.User, now, opts)
		if !ok {
			continue
		}
		walkTree(p, connector, dec, children, opts, self, chosen, &sel)
	}

	out := make([]Target, 0, len(chosen))
	for _, t := range chosen {
		t.Depth = depthWithin(t, chosen)
		out = append(out, t)
	}
	sortTopDown(out)
	sel.Targets = out
	return sel
}

func walkTree(root Proc, connector string, dec emergencystop.Decision, children map[int][]Proc,
	opts SelectOptions, self map[int]bool, chosen map[int]Target, sel *Selection) {
	type node struct{ p Proc }
	queue := []node{{root}}
	visited := map[int]bool{root.PID: true}
	nodes := 0
	rootOwner := root.identity().owner()
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if nodes >= MaxTreeNodes {
			sel.exclude(ExcludeTreeCap)
			return
		}
		nodes++
		// A nested agent root reached under a looser directive takes the
		// stricter mode when its own walk comes.
		if existing, dup := chosen[cur.p.PID]; !dup || emergencystop.ModeRank(dec.Mode) > emergencystop.ModeRank(existing.Mode) {
			chosen[cur.p.PID] = Target{
				Identity:     cur.p.identity(),
				PPID:         cur.p.PPID,
				Connector:    connector,
				Mode:         dec.Mode,
				DirectiveID:  dec.DirectiveID,
				DirectiveIDs: dec.DirectiveIDs,
			}
		}
		for _, child := range children[cur.p.PID] {
			if visited[child.PID] {
				continue
			}
			visited[child.PID] = true
			// A child that started before its "parent" is a recycled PPID.
			if !startNotBefore(child.StartIdentity, cur.p.StartIdentity) {
				continue
			}
			if reason := excludeReason(child, opts, self); reason != "" {
				sel.exclude(reason)
				continue
			}
			if child.identity().owner() != rootOwner {
				sel.exclude(ExcludeChildOwner)
				continue
			}
			if r := tactics.IdentifyAgent(child.Exe, child.Name, child.Cmdline); r.ObserveOnly == tactics.RootIDEHosted {
				sel.exclude(ExcludeIDEHosted)
				continue
			}
			queue = append(queue, node{child})
		}
	}
}

// classifyRoot returns the CLI connector of a high-confidence agent root, or
// an exclusion reason for an agent-like process that must never be signaled.
// Both are "" for a process that is not an agent.
func classifyRoot(p Proc) (connector, reason string) {
	root := tactics.IdentifyAgent(p.Exe, p.Name, p.Cmdline)
	if root.Name == "" {
		return "", ""
	}
	switch {
	case root.Basis == tactics.BasisCmdline || root.ObserveOnly == tactics.RootHeuristic:
		return "", ExcludeHeuristic
	case root.ObserveOnly == tactics.RootIDEHosted:
		return "", ExcludeIDEHosted
	case root.Connector == "" || root.ObserveOnly != "":
		return "", ExcludeHeuristic
	}
	switch root.Basis {
	case tactics.BasisExecutable:
	case tactics.BasisInstallPath:
		// An interpreter whose own path sits under an agent-named folder is a
		// checkout or venv, not the agent's install.
		if isInterpreter(baseName(firstNonEmpty(p.Exe, p.Name))) {
			return "", ExcludeHeuristic
		}
	case tactics.BasisScript:
		if !isAbsPath(scriptArg(p.Cmdline)) {
			return "", ExcludeScript
		}
	default:
		return "", ExcludeHeuristic
	}
	return root.Connector, ""
}

// excludeReason applies every never-signal rule shared by roots and descendants.
func excludeReason(p Proc, opts SelectOptions, self map[int]bool) string {
	name := normalizeName(p.Name)
	exeBase := normalizeName(baseName(p.Exe))
	switch {
	case p.PID <= 1:
		return ExcludePID1
	case self[p.PID]:
		return ExcludeSelf
	case sessionRootNames[name] || (exeBase != "" && sessionRootNames[exeBase]):
		return ExcludeSessionRoot
	case ideHost(p):
		return ExcludeIDEHosted
	case strings.HasPrefix(name, "defenseclaw") || strings.HasPrefix(exeBase, "defenseclaw") || underAnyRoot(p.Exe, opts.ExcludeRoots):
		return ExcludeDefenseClaw
	case p.StartIdentity == "" || (p.UID == nil && p.SID == ""):
		return ExcludeOwnerUnverified
	case p.UID != nil && *p.UID == 0:
		return ExcludePrivileged
	case p.SID != "" && privilegedSIDs[strings.ToLower(p.SID)]:
		return ExcludePrivileged
	}
	if p.UID != nil {
		for _, uid := range opts.ExcludeUIDs {
			if *p.UID == uid {
				return ExcludePrivileged
			}
		}
	}
	if p.SID != "" {
		for _, sid := range opts.ExcludeSIDs {
			if strings.EqualFold(p.SID, sid) {
				return ExcludePrivileged
			}
		}
	}
	if opts.OwnUID != nil && (p.UID == nil || *p.UID != *opts.OwnUID) {
		return ExcludeOtherUser
	}
	if opts.OwnSID != "" && !strings.EqualFold(p.SID, opts.OwnSID) {
		return ExcludeOtherUser
	}
	return ""
}

// decide evaluates the process layer for one owner and connector.
func decide(snap *emergencystop.Snapshot, connector string, id Identity, user string, now time.Time, opts SelectOptions) (emergencystop.Decision, bool) {
	if snap == nil || snap.Invalid {
		return emergencystop.Decision{}, false
	}
	// Groups and profile are resolved facts or nothing: unlike the deny
	// layers, which fail closed on an unresolved group, the process layer
	// freezes and kills, so an owner whose groups or profile are unknown is
	// not a member (GroupsUnresolved/ProfileUnresolved stay false).
	req := emergencystop.RequestContext{
		Surface:   emergencystop.SurfaceProcess,
		Connector: connector,
		UID:       id.UID,
		SID:       id.SID,
		Username:  user,
	}
	if opts.Facts != nil {
		f := opts.Facts(id, user)
		if f.GroupsResolved {
			req.Groups = f.Groups
		}
		if f.ProfileResolved {
			req.Profile = f.Profile
		}
	}
	dec := snap.Evaluate(req, now)
	ok := dec.Matched && !dec.Invalid && emergencystop.ModeRank(dec.Mode) >= emergencystop.ModeRank(emergencystop.ModeContain)
	return dec, ok
}

// ProcessLayerActive reports whether any unexpired directive reaches the
// process layer (contain or terminate on the process surface with a scope the
// process layer can evaluate), and the earliest expiry among those directives.
func ProcessLayerActive(snap *emergencystop.Snapshot, now time.Time) (active bool, nextExpiry time.Time) {
	return processLayerActive(snap, now, true)
}

// processLayerActive is ProcessLayerActive for an enforcer that can
// (groupsResolvable) or cannot resolve owner groups: without a resolver a
// groups-scoped directive matches no process, so it is not applicable and
// arms nothing.
func processLayerActive(snap *emergencystop.Snapshot, now time.Time, groupsResolvable bool) (active bool, nextExpiry time.Time) {
	if snap == nil || snap.Invalid {
		return false, time.Time{}
	}
	for _, ad := range snap.ActiveDirectives(now) {
		d := ad.Directive
		if emergencystop.ModeRank(d.Mode) < emergencystop.ModeRank(emergencystop.ModeContain) {
			continue
		}
		if !surfaceReachesProcess(d.Surfaces) || !scopeReachesProcessFor(d.Scope, groupsResolvable) {
			continue
		}
		active = true
		if ad.ExpiresAtUnix > 0 {
			exp := time.Unix(ad.ExpiresAtUnix, 0)
			if nextExpiry.IsZero() || exp.Before(nextExpiry) {
				nextExpiry = exp
			}
		}
	}
	return active, nextExpiry
}

// sweepFacts is facts memoized per owner for one Select pass, or nil when no
// active directive is scoped by groups or profiles (no directory lookup on
// the common all/connector/user stops).
func sweepFacts(snap *emergencystop.Snapshot, now time.Time, facts func(Identity, string) SubjectFacts) func(Identity, string) SubjectFacts {
	if facts == nil || snap == nil {
		return nil
	}
	needed := false
	for _, ad := range snap.ActiveDirectives(now) {
		if len(ad.Directive.Scope.Groups)+len(ad.Directive.Scope.Profiles) > 0 {
			needed = true
			break
		}
	}
	if !needed {
		return nil
	}
	cache := make(map[string]SubjectFacts)
	return func(id Identity, user string) SubjectFacts {
		key := id.owner()
		if f, ok := cache[key]; ok {
			return f
		}
		f := facts(id, user)
		cache[key] = f
		return f
	}
}

func surfaceReachesProcess(surfaces []string) bool {
	if len(surfaces) == 0 {
		return true
	}
	for _, s := range surfaces {
		if s == emergencystop.SurfaceAll || s == emergencystop.SurfaceProcess {
			return true
		}
	}
	return false
}

// scopeReachesProcess: directives narrowed to sessions, sandboxes, tools, MCP
// servers or skills are not applicable to the process layer, and neither are
// profiles: the process layer never resolves an owner's profile (SystemFacts),
// so a profile-scoped directive could only match by widening. Groups reach it
// where SystemFacts resolves OS group membership.
func scopeReachesProcess(s emergencystop.Scope) bool {
	if s.All {
		return true
	}
	if len(s.Sessions)+len(s.Sandboxes)+len(s.Tools)+len(s.MCPServers)+len(s.Skills)+len(s.Profiles) > 0 {
		return false
	}
	return len(s.Connectors)+len(s.Users)+len(s.Groups) > 0
}

// scopeReachesProcessFor is scopeReachesProcess for an enforcer without an
// owner groups resolver (groupsResolvable false), where groups are not
// applicable either.
func scopeReachesProcessFor(s emergencystop.Scope, groupsResolvable bool) bool {
	if !groupsResolvable && !s.All && len(s.Groups) > 0 {
		return false
	}
	return scopeReachesProcess(s)
}

func selfAndAncestors(byPID map[int]Proc, selfPID int) map[int]bool {
	if selfPID <= 0 {
		selfPID = os.Getpid()
	}
	out := map[int]bool{selfPID: true}
	cur := selfPID
	for hops := 0; hops < 128; hops++ {
		p, ok := byPID[cur]
		if !ok || p.PPID <= 0 || out[p.PPID] {
			break
		}
		out[p.PPID] = true
		cur = p.PPID
	}
	return out
}

func depthWithin(t Target, chosen map[int]Target) int {
	depth := 0
	seen := map[int]bool{t.PID: true}
	cur := t
	for depth < MaxTreeNodes {
		parent, ok := chosen[cur.PPID]
		if !ok || seen[parent.PID] || !startNotBefore(cur.StartIdentity, parent.StartIdentity) {
			break
		}
		seen[parent.PID] = true
		depth++
		cur = parent
	}
	return depth
}

// sortTopDown orders parents before children (depth, then start, then PID).
func sortTopDown(ts []Target) {
	sort.SliceStable(ts, func(i, j int) bool {
		if ts[i].Depth != ts[j].Depth {
			return ts[i].Depth < ts[j].Depth
		}
		if c, ok := compareStart(ts[i].StartIdentity, ts[j].StartIdentity); ok && c != 0 {
			return c < 0
		}
		return ts[i].PID < ts[j].PID
	})
}

// compareStart orders two start identities of one platform: integer forms
// (Linux ticks, Windows FILETIME) or macOS "sec.usec".
func compareStart(a, b string) (int, bool) {
	x, okA := parseStart(a)
	y, okB := parseStart(b)
	if !okA || !okB {
		return 0, false
	}
	switch {
	case x < y:
		return -1, true
	case x > y:
		return 1, true
	}
	return 0, true
}

// startNotBefore reports child >= parent; unknown order is false.
func startNotBefore(child, parent string) bool {
	c, ok := compareStart(child, parent)
	return ok && c >= 0
}

func parseStart(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	if sec, frac, dotted := strings.Cut(s, "."); dotted {
		whole, err1 := strconv.ParseInt(sec, 10, 64)
		micro, err2 := strconv.ParseInt(frac, 10, 64)
		if err1 != nil || err2 != nil || micro < 0 || micro >= 1_000_000 {
			return 0, false
		}
		return whole*1_000_000 + micro, true
	}
	v, err := strconv.ParseUint(s, 10, 63)
	if err != nil {
		return 0, false
	}
	return int64(v), true
}

func normalizeName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.TrimPrefix(name, "-")
	return strings.TrimSuffix(name, ".exe")
}

func baseName(path string) string {
	path = strings.TrimSpace(path)
	if i := strings.LastIndexAny(path, `/\`); i >= 0 {
		return path[i+1:]
	}
	return path
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// scriptArg is the first non-flag argument of an interpreter command line.
func scriptArg(cmdline string) string {
	fields := strings.Fields(cmdline)
	for _, f := range fields[min(1, len(fields)):] {
		if strings.HasPrefix(f, "-") {
			continue
		}
		return f
	}
	return ""
}

func isAbsPath(p string) bool {
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\\`) {
		return true
	}
	return len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') &&
		((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z'))
}

func underAnyRoot(exe string, roots []string) bool {
	if exe == "" {
		return false
	}
	norm := strings.ToLower(strings.ReplaceAll(exe, `\`, "/"))
	for _, root := range roots {
		r := strings.TrimRight(strings.ToLower(strings.ReplaceAll(strings.TrimSpace(root), `\`, "/")), "/")
		if r == "" {
			continue
		}
		if norm == r || strings.HasPrefix(norm, r+"/") {
			return true
		}
	}
	return false
}
