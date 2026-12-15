// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"os"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

// plainStepUpProof promotes a POSIX operand with .. only when every directory
// before each step up was observed to be a real directory. A link at any
// ancestor can change where .. lands, so a linked prefix is resolved to its
// physical path before the step up. The per-call cache reads each distinct
// plain ancestor once. The bounded lexical candidate limits this work without
// making a protected write depend on the number of folders above the home.
// An unanswered component stays unknown. Windows reparse points require a
// separate proof.
type plainStepUpProof struct {
	checked      map[string]bool
	resolved     map[string]plainResolvedPrefix
	prefixChecks int
	lexicalOnly  bool
}

type plainResolvedPrefix struct {
	prefixes []string
	links    int
}

func (p *plainStepUpProof) promote(e *effects.Effect, flavor effects.Flavor) {
	if e == nil || flavor != effects.FlavorPOSIX || hostGOOS == "windows" ||
		e.TargetState != effects.TargetStateUnknown || e.Target.Type != effects.TargetPath ||
		e.Target.Path != "" || e.Target.Glob != "" || e.Target.Lexical == "" ||
		!stepUpTargetReasons(e.Reasons) {
		return
	}
	placed, ok := p.place(e.Target.Lexical)
	if !ok {
		return
	}
	e.Target.Path = placed
	e.Target.Lexical = ""
	reasons := e.Reasons[:0]
	settled := true
	for _, reason := range e.Reasons {
		if reason.Scope != effects.ScopeTarget || reason.Code != effects.ReasonNonCanonicalPath {
			reasons = append(reasons, reason)
			settled = settled && reason.Scope != effects.ScopeTarget
		}
	}
	e.Reasons = reasons
	if settled {
		e.TargetState = effects.TargetStateKnown
	}
}

// stepUpTargetReasons reports target reasons the proof may place: a
// non-canonical spelling, alone or beside dest_may_be_dir. A cp, mv, install
// or rsync destination carries both; the proof places the path and keeps
// dest_may_be_dir, which settleDestFile then settles as it does for the plain
// spelling of the same destination.
func stepUpTargetReasons(reasons []effects.Reason) bool {
	found := false
	for _, reason := range reasons {
		if reason.Scope != effects.ScopeTarget {
			continue
		}
		switch reason.Code {
		case effects.ReasonNonCanonicalPath:
			found = true
		case effects.ReasonDestMayBeDir:
		default:
			return false
		}
	}
	return found
}

func (p *plainStepUpProof) place(raw string) (string, bool) {
	if !strings.HasPrefix(raw, "/") ||
		strings.HasPrefix(raw, "/proc/self/") || strings.HasPrefix(raw, "/proc/thread-self/") {
		return "", false
	}
	if p.checked == nil {
		p.checked = make(map[string]bool)
	}
	maxLinks := 40
	if hostGOOS == "darwin" {
		maxLinks = 32
	}
	linksUsed := 0
	segments := strings.Split(strings.TrimPrefix(raw, "/"), "/")
	prefixes := make([]string, 0, len(segments))
	verifiedDepth := 0
	sawStepUp := false
	for _, segment := range segments {
		switch segment {
		case "", ".":
			continue // a repeated slash or a . names the same folder whatever the links are
		case "..":
			sawStepUp = true
			if len(prefixes) == 0 {
				continue // POSIX keeps a parent step at / at the root
			}
			bad := false
			for _, prefix := range prefixes[verifiedDepth:] {
				p.prefixChecks++
				plain, seen := p.checked[prefix]
				if !seen {
					if p.lexicalOnly && !strings.HasPrefix(prefix, "/proc/") && prefix != "/proc" && !strings.HasPrefix(prefix, "/dev/") {
						plain = true
					} else {
						info, err := os.Lstat(prefix)
						plain = err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
					}
					p.checked[prefix] = plain
				}
				if !plain {
					bad = true
					break
				}
			}
			if bad {
				if p.resolved == nil {
					p.resolved = make(map[string]plainResolvedPrefix)
				}
				lexical := prefixes[len(prefixes)-1]
				physical, seen := p.resolved[lexical]
				if !seen {
					var ok bool
					physical.prefixes, physical.links, ok = p.resolveDir(lexical, maxLinks-linksUsed)
					if !ok {
						return "", false
					}
					p.resolved[lexical] = physical
				}
				linksUsed += physical.links
				if linksUsed > maxLinks {
					return "", false
				}
				prefixes = append([]string(nil), physical.prefixes...)
				verifiedDepth = len(prefixes)
			}
			if len(prefixes) == 0 {
				continue // a linked prefix can resolve to /, whose parent is still /
			}
			prefixes = prefixes[:len(prefixes)-1]
			verifiedDepth = len(prefixes)
		default:
			prefix := "/" + segment
			if len(prefixes) > 0 {
				prefix = prefixes[len(prefixes)-1] + "/" + segment
			}
			prefixes = append(prefixes, prefix)
		}
	}
	if !sawStepUp {
		return "", false
	}
	placed := "/"
	if len(prefixes) > 0 {
		placed = prefixes[len(prefixes)-1]
	}
	return placed, CanonicalAbsolute(placed, effects.FlavorPOSIX)
}

// resolveDir follows a prefix as the kernel does, including links inside link
// targets. It returns only physically observed directories and the number of
// links followed, so a caller can enforce the per-operand kernel limit.
func (p *plainStepUpProof) resolveDir(raw string, remaining int) ([]string, int, bool) {
	pending := strings.Split(strings.TrimPrefix(raw, "/"), "/")
	prefixes := make([]string, 0, len(pending))
	used := 0
	for len(pending) > 0 {
		part := pending[0]
		pending = pending[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			if len(prefixes) > 0 {
				prefixes = prefixes[:len(prefixes)-1]
			}
			continue
		}
		prefix := "/" + part
		if len(prefixes) > 0 {
			prefix = prefixes[len(prefixes)-1] + "/" + part
		}
		p.prefixChecks++
		if p.checked[prefix] {
			prefixes = append(prefixes, prefix)
			continue
		}
		info, err := os.Lstat(prefix)
		if err != nil {
			return nil, used, false
		}
		if info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			p.checked[prefix] = true
			prefixes = append(prefixes, prefix)
			continue
		}
		p.checked[prefix] = false
		if info.Mode()&os.ModeSymlink == 0 {
			return nil, used, false
		}
		used++
		if used > remaining {
			return nil, used, false
		}
		target, err := os.Readlink(prefix)
		if err != nil || target == "" {
			return nil, used, false
		}
		if strings.HasPrefix(target, "/") {
			prefixes = prefixes[:0]
		}
		pending = append(strings.Split(target, "/"), pending...)
	}
	return prefixes, used, true
}
