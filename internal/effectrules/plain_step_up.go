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
// ancestor can change where .. lands. The per-call cache reads each distinct
// ancestor once. The lexical candidate is already bounded by the effect input
// limit, so its component count bounds these reads without making a protected
// write depend on the number of folders above the home. An unanswered
// component stays unknown. Windows reparse points require a separate proof.
type plainStepUpProof struct {
	checked map[string]bool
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
	if !strings.HasPrefix(raw, "/") {
		return "", false
	}
	if p.checked == nil {
		p.checked = make(map[string]bool)
	}
	segments := strings.Split(strings.TrimPrefix(raw, "/"), "/")
	stack := make([]string, 0, len(segments))
	sawStepUp := false
	for _, segment := range segments {
		switch segment {
		case "", ".":
			continue // a repeated slash or a . names the same folder whatever the links are
		case "..":
			if len(stack) == 0 {
				return "", false
			}
			prefix := ""
			for _, part := range stack {
				prefix += "/" + part
				if known, seen := p.checked[prefix]; seen {
					if !known {
						return "", false
					}
					continue
				}
				info, err := os.Lstat(prefix)
				plain := err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
				p.checked[prefix] = plain
				if !plain {
					return "", false
				}
			}
			stack = stack[:len(stack)-1]
			sawStepUp = true
		default:
			stack = append(stack, segment)
		}
	}
	if !sawStepUp {
		return "", false
	}
	placed := "/" + strings.Join(stack, "/")
	return placed, CanonicalAbsolute(placed, effects.FlavorPOSIX)
}
