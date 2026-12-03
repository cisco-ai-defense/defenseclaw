// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effects

import (
	"path"
	"strings"
)

// carrySameCallLinkSources makes a later read of a link created by this
// call read its target. A link operation alone does not read that target.
// The pass keeps the original effects and adds only source evidence.
func carrySameCallLinkSources(result Result, maxEffects int) Result {
	if len(result.Effects) == 0 {
		return result
	}
	key := func(p string) string {
		if p == "" {
			return ""
		}
		p = path.Clean(strings.ReplaceAll(p, `\`, "/"))
		if result.Flavor == FlavorWindows {
			p = strings.ToLower(p)
		}
		return p
	}
	aliases := make(map[string]string)
	oldToNew := make([]int, len(result.Effects)+1)
	out := make([]Effect, 0, len(result.Effects))
	var pending Effect
	hasPending := false
	for i, original := range result.Effects {
		e := original
		if e.Data != nil {
			data := *e.Data
			data.Sources = append([]Source(nil), data.Sources...)
			for j := range data.Sources {
				s := &data.Sources[j]
				if s.Kind == SourceEffect && s.Effect > 0 && s.Effect <= i {
					s.Effect = oldToNew[s.Effect]
				}
			}
			e.Data = &data
		}
		if hasPending && e.Kind == KindLink && !e.LinkTarget &&
			pending.Origin.Command == e.Origin.Command && pending.Origin.Program == e.Origin.Program &&
			pending.Origin.Depth == e.Origin.Depth && pending.TargetState == TargetStateKnown &&
			pending.RoleState == RoleStateKnown && e.RoleState == RoleStateKnown {
			if name, target := key(e.Target.Path), key(pending.Target.Path); name != "" && target != "" {
				aliases[name] = target
			}
		}
		hasPending = false
		if e.Kind == KindLink && e.LinkTarget {
			pending, hasPending = e, true
		}
		// mv replaces a destination link itself; an unlink removes it. A
		// subsequent read no longer follows the link created earlier here.
		if name := key(e.Target.Path); name != "" {
			if e.Kind == KindWrite && e.Origin.Program == "mv" ||
				e.Kind == KindDelete && (e.Origin.Program == "rm" || e.Origin.Program == "unlink") {
				delete(aliases, name)
			}
		}
		resolve := func(p string) string {
			p = key(p)
			for j := 0; j < 8; j++ {
				next := aliases[p]
				if next == "" || next == p {
					break
				}
				p = next
			}
			return p
		}
		if e.Kind == KindRead {
			if alias := key(e.Target.Path); alias != "" {
				if source := resolve(alias); source != alias {
					if len(out)+1+len(result.Effects)-i > maxEffects {
						result.addUnknown(ReasonLimit)
						return result
					}
					read := e
					read.Target.Path = source
					read.Target.Spelling = source
					out = append(out, read)
				}
			}
		}
		if e.Data != nil && (e.Kind == KindNetworkSend || e.Kind == KindWrite || e.Kind == KindAppend) {
			for _, source := range e.Data.Sources {
				if source.Kind != SourcePath {
					continue
				}
				alias := key(source.Path)
				target := resolve(alias)
				if alias == "" || target == alias {
					continue
				}
				if len(out)+1+len(result.Effects)-i > maxEffects {
					result.addUnknown(ReasonLimit)
					return result
				}
				read := Effect{Kind: KindRead, Target: Target{Type: TargetPath, Path: target, Spelling: target, Flavor: result.Flavor},
					TargetState: TargetStateKnown, RoleState: RoleStateKnown, Origin: e.Origin, Cond: e.Cond}
				out = append(out, read)
				e.Data.Sources = append(e.Data.Sources, Source{Kind: SourceEffect, Effect: len(out)})
			}
		}
		out = append(out, e)
		oldToNew[i+1] = len(out)
	}
	result.Effects = out
	return result
}
