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
func carrySameCallLinkSources(result Result, opts Options, command string) Result {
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
	removed := make(map[string]bool)
	maxEffects := opts.maxEffects()
	type operation struct {
		command int
		program string
		depth   int
		span    [2]int
	}
	op := func(o Origin) operation { return operation{o.Command, o.Program, o.Depth, o.Span} }
	aliasReads := make(map[operation][]int)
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
			pending.Origin.Depth == e.Origin.Depth &&
			pending.RoleState == RoleStateKnown && e.RoleState == RoleStateKnown {
			if name := key(e.Target.Path); name != "" {
				target := key(pending.Target.Path)
				if target == "" && pending.Target.Spelling != "" {
					placed := opts
					if _, symbolic := staticLinkFlags(command, e.Origin); symbolic {
						placed.CWD = parentDir(name, result.Flavor)
					}
					if abs, ok, _ := placePath(pending.Target.Spelling, placed); ok {
						target = key(abs)
					} else if result.Flavor == FlavorPOSIX && strings.HasPrefix(placed.CWD, "/") &&
						!strings.HasPrefix(pending.Target.Spelling, "/") &&
						!strings.HasPrefix(pending.Target.Spelling, "~") &&
						!strings.ContainsAny(pending.Target.Spelling, "$*?[]{}'\"`") {
						// A literal .. may make a generic path operand uncertain
						// because an earlier component could be a link. Keep its
						// lexical target as additional source evidence.
						target = key(path.Join(placed.CWD, pending.Target.Spelling))
					}
				}
				if target != "" {
					forced, _ := staticLinkFlags(command, e.Origin)
					// An unforced ln cannot replace an entry that existed before
					// this call. A prior unlink in the call may have cleared it.
					occupied := !forced && !removed[name] && opts.LinkNameExists != nil &&
						opts.LinkNameExists(e.Target.Path)
					if occupied {
						if opts.LinkNameResolved != nil {
							if actual, known := opts.LinkNameResolved(e.Target.Path); known {
								if actual = key(actual); actual != "" && actual != name {
									aliases[name] = actual
								}
							} else {
								result.addUnknown(ReasonUnresolvedLink)
							}
						} else {
							result.addUnknown(ReasonUnresolvedLink)
						}
					} else if _, exists := aliases[name]; !exists || forced {
						aliases[name] = target
					}
				}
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
				e.Kind == KindDelete && (e.Origin.Program == "rm" || e.Origin.Program == "unlink" || e.Origin.Program == "mv") {
				delete(aliases, name)
			}
			if e.Kind == KindDelete && (e.Origin.Program == "rm" || e.Origin.Program == "unlink" || e.Origin.Program == "mv") {
				removed[name] = true
			} else if e.Kind == KindWrite || e.Kind == KindAppend {
				removed[name] = false
			}
		}
		resolve := func(p string) string {
			p = key(p)
			// Each hop must consume one of this call's bounded link facts.
			// A fixed eight-hop limit could stop just before a protected
			// source and treat the remaining ordinary link name as the file.
			for j := 0; j <= len(aliases); j++ {
				var next string
				longest := -1
				for name, target := range aliases {
					if p == name || strings.HasPrefix(p, name+"/") {
						if len(name) > longest {
							longest, next = len(name), target+strings.TrimPrefix(p, name)
						}
					}
				}
				if next == "" || next == p {
					return p
				}
				p = next
			}
			result.addUnknown(ReasonLimit)
			return p
		}
		if e.Kind == KindRead {
			if alias := key(e.Target.Path); alias != "" {
				if source := resolve(alias); source != alias {
					if len(out)+1+len(result.Effects)-i > maxEffects {
						result.addUnknown(ReasonLimit)
						return result
					}
					// Keep the alias as an extra reading; the original effect
					// index becomes the target reading so a later copy or send
					// using SourceEffect still carries target provenance.
					out = append(out, e)
					e.Target.Path = source
					e.Target.Spelling = source
					aliasReads[op(e.Origin)] = append(aliasReads[op(e.Origin)], len(out)+1)
				}
			}
		}
		// The extractor can leave a copy's Data empty when its source was
		// spelled through a link made earlier in this call. Join the copy
		// to that same operation's proven alias reads, and no other reads.
		if (e.Kind == KindWrite || e.Kind == KindAppend) &&
			(e.Origin.Program == "cp" || e.Origin.Program == "mv" || e.Origin.Program == "install") {
			for _, read := range aliasReads[op(e.Origin)] {
				if e.Data == nil {
					e.Data = &Data{Kind: DataFile}
				}
				e.Data.Sources = append(e.Data.Sources, Source{Kind: SourceEffect, Effect: read})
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

// staticLinkFlags only trusts literal options in the command that emitted
// this link. An unforced ln cannot replace an existing link. A symbolic
// target is relative to the link's parent; a hard-link target is relative to
// the command's working directory.
func staticLinkFlags(command string, origin Origin) (force, symbolic bool) {
	if origin.Program != "ln" && origin.Program != "cp" || origin.Span[0] < 0 ||
		origin.Span[1] > len(command) || origin.Span[0] >= origin.Span[1] {
		return false, false
	}
	words := strings.Fields(command[origin.Span[0]:origin.Span[1]])
	for i, word := range words {
		if path.Base(word) != origin.Program {
			continue
		}
		for _, flag := range words[i+1:] {
			if flag == "--" {
				return force, symbolic
			}
			if !strings.HasPrefix(flag, "-") {
				continue
			}
			if flag == "--force" {
				force = true
			} else if flag == "--symbolic" {
				symbolic = true
			} else if !strings.HasPrefix(flag, "--") {
				force = force || strings.Contains(flag[1:], "f")
				symbolic = symbolic || strings.Contains(flag[1:], "s")
			}
		}
		break
	}
	return force, symbolic
}
