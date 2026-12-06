// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effects

import (
	"path"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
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
	failedDirs := make(map[string]bool)
	movedNames := make(map[string]bool)
	linkedNames := make(map[string]bool)
	unmodeledBefore := false
	preCallEntryUnstable := func(name string) bool {
		for parent := key(name); parent != "" && parent != "/"; {
			if removed[parent] || movedNames[parent] || linkedNames[parent] {
				return true
			}
			next := path.Dir(parent)
			if next == parent {
				break
			}
			parent = next
		}
		// Result.Unknowns has no source span. Any unmodeled step could have
		// changed the entry before this link; never use pre-call occupancy
		// to prove the link failed in that case.
		return unmodeledBefore || len(result.Unknowns) != 0
	}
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
			linkName := e.Target.Path
			forced, _, noTargetDir, noDereference := staticLinkFlags(command, e.Origin)
			unstable := preCallEntryUnstable(linkName)
			isDir := !unstable && opts.LinkNameIsDir != nil && opts.LinkNameIsDir(linkName)
			isDirLink := isDir && opts.LinkNameIsSymlink != nil && opts.LinkNameIsSymlink(linkName)
			blockedDir := noTargetDir && isDir && !removed[key(linkName)] && (!forced || !isDirLink)
			if blockedDir {
				// -T fails against an occupied directory. The later read
				// can name any preexisting child, not necessarily the proposed
				// target's basename; resolve that read when it occurs.
				failedDirs[key(linkName)] = true
			}
			if !noTargetDir && isDir && (!noDereference || !isDirLink) &&
				pending.Target.Spelling != "" {
				linkName = path.Join(linkName, path.Base(strings.ReplaceAll(pending.Target.Spelling, "\\", "/")))
			}
			if name := key(linkName); name != "" {
				target := key(pending.Target.Path)
				if target == "" && pending.Target.Spelling != "" {
					placed := opts
					if _, symbolic, _, _ := staticLinkFlags(command, e.Origin); symbolic {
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
					// An unforced ln cannot replace an entry that existed before
					// this call. A prior unlink in the call may have cleared it.
					occupied := (blockedDir || !forced) && !preCallEntryUnstable(linkName) && opts.LinkNameExists != nil &&
						opts.LinkNameExists(linkName)
					if occupied {
						if opts.LinkNameResolved != nil {
							if actual, known := opts.LinkNameResolved(linkName); known {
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
						// A link created here can replace an ancestor of a later
						// path. Pre-call child occupancy then describes the old
						// directory and cannot prove a later link failed.
						linkedNames[name] = true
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
				delete(failedDirs, name)
				movedNames[name] = true
			}
			if e.Kind == KindDelete && (e.Origin.Program == "rm" || e.Origin.Program == "unlink" || e.Origin.Program == "mv") {
				removed[name] = true
			} else if e.Kind == KindWrite || e.Kind == KindAppend {
				removed[name] = false
			}
		}
		resolve := func(p string) string {
			p = key(p)
			if !removed[p] && !movedNames[p] && aliases[p] == "" && opts.LinkNameResolved != nil {
				for dir := range failedDirs {
					if strings.HasPrefix(p, dir+"/") {
						if actual, known := opts.LinkNameResolved(p); known && key(actual) != p {
							aliases[p] = key(actual)
						}
						break
					}
				}
			}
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
		if e.Kind == KindExec {
			_, knownProgram := lookupProgram(e.Origin.Program, result.Flavor, result.Dialect, opts.BSDUserland)
			unmodeledBefore = unmodeledBefore || !knownProgram
		}
		out = append(out, e)
		oldToNew[i+1] = len(out)
	}
	result.Effects = out
	return result
}

// staticLinkFlags reads the actual static argv of the link command. A link
// is assumed unable to replace an existing entry only when every option is
// understood. An unknown spelling may force replacement, so it must retain
// the target reading. A symbolic target is relative to the link's parent;
// a hard-link target is relative to the command's working directory.
func staticLinkFlags(command string, origin Origin) (force, symbolic, noTargetDir, noDereference bool) {
	if origin.Program != "ln" && origin.Program != "cp" || origin.Span[0] < 0 ||
		origin.Span[1] > len(command) || origin.Span[0] >= origin.Span[1] {
		return true, false, false, false
	}
	file, parsed := shellparse.Parse(command[origin.Span[0]:origin.Span[1]])
	if !parsed || len(file.Stmts) != 1 {
		return true, false, false, false
	}
	call, simple := file.Stmts[0].Cmd.(*syntax.CallExpr)
	if !simple || len(call.Args) < 2 {
		return true, false, false, false
	}
	walker := &posixWalker{out: &Script{}}
	words := make([]string, len(call.Args))
	for i, arg := range call.Args {
		word := walker.word(arg)
		if !word.Static {
			return true, false, false, false
		}
		words[i] = word.Value
	}
	if path.Base(words[0]) != origin.Program {
		return true, false, false, false
	}
	longs := []string{"--force", "--symbolic", "--no-target-directory", "--no-dereference",
		"--backup", "--suffix", "--interactive", "--target-directory", "--verbose",
		"--help", "--version", "--relative", "--directory", "--logical", "--physical"}
	if origin.Program == "cp" {
		longs = append(longs, "--remove-destination", "--symbolic-link", "--link",
			"--recursive", "--archive", "--no-clobber", "--update", "--parents", "--preserve")
	}
	options := true
	for i := 1; i < len(words); i++ {
		word := words[i]
		if options && word == "--" {
			options = false
			continue
		}
		if !options || !strings.HasPrefix(word, "-") || word == "-" {
			continue
		}
		if strings.HasPrefix(word, "--") {
			name, value, hasValue := strings.Cut(word, "=")
			matched := ""
			for _, known := range longs {
				if known == name {
					matched = known
					break
				}
				if len(name) > 3 && strings.HasPrefix(known, name) {
					if matched != "" {
						matched = ""
						break
					}
					matched = known
				}
			}
			if matched == "" {
				force = true
				continue
			}
			switch matched {
			case "--force", "--backup", "--suffix", "--interactive", "--remove-destination":
				force = true
			case "--symbolic", "--symbolic-link":
				symbolic = true
			case "--no-target-directory":
				noTargetDir = true
			case "--no-dereference":
				noDereference = true
			}
			if matched == "--suffix" || matched == "--target-directory" {
				if !hasValue {
					i++
					if i >= len(words) {
						force = true
					}
				} else if value == "" {
					force = true
				}
			} else if hasValue && matched != "--backup" {
				force = true
			}
			continue
		}
		for j := 1; j < len(word); j++ {
			switch word[j] {
			case 'f', 'b', 'i':
				force = true
			case 's':
				symbolic = true
			case 'T':
				noTargetDir = true
			case 'n':
				if origin.Program == "ln" {
					noDereference = true
				}
			case 'S', 't':
				if word[j] == 'S' {
					force = true
				}
				if j == len(word)-1 {
					i++
					if i >= len(words) {
						force = true
					}
				}
				j = len(word)
			case 'd', 'F', 'h', 'L', 'P', 'r', 'v', 'w':
				// Other documented ln flags do not prove non-replacement.
			case 'R', 'a', 'l', 'u', 'p':
				if origin.Program != "cp" {
					force = true
				}
			default:
				force = true
			}
		}
	}
	return force, symbolic, noTargetDir, noDereference
}
