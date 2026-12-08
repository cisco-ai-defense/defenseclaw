// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package fsres

import (
	"maps"
	"path"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

// Wire-protocol metadata keys carried inside the decoded
// X-DefenseClaw-Resolved-Writes map sent by the hook client. Kept as local
// constants so internal/effects/fsres stays free of internal/hookpaths.
const (
	clientCWDKey              = "\x00cwd"
	clientTruncatedKey        = "\x00truncated"
	clientBudgetKey           = "\x00budget"
	clientDotDotUnresolvedKey = "\x00dotdot-walk-unresolved"
	clientDirectoryFactPrefix = "\x00directory:"
	clientReplacedLinkPrefix  = "\x00replaced-link:"
)

// Client resolves paths solely from the decoded hook-client write-target
// evidence map (used under ProtectedHomeHook where the gateway cannot read the
// user's home directory locally). It never touches the local filesystem and
// deliberately does not implement Lstatter.
type Client struct {
	entries    map[string]string
	incomplete bool
}

// NewClient constructs a hook-client evidence resolver from the decoded
// resolved-write map and the gateway's active CWD. It applies CWD respelling
// matching internal/gateway's evidenceInCWDSpelling without mutating evidence.
func NewClient(evidence map[string]string, cwd string) *Client {
	incomplete := evidence == nil ||
		evidence[clientTruncatedKey] == "1" ||
		evidence[clientBudgetKey] == "1" ||
		evidence[clientDotDotUnresolvedKey] == "1"
	return &Client{
		entries:    respellEvidenceForCWD(evidence, cwd),
		incomplete: incomplete,
	}
}

// Incomplete reports whether the hook-client evidence was missing, truncated,
// or hit a client walk budget.
func (c *Client) Incomplete() bool {
	return c == nil || c.incomplete
}

// Resolve implements Resolver using only hook-client evidence. Entries present
// in the evidence resolve to LinkFollowed or LinkNone; missing, "?" or empty
// entries fail closed with LinkUnresolved and Unanswered: true.
func (c *Client) Resolve(p string, flavor effects.Flavor) Resolution {
	if c == nil || p == "" || c.entries == nil {
		return Resolution{Link: effects.LinkUnresolved, Exists: Unknown, IsDir: Unknown, IsSymlink: Unknown, Unanswered: true}
	}

	// Look up the exact spelling first; if p is already clean (no ".." traversal
	// that could cross a link), also check its cleaned form.
	val, found, isDirFact := c.lookup(p, flavor)
	if !found {
		return Resolution{Link: effects.LinkUnresolved, Exists: Unknown, IsDir: Unknown, IsSymlink: Unknown, Unanswered: true}
	}
	if val == "" || val == "?" {
		return Resolution{Link: effects.LinkUnresolved, Exists: Unknown, IsDir: Unknown, IsSymlink: Unknown, Unanswered: true}
	}

	res := Resolution{
		Link:      effects.LinkNone,
		Exists:    Unknown,
		IsDir:     Unknown,
		IsSymlink: Unknown,
	}
	if isDirFact {
		res.Exists = Yes
		res.IsDir = Yes
	}
	if c.entries[clientReplacedLinkPrefix+p] == "1" {
		res.IsSymlink = Yes
	}

	if !samePathForFlavor(val, p, flavor) {
		res.Link = effects.LinkFollowed
		res.Physical = val
	} else if val != p {
		res.Physical = val
	}
	return res
}

func (c *Client) lookup(p string, flavor effects.Flavor) (val string, found, isDirFact bool) {
	if v, ok := c.entries[p]; ok {
		return v, true, false
	}
	if v, ok := c.entries[clientDirectoryFactPrefix+p]; ok {
		return v, true, true
	}
	// Only fall back to a cleaned spelling when p itself has no ".." components
	// (cleaning ".." lexically would alter a path that stepped over a symlink).
	if !hasDotDotAny(p) {
		cleaned := cleanPathForFlavor(p, flavor)
		if cleaned != p {
			if v, ok := c.entries[cleaned]; ok {
				return v, true, false
			}
			if v, ok := c.entries[clientDirectoryFactPrefix+cleaned]; ok {
				return v, true, true
			}
		}
	}
	return "", false, false
}

// respellEvidenceForCWD mirrors internal/gateway's evidenceInCWDSpelling: when
// the hook client keyed entries under a symlinked logical CWD (CWDKey) whose
// physical directory fact matches cwd, each clean entry under logical is also
// indexed under cwd without overwriting existing entries.
func respellEvidenceForCWD(targets map[string]string, cwd string) map[string]string {
	if targets == nil {
		return nil
	}
	logical := targets[clientCWDKey]
	if cwd == "" || logical == "" || !isAbsAny(cwd) || !isAbsAny(logical) {
		return targets
	}
	sep := "/"
	if isWindowsPath(cwd) || isWindowsPath(logical) {
		sep = `\`
	}
	cwdClean := cleanWithSep(cwd, sep)
	logicalClean := cleanWithSep(logical, sep)
	physical := targets[clientDirectoryFactPrefix+logicalClean]
	if physical == "" && logical != logicalClean {
		physical = targets[clientDirectoryFactPrefix+logical]
	}
	if logicalClean == cwdClean || !isAbsAny(physical) || cleanWithSep(physical, sep) != cwdClean {
		return targets
	}

	prefixWithSep := strings.TrimRight(logicalClean, sep) + sep
	respell := func(p string) (string, bool) {
		if p == logicalClean {
			return cwdClean, true
		}
		if rest, below := strings.CutPrefix(p, prefixWithSep); below {
			// Only respell clean relative tails: an unclean ".." tail could have
			// crossed a symlink and must not be normalized onto cwd.
			if rest == "" || hasDotDotAny(rest) || cleanRelative(rest, sep) != rest {
				return "", false
			}
			return strings.TrimRight(cwdClean, sep) + sep + rest, true
		}
		return "", false
	}

	var added map[string]string
	for key, value := range targets {
		prefix, entryPath := "", key
		if strings.HasPrefix(key, "\x00") {
			colon := strings.IndexByte(key[1:], ':')
			if colon < 0 {
				continue
			}
			prefix, entryPath = key[:colon+2], key[colon+2:]
		}
		physicalPath, ok := respell(entryPath)
		if !ok {
			continue
		}
		alias := prefix + physicalPath
		if _, present := targets[alias]; present {
			continue
		}
		if added == nil {
			added = make(map[string]string)
		}
		added[alias] = value
	}
	if len(added) == 0 {
		return targets
	}
	out := maps.Clone(targets)
	maps.Copy(out, added)
	return out
}

func isAbsAny(p string) bool {
	if strings.HasPrefix(p, "/") {
		return true
	}
	return isWindowsPath(p)
}

func isWindowsPath(p string) bool {
	if len(p) >= 3 && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return strings.HasPrefix(p, `\\`)
}

func hasDotDotAny(p string) bool {
	for _, seg := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return true
		}
	}
	return false
}

func cleanWithSep(p, sep string) string {
	s := strings.ReplaceAll(p, `\`, "/")
	c := path.Clean(s)
	if sep != "/" {
		c = strings.ReplaceAll(c, "/", sep)
	}
	return c
}

func cleanRelative(p, sep string) string {
	s := strings.ReplaceAll(p, `\`, "/")
	c := path.Clean(s)
	if sep != "/" {
		c = strings.ReplaceAll(c, "/", sep)
	}
	return c
}

func cleanPathForFlavor(p string, flavor effects.Flavor) string {
	if flavor == effects.FlavorWindows {
		return cleanWithSep(p, `\`)
	}
	return cleanWithSep(p, "/")
}

func samePathForFlavor(a, b string, flavor effects.Flavor) bool {
	ca := cleanPathForFlavor(a, flavor)
	cb := cleanPathForFlavor(b, flavor)
	if flavor == effects.FlavorWindows {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}
