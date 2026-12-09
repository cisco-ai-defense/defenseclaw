// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

// Package fsres is the filesystem resolver step of the effect model: it follows
// links, junctions and short names for a lexically resolved target. It is the
// ONLY part of the effect pipeline that touches the filesystem or depends on
// the OS, kept separate so the pure effects package stays testable anywhere
// (EFFECTS.md section 3). It provides per-OS share-bounded resolvers
// (os_posix.go, os_windows.go), the hook-client evidence resolver (client.go),
// a per-call memo cache (NewMemo), and an in-memory Fake for tests.
package fsres

import (
	"io/fs"
	"os"
	"sync"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

// Resolution is what the resolver learned about one path.
type Resolution struct {
	Physical   string
	Link       effects.LinkState
	Exists     Tri
	IsDir      Tri
	IsSymlink  Tri
	Unanswered bool
}

// Tri is a three-valued filesystem observation.
type Tri int

const (
	Unknown Tri = iota
	No
	Yes
)

// Resolver follows links for one lexically resolved absolute path under the
// given flavor. It never parses commands.
type Resolver interface {
	Resolve(path string, flavor effects.Flavor) Resolution
}

// ShortPathExpander expands 8.3 short components of an absolute Windows path on
// disk. Windows OS resolvers implement this interface; callers can type-assert
// or call ExpandShortPath.
type ShortPathExpander interface {
	ExpandShortPath(path string) (string, bool)
}

// Lstatter reads file metadata without following a final symlink, bounded by
// the share gate. Local OS resolvers implement this interface; hook-client
// evidence resolvers deliberately do not so managed gateways never touch the
// local filesystem under ProtectHome.
type Lstatter interface {
	Lstat(path string) (os.FileInfo, error)
}

// ExpandShortPath delegates to r when r implements ShortPathExpander.
func ExpandShortPath(r Resolver, path string) (string, bool) {
	if exp, ok := r.(ShortPathExpander); ok {
		return exp.ExpandShortPath(path)
	}
	return "", false
}

// LstatFrom reads file metadata through r when r implements Lstatter. A nil r
// uses the package's share-bounded OS Lstat. A non-nil r that does not
// implement Lstatter (such as Client under ProtectHome or Fake) returns
// fs.ErrPermission without touching local disk.
func LstatFrom(r Resolver, path string) (os.FileInfo, error) {
	if r == nil {
		return Lstat(path)
	}
	if l, ok := r.(Lstatter); ok {
		return l.Lstat(path)
	}
	return nil, fs.ErrPermission
}

// Apply fills Physical and Link on every path target of a result, in place. A
// nil resolver leaves targets at LinkNotChecked (the shadow default). Apply is
// idempotent and never changes Path.
func Apply(res *effects.Result, r Resolver) {
	if r == nil || res == nil {
		return
	}
	for i := range res.Effects {
		t := &res.Effects[i].Target
		if t.Type != effects.TargetPath || t.Path == "" {
			continue
		}
		got := r.Resolve(t.Path, t.Flavor)
		if got.Physical != "" {
			t.Physical = got.Physical
		}
		t.Link = got.Link
	}
}

type memoKey struct {
	path   string
	flavor effects.Flavor
}

type shortCacheEntry struct {
	long string
	ok   bool
}

type lstatCacheEntry struct {
	info os.FileInfo
	err  error
}

type memoResolver struct {
	base  Resolver
	mu    sync.Mutex
	res   map[memoKey]Resolution
	short map[string]shortCacheEntry
}

type memoLstatResolver struct {
	*memoResolver
	lstatter Lstatter
	lstatMu  sync.Mutex
	lstats   map[string]lstatCacheEntry
}

// NewMemo wraps r in a per-call cache keyed by (path, flavor). It forwards
// ShortPathExpander and (when r implements Lstatter) Lstatter, caching those
// answers for the lifetime of the call as well. A nil r returns nil.
func NewMemo(r Resolver) Resolver {
	if r == nil {
		return nil
	}
	base := r
	if cc, ok := r.(interface{ withComponentCache() Resolver }); ok {
		base = cc.withComponentCache()
	}
	m := &memoResolver{
		base: base,
		res:  make(map[memoKey]Resolution),
	}
	if l, ok := base.(Lstatter); ok {
		return &memoLstatResolver{
			memoResolver: m,
			lstatter:     l,
			lstats:       make(map[string]lstatCacheEntry),
		}
	}
	return m
}

func (m *memoResolver) Resolve(path string, flavor effects.Flavor) Resolution {
	k := memoKey{path: path, flavor: flavor}
	m.mu.Lock()
	if got, ok := m.res[k]; ok {
		m.mu.Unlock()
		return got
	}
	m.mu.Unlock()

	got := m.base.Resolve(path, flavor)

	m.mu.Lock()
	m.res[k] = got
	m.mu.Unlock()
	return got
}

func (m *memoResolver) ExpandShortPath(path string) (string, bool) {
	exp, ok := m.base.(ShortPathExpander)
	if !ok {
		return "", false
	}
	m.mu.Lock()
	if m.short != nil {
		if got, cached := m.short[path]; cached {
			m.mu.Unlock()
			return got.long, got.ok
		}
	}
	m.mu.Unlock()

	long, expanded := exp.ExpandShortPath(path)

	m.mu.Lock()
	if m.short == nil {
		m.short = make(map[string]shortCacheEntry)
	}
	m.short[path] = shortCacheEntry{long: long, ok: expanded}
	m.mu.Unlock()
	return long, expanded
}

func (m *memoLstatResolver) Lstat(path string) (os.FileInfo, error) {
	m.lstatMu.Lock()
	if got, ok := m.lstats[path]; ok {
		m.lstatMu.Unlock()
		return got.info, got.err
	}
	m.lstatMu.Unlock()

	info, err := m.lstatter.Lstat(path)

	m.lstatMu.Lock()
	m.lstats[path] = lstatCacheEntry{info: info, err: err}
	m.lstatMu.Unlock()
	return info, err
}

// Fake is an in-memory resolver for tests: Links maps a lexical path to its
// physical target; Present, Dirs, Symlinks and Unanswered record optional
// per-path observations.
type Fake struct {
	Links      map[string]string
	Present    map[string]bool
	Dirs       map[string]bool
	Symlinks   map[string]bool
	Unanswered map[string]bool
}

// Resolve implements Resolver.
func (f Fake) Resolve(path string, flavor effects.Flavor) Resolution {
	if f.Unanswered != nil && f.Unanswered[path] {
		return Resolution{Link: effects.LinkUnresolved, Unanswered: true}
	}
	r := Resolution{Link: effects.LinkNone, Exists: Unknown, IsDir: Unknown, IsSymlink: Unknown}
	if f.Present != nil {
		if f.Present[path] {
			r.Exists = Yes
		} else {
			r.Exists = No
		}
	}
	if f.Dirs != nil {
		if f.Dirs[path] {
			r.IsDir = Yes
		} else {
			r.IsDir = No
		}
	}
	if f.Symlinks != nil {
		if f.Symlinks[path] {
			r.IsSymlink = Yes
		} else {
			r.IsSymlink = No
		}
	}
	if f.Links != nil {
		if phys, ok := f.Links[path]; ok {
			r.Physical = phys
			r.Link = effects.LinkFollowed
		}
	}
	return r
}
