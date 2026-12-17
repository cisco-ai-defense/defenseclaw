// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package avcagentid

import (
	"slices"
	"sort"
	"strings"
	"sync"
)

// Install is one discovered agent installation with an AVC agent ID.
type ProductInstallation struct {
	Location   string `json:"location"`
	Version    string `json:"version,omitempty"`
	FormFactor string `json:"form_factor,omitempty"`
}

type Install struct {
	ProductInstallations []ProductInstallation
	// Connector is the DefenseClaw connector of the product.
	Connector string
	ID        string
	ClassID   string
	// Location is the literal install location; DisplayLocation is its
	// privacy-reduced form ("~/rel" under a home), never a key.
	Location        string
	DisplayLocation string
	Type            Type
	Version         string
	Publisher       string
	// MatchLocations are the install locations a runtime claim may name for
	// this install: Location and, for a link, the location of the file it
	// points at. They are never part of the ID.
	MatchLocations []string
	// Users are the accounts whose components link to the install.
	Users []User
}

// User is an account a user-scoped component belongs to.
type User struct {
	ID     string
	IDKind string
}

// Result is the runtime resolution of one request's install.
type Result struct {
	Resolution Resolution
	// ID is set only when Resolution is Resolved.
	ID string
	// ClassID is set whenever the connector has a known class.
	ClassID string
	// Type is the resolved install's form factor, or the claim's when the
	// request named an executable.
	Type Type
}

// maxCachedResolutions bounds the resolution cache. A device has a handful
// of installs and executables; a full cache starts over.
const maxCachedResolutions = 512

type resolutionKey struct {
	goos, connector, location string
	claimType                 Type
}

// Registry holds the installs the latest discovery cycle found and resolves
// runtime claims against them. The zero value is empty and ready to use.
type Registry struct {
	mu          sync.RWMutex
	generation  uint64
	byConnector map[string][]Install
	cache       map[resolutionKey]Result
	cacheGen    uint64
}

// Replace installs the discovery snapshot installs and reports whether it
// differs from the previous one. A change starts a new generation, which
// drops every cached resolution.
func (r *Registry) Replace(installs []Install) bool {
	next := make(map[string][]Install)
	for _, install := range installs {
		connector := strings.ToLower(strings.TrimSpace(install.Connector))
		if connector == "" || (!ValidID(install.ID) && !IsProductSurfaceID(install.ID)) {
			continue
		}
		install.Connector = connector
		install.MatchLocations = slices.Clone(install.MatchLocations)
		install.ProductInstallations = slices.Clone(install.ProductInstallations)
		install.Users = slices.Clone(install.Users)
		next[connector] = append(next[connector], install)
	}
	for connector := range next {
		sort.Slice(next[connector], func(i, j int) bool { return next[connector][i].ID < next[connector][j].ID })
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if sameInstalls(r.byConnector, next) {
		return false
	}
	r.byConnector = next
	r.generation++
	return true
}

func sameInstalls(a, b map[string][]Install) bool {
	if len(a) != len(b) {
		return false
	}
	for connector, left := range a {
		right, ok := b[connector]
		if !ok || len(left) != len(right) {
			return false
		}
		for i := range left {
			l, r := left[i], right[i]
			if l.ID != r.ID || l.ClassID != r.ClassID || l.Location != r.Location ||
				l.DisplayLocation != r.DisplayLocation || l.Type != r.Type || l.Version != r.Version ||
				l.Publisher != r.Publisher || !slices.Equal(l.MatchLocations, r.MatchLocations) ||
				!slices.Equal(l.Users, r.Users) || !slices.Equal(l.ProductInstallations, r.ProductInstallations) {
				return false
			}
		}
	}
	return true
}

// Generation counts the snapshots that changed the registry.
func (r *Registry) Generation() uint64 {
	if r == nil {
		return 0
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.generation
}

// Installs returns a copy of every install, ordered by connector and ID.
func (r *Registry) Installs() []Install {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	connectors := make([]string, 0, len(r.byConnector))
	for connector := range r.byConnector {
		connectors = append(connectors, connector)
	}
	sort.Strings(connectors)
	var out []Install
	for _, connector := range connectors {
		for _, install := range r.byConnector[connector] {
			install.MatchLocations = slices.Clone(install.MatchLocations)
			install.ProductInstallations = slices.Clone(install.ProductInstallations)
			install.Users = slices.Clone(install.Users)
			out = append(out, install)
		}
	}
	return out
}

// IDs returns the AVC agent IDs of every install of connector, sorted.
func (r *Registry) IDs(connector string) []string {
	if r == nil {
		return nil
	}
	connector = strings.ToLower(strings.TrimSpace(connector))
	r.mu.RLock()
	defer r.mu.RUnlock()
	installs := r.byConnector[connector]
	if len(installs) == 0 {
		return nil
	}
	out := make([]string, 0, len(installs))
	for _, install := range installs {
		out = append(out, install.ID)
	}
	return out
}

// Resolve resolves a runtime request of connector whose hook named the
// agent's executable (empty when it named none) against the discovered
// installs on goos:
//
//   - resolved: the claim's install location matches exactly one install,
//     or there is no claim and the connector has exactly one install;
//   - ambiguous: several installs and no claim;
//   - unresolved: no install of the connector yet, an unknown class, or a
//     claim that matches no install. A claim never creates an install.
//
// A script interpreter's path (an npm CLI runs as node) is no claim. A
// repeated (connector, claimed location) is answered from a cache that the
// next changed snapshot drops.
func (r *Registry) Resolve(goos, connector, executable string) Result {
	connector = strings.ToLower(strings.TrimSpace(connector))
	slug := ClassSlug(connector)
	if slug == "" {
		return Result{Resolution: Unresolved}
	}
	claim, claimType := "", Type("")
	if executable = strings.TrimSpace(executable); executable != "" && !Interpreter(goos, executable) {
		if location, typ, ok := Location(goos, executable); ok {
			claim, claimType = location, typ
		}
	}
	if r == nil {
		return Result{Resolution: Unresolved, ClassID: ClassID(slug), Type: claimType}
	}
	key := resolutionKey{goos: goos, connector: connector, location: claim, claimType: claimType}
	r.mu.RLock()
	if r.cacheGen == r.generation {
		if cached, ok := r.cache[key]; ok {
			r.mu.RUnlock()
			return cached
		}
	}
	installs := r.byConnector[connector]
	generation := r.generation
	result := resolve(goos, installs, claim, claimType)
	r.mu.RUnlock()
	if result.ClassID == "" {
		// Unresolved or ambiguous: the class of the product the connector
		// is named for.
		result.ClassID = ClassID(slug)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.generation != generation {
		return result
	}
	if r.cacheGen != generation || r.cache == nil || len(r.cache) >= maxCachedResolutions {
		r.cache = make(map[resolutionKey]Result)
		r.cacheGen = generation
	}
	r.cache[key] = result
	return result
}

func resolve(goos string, installs []Install, claim string, claimType Type) Result {
	if len(installs) == 0 {
		return Result{Resolution: Unresolved, Type: claimType}
	}
	if claim == "" {
		if len(installs) == 1 {
			return Result{Resolution: Resolved, ID: installs[0].ID, ClassID: installs[0].ClassID, Type: installs[0].Type}
		}
		return Result{Resolution: Ambiguous}
	}
	var found *Install
	for i := range installs {
		for _, location := range installs[i].MatchLocations {
			if sameLocation(goos, location, claim) {
				if found != nil && found.ID != installs[i].ID {
					return Result{Resolution: Ambiguous, Type: claimType}
				}
				found = &installs[i]
				break
			}
		}
	}
	if found == nil {
		return Result{Resolution: Unresolved, Type: claimType}
	}
	return Result{Resolution: Resolved, ID: found.ID, ClassID: found.ClassID, Type: found.Type}
}

// sameLocation compares two install locations; macOS and Windows file
// systems compare names without case by default.
func sameLocation(goos, a, b string) bool {
	if goos == "windows" || goos == "darwin" {
		return strings.EqualFold(a, b)
	}
	return a == b
}
