// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

// Package enterpriseowner decides the machine owner of a standalone managed
// device: the guardrail profile that
// ranks highest among the people DefenseClaw protects on the machine, whose
// machine_overlay supplies the machine-level settings. It runs in the
// enterprise lifecycle and the hook enumerator, as root and off the hook hot
// path, and only when guardrail.profile_selection is priority and
// enterprise.owner_selection lists an overlay (Enabled); otherwise nothing
// here is called and nothing starts.
//
//	people(machine) = the accounts the hook guardian's targets manifest enrolls
//	owner(machine)  = the highest-ranked profile any of them matches by group,
//	                  else none (the default policy: config.yaml's own settings)
//
// A directory lookup that fails, or a group the directory cannot confirm,
// never lowers the machine settings: the current owner is kept (sticky). On
// a first decision without one the best proven owner is used and marked
// provisional, retried with backoff and never reported as definitive.
package enterpriseowner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisebundle"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
)

// Account is one enrolled account: its kernel ID (a uid, or a SID on
// Windows) and its account name. Both are read from the root-owned targets
// manifest and never leave the device: the decision records a digest.
type Account struct {
	ID   string
	Name string
}

// Key is the account's identity for the population digest: its ID, else
// its lower-case name.
func (a Account) Key() string {
	if id := strings.TrimSpace(a.ID); id != "" {
		return "id:" + strings.ToLower(id)
	}
	return "name:" + strings.ToLower(strings.TrimSpace(a.Name))
}

// Match is what the directory proves about one account: the profiles whose
// groups-only assignments it matches, and whether a higher-ranked one may
// match through a fact the directory did not confirm.
type Match struct {
	Profiles  []string
	Uncertain bool
}

// Matcher resolves an account's directory facts through the verified OS
// identity source and matches them against guardrail.profile_assignments,
// groups only (the gateway's matcher, gateway.NewMachineOwnerMatcher). An
// error is a lookup failure: the account counts as uncertain.
type Matcher interface {
	Match(ctx context.Context, account Account) (Match, error)
}

// MatcherFactory builds the Matcher for one configuration.
type MatcherFactory func(cfg *config.Config) (Matcher, error)

// Enabled reports whether owner selection is on for cfg: the standalone
// profile, priority selection and at least one overlay.
func Enabled(cfg *config.Config) bool { return cfg.OwnerSelectionEnabled() }

// ResolveTimeout bounds one resolution, every account together; an account
// the deadline cuts off counts as uncertain.
const ResolveTimeout = 2 * time.Minute

// Backoff of an uncertain decision: the first retry after BackoffMin, then
// doubling, at most BackoffMax.
const (
	BackoffMin = time.Minute
	BackoffMax = time.Hour
)

// Input is one owner resolution.
type Input struct {
	// Config is the bundle's config.yaml as the device loads it (without an
	// overlay); Bundle names it.
	Config *config.Config
	Bundle *enterprisebundle.Ref
	// Population are the enrolled accounts; PopulationKnown is false when
	// the targets manifest could not be read, which keeps the current owner.
	Population      []Account
	PopulationKnown bool
	Matcher         Matcher
	// Previous is the current owner decision (nil for none).
	Previous *enterprisebundle.OwnerState
	Now      time.Time
	Reason   string
}

// Resolve decides the owner (see the package comment). It never fails: a
// lookup it cannot make is uncertainty.
func Resolve(ctx context.Context, in Input) *enterprisebundle.OwnerState {
	if ctx == nil {
		ctx = context.Background()
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	out := &enterprisebundle.OwnerState{
		SchemaVersion: enterprisebundle.OwnerStateSchemaVersion,
		DecidedAt:     now.UTC().Format(time.RFC3339Nano),
		Reason:        in.Reason,
	}
	if in.Bundle != nil {
		out.BundleID, out.BundleVersion, out.ManifestSHA256 = in.Bundle.BundleID, in.Bundle.Version, in.Bundle.ManifestSHA256
	}
	cfg := in.Config
	if !Enabled(cfg) {
		return out
	}
	rank := func(profile string) int {
		if p := cfg.Guardrail.ProfilePriority(profile); p > 0 {
			return p
		}
		return math.MaxInt
	}
	candidate, uncertain := "", 0
	if in.PopulationKnown {
		// An unreadable population has no count and no digest: nothing is
		// known about it, and the decision below keeps the current owner.
		out.Enrolled = len(in.Population)
		out.PopulationDigest = PopulationDigest(in.Population)
	}
	resolveCtx, cancel := context.WithTimeout(ctx, ResolveTimeout)
	defer cancel()
	for _, account := range in.Population {
		if !in.PopulationKnown {
			break
		}
		if resolveCtx.Err() != nil || in.Matcher == nil {
			uncertain++
			continue
		}
		match, err := in.Matcher.Match(resolveCtx, account)
		if err != nil || match.Uncertain {
			uncertain++
		}
		for _, profile := range match.Profiles {
			if _, ok := cfg.Guardrail.Profiles[profile]; !ok || profile == strings.TrimSpace(cfg.Guardrail.DefaultProfile) {
				continue
			}
			if rank(profile) < rank(candidate) {
				candidate = profile
			}
		}
	}
	out.Uncertain = uncertain
	owner, provisional := candidate, false
	if uncertain > 0 || !in.PopulationKnown {
		// Sticky: a definitive owner the facts cannot disprove is kept
		// unless a proven one outranks it; otherwise the best proven owner
		// is provisional.
		previous, kept := previousOwner(cfg, in.Previous)
		if kept && rank(previous) <= rank(candidate) {
			owner, provisional = previous, in.Previous.Provisional
		} else {
			provisional = true
		}
		attempts := 1
		if in.Previous != nil && in.Previous.Retry != nil {
			attempts = in.Previous.Retry.Attempts + 1
		}
		out.Retry = &enterprisebundle.OwnerRetry{Attempts: attempts, NotBefore: now.Add(Backoff(attempts)).UTC().Format(time.RFC3339Nano)}
	}
	out.Owner, out.Provisional = owner, provisional
	if owner != "" {
		out.Overlay = strings.TrimSpace(cfg.Guardrail.Profiles[owner].MachineOverlay)
	}
	return out
}

// previousOwner is the previous decision's owner when cfg still ranks it
// ("" for the default policy, which is always valid).
func previousOwner(cfg *config.Config, previous *enterprisebundle.OwnerState) (string, bool) {
	if previous == nil {
		return "", false
	}
	if previous.Owner == "" {
		return "", true
	}
	if cfg.Guardrail.ProfilePriority(previous.Owner) > 0 {
		return previous.Owner, true
	}
	return "", false
}

// Backoff is the wait before retry attempt (1-based) of an uncertain
// decision.
func Backoff(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	wait := BackoffMin
	for i := 1; i < attempt && wait < BackoffMax; i++ {
		wait *= 2
	}
	return min(wait, BackoffMax)
}

// RetryDue reports whether an uncertain decision may be retried at now (a
// decision without a retry is always due).
func RetryDue(st *enterprisebundle.OwnerState, now time.Time) bool {
	if st == nil || st.Retry == nil {
		return true
	}
	at, err := time.Parse(time.RFC3339Nano, st.Retry.NotBefore)
	return err != nil || !now.Before(at)
}

// PopulationDigest is "sha256:" of the sorted, unique account keys, one per
// line: it tells a changed population from an unchanged one without naming
// anybody.
func PopulationDigest(accounts []Account) string {
	keys := make([]string, 0, len(accounts))
	seen := map[string]bool{}
	for _, account := range accounts {
		key := account.Key()
		if !seen[key] {
			seen[key] = true
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	sum := sha256.Sum256([]byte("defenseclaw.owner.population.v1\n" + strings.Join(keys, "\n")))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// EnrolledAccounts reads the population from the hook guardian's targets
// manifest (enterprise.enrollment.*: the enumerator writes it in auto mode,
// the administrator in manifest mode): every account with an enabled row,
// once. A missing manifest is an empty population (nobody is enrolled yet);
// a manifest that cannot be read is unknown (known false). load is the
// platform's manifest reader (enterprisehooks.LoadStandaloneManifest on
// Linux and macOS); nil uses enterprisehooks.LoadManifest.
func EnrolledAccounts(manifestPath string, load func(string) (enterprisehooks.Manifest, error)) (accounts []Account, known bool, err error) {
	if load == nil {
		load = enterprisehooks.LoadManifest
	}
	manifest, err := load(manifestPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	return ManifestAccounts(manifest), true, nil
}

// ManifestAccounts are the accounts of manifest's enabled rows, once each,
// in row order.
func ManifestAccounts(manifest enterprisehooks.Manifest) []Account {
	var out []Account
	seen := map[string]bool{}
	for _, target := range manifest.Targets {
		if target.Enabled != nil && !*target.Enabled {
			continue
		}
		account := Account{Name: strings.TrimSpace(target.User)}
		switch {
		case strings.TrimSpace(target.SID) != "":
			account.ID = strings.TrimSpace(target.SID)
		case target.UID != nil:
			account.ID = strconv.Itoa(*target.UID)
		}
		if account.ID == "" && account.Name == "" {
			continue
		}
		if key := account.Key(); !seen[key] {
			seen[key] = true
			out = append(out, account)
		}
	}
	return out
}
