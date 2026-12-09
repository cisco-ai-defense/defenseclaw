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

// Package configwrite is the single writer for config.yaml. Go and Python
// (cli/defenseclaw/config_writer.py) follow the same protocol on the same
// lock, so they interoperate:
//
//  1. Lock config.yaml.lock (O_RDWR|O_CREAT|O_NOFOLLOW, 0600): flock(LOCK_EX)
//     on POSIX, LockFileEx on byte 0 length 1 on Windows. Default timeout
//     DefaultLockTimeout; on timeout the error is ErrLockBusy.
//  2. Read the current bytes and their sha256; when Options.ExpectSHA256 is
//     set and differs, fail with ErrConflict (compare-and-swap).
//  3. Apply the changes as a node-level YAML patch that keeps comments and
//     order.
//  4. Validate the candidate bytes with the canonical validator (schema,
//     runtime semantics, guardrail profiles) before writing.
//  5. Write a temp file in the same directory, fsync, rename over the
//     config (MoveFileExW on Windows), fsync the directory. A failed
//     directory fsync is an error.
//  6. Write config.generation.json (GenerationState) the same way, with the
//     generation incremented.
//  7. Release the lock. Callers that own an audit logger record
//     config.change.applied from the Result.
//
// Both writers refuse when the host is StandaloneEnterprise() and the actor
// is not ActorLifecycle, ActorMigration or a bundle principal written by the
// lifecycle (Options.Lifecycle). Under SecureClientIntegration() nothing
// changes.
package configwrite

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/internal/cfgtxn"
)

const (
	// LockSuffix is appended to the config path for the writer lock; it is
	// the same file Python's locked_config_yaml uses.
	LockSuffix = cfgtxn.LockSuffix
	// GenerationFileName is the writer's state file, next to config.yaml.
	GenerationFileName = cfgtxn.GenerationFileName
	// DefaultLockTimeout bounds the wait for another writer.
	DefaultLockTimeout = cfgtxn.DefaultLockTimeout
)

// Actors that may write on a managed (StandaloneEnterprise) host.
const (
	ActorMigration = "migration"
	ActorLifecycle = "lifecycle"
)

// Actor prefixes; the suffix is the OS user, token principal or decision ID.
const (
	ActorPrefixCLI      = "cli:"
	ActorPrefixTUI      = "tui:"
	ActorPrefixAPI      = "api:"
	ActorPrefixSandbox  = "sandbox:"
	ActorPrefixHandEdit = "hand-edit:"
	// ActorPrefixControlPlane and ActorPrefixOperator are the principals of
	// a signed policy bundle (control-plane:<tenant>/<admin>,
	// operator:<os-admin>). Only the enterprise lifecycle may write as them
	// (Options.Lifecycle); every other caller is refused.
	ActorPrefixControlPlane = "control-plane:"
	ActorPrefixOperator     = "operator:"
)

// MaxPrincipalBytes bounds a bundle principal actor. The bundle manifest
// check uses it too, so a signed created_by is always one the writer takes.
const MaxPrincipalBytes = 256

var (
	// ErrConflict means config.yaml changed after the caller read it.
	ErrConflict = cfgtxn.ErrConflict
	// ErrLockBusy means another writer held the lock past the timeout.
	ErrLockBusy = cfgtxn.ErrLockBusy
	// ErrManaged means the host is managed and the actor may not write.
	ErrManaged = errors.New("configwrite: this device is managed; policy changes are made in the management plane")
	// ErrPrincipalNotLifecycle means a bundle principal actor (or bundle
	// fields) came from a caller other than the enterprise lifecycle.
	ErrPrincipalNotLifecycle = errors.New("configwrite: bundle principals and bundle fields are accepted only from the enterprise lifecycle")
)

// Change is one edit. Path is dotted, with [i] for list items, for example
// asset_policy.skill.denied[0].name. A key that contains a dot is written
// ["a.b"]. Unset removes the key; Value is then ignored. An index equal to
// the list length appends.
type Change struct {
	Path  string
	Value any
	Unset bool
}

// Options describe who writes and why.
type Options struct {
	// GenerationFloor is a proven prior counter recovered by the lifecycle.
	GenerationFloor uint64
	// RecordSHA256 binds a metadata-only generation repair to approved
	// bytes after install returns. Empty retains the ordinary writer path.
	RecordSHA256 string
	// Actor is ActorMigration, ActorLifecycle or a prefixed actor such as
	// "cli:alice".
	Actor string
	// LocalActor identifies the OS account executing a signed bundle apply.
	LocalActor string
	// Reason is a short human sentence recorded in the generation file.
	Reason string
	// ExpectSHA256 is the hex sha256 of the bytes the caller read; empty
	// skips the compare-and-swap check.
	ExpectSHA256 string
	// Timeout bounds the lock wait; zero means DefaultLockTimeout.
	Timeout time.Duration
	// Lifecycle marks a write by the enterprise lifecycle. Only then may
	// Actor be a bundle principal (ActorPrefixControlPlane,
	// ActorPrefixOperator) and Bundle be set.
	Lifecycle bool
	// Bundle names the signed policy bundle the lifecycle installs; it is
	// recorded in config.generation.json.
	Bundle BundleRef
	// TransactionBundle is the attempted bundle when a rollback restores an
	// older enforcing bundle. It is used for audit attribution only.
	TransactionBundle  BundleRef
	TransactionActor   string
	TransactionSummary string
}

// BundleRef names a signed policy bundle in config.generation.json.
type BundleRef struct {
	ID          string
	Version     uint64
	SignerKeyID string
	// Dir is the store version directory name of the bundle, recorded as
	// bundle_dir ("" records none). Only Bundle records it.
	Dir string
}

func (o Options) writer() cfgtxn.Writer {
	return cfgtxn.Writer{GenerationFloor: o.GenerationFloor, Actor: o.Actor, LocalActor: o.LocalActor, Reason: o.Reason,
		BundleID: o.Bundle.ID, BundleVersion: o.Bundle.Version, SignerKeyID: o.Bundle.SignerKeyID, BundleDir: o.Bundle.Dir,
		TransactionActor: o.TransactionActor, TransactionBundleID: o.TransactionBundle.ID,
		TransactionBundleVersion: o.TransactionBundle.Version,
		TransactionSignerKeyID:   o.TransactionBundle.SignerKeyID, TransactionSummary: o.TransactionSummary}
}

// Result describes a committed write.
type Result struct {
	// Generation is the new config_generation.
	Generation uint64
	// SHA256 is the hex sha256 of the written bytes.
	SHA256 string
	// Changed lists the dotted paths whose value changed.
	Changed []string
	// RestartRequired lists the changed paths that need a gateway restart.
	RestartRequired []string
}

// GenerationState is config.generation.json.
type GenerationState = cfgtxn.GenerationState

// Apply edits config.yaml at path under the writer lock and returns the new
// generation. When no change alters a value nothing is written and the
// result carries the current generation.
func Apply(ctx context.Context, path string, changes []Change, opt Options) (Result, error) {
	return transact(ctx, path, opt, func(current []byte) ([]byte, []string, error) {
		return patchDocument(current, changes)
	})
}

// ReplaceDocument writes raw as the whole config.yaml at path under the
// writer lock, after the same validation. Migrations and restores use it.
func ReplaceDocument(ctx context.Context, path string, raw []byte, opt Options) (Result, error) {
	candidate := append([]byte(nil), raw...)
	return transact(ctx, path, opt, func(current []byte) ([]byte, []string, error) {
		changed, err := diffDocuments(current, candidate)
		if err != nil {
			return nil, nil, err
		}
		return candidate, changed, nil
	})
}

// PatchDocument applies the writer's version-aware YAML edits without
// publishing them. A caller that owns a larger transaction can validate and
// commit the returned document under the same config lock.
func PatchDocument(raw []byte, changes []Change) ([]byte, []string, error) {
	return patchDocument(raw, changes)
}

// PublicationOccurred reports whether a failed write replaced config.yaml
// before it returned. A gateway may have loaded those bytes even if the
// writer restored the file itself; a prepublication error needs no undo.
func PublicationOccurred(err error) bool { return cfgtxn.PublicationOccurred(err) }

// AfterPublication preserves the phase of a failure after a caller-owned
// config publication. ReplaceDocument marks its own postpublication errors.
func AfterPublication(err error) error { return cfgtxn.AfterPublication(err) }

// Locked runs install with config.yaml.lock held and then records the
// bytes now at path in config.generation.json. It is for writers that
// install the file themselves under their own transaction, such as the
// enterprise lifecycle (actor ActorLifecycle). install returns whether it
// changed the file; an unchanged file keeps the generation.
func Locked(ctx context.Context, path string, opt Options, install func() (bool, error)) (Result, error) {
	if err := checkActor(opt); err != nil {
		return Result{}, err
	}
	txn, err := cfgtxn.Begin(ctx, path, opt.Timeout)
	if err != nil {
		return Result{}, err
	}
	defer txn.Close()
	before, _, beforeExists, err := txn.Read()
	if err != nil {
		return Result{}, err
	}
	changed, err := install()
	if err != nil {
		return Result{}, err
	}
	raw, _, _, err := txn.Read()
	if err != nil {
		return Result{}, err
	}
	sum := cfgtxn.SHA256Hex(raw)
	if opt.RecordSHA256 != "" && !strings.EqualFold(strings.TrimPrefix(opt.RecordSHA256, "sha256:"), sum) {
		return Result{}, ErrConflict
	}
	if !changed {
		state, _ := cfgtxn.ReadGenerationState(txn.Path())
		return Result{Generation: state.Generation, SHA256: sum}, nil
	}
	// Recording bytes that were already in place binds them to the bundle
	// through the record alone, as an equal-byte ReplaceDocument does.
	if beforeExists && bytes.Equal(before, raw) {
		if err := refuseUnprovenBundleBinding(txn.Path(), opt); err != nil {
			return Result{}, err
		}
	}
	state, err := txn.RecordGeneration(sum, opt.writer())
	if err != nil {
		return Result{}, err
	}
	return Result{Generation: state.Generation, SHA256: sum}, nil
}

// ActorUnattributedHandEdit is the actor of a hand edit recorded by a process
// that cannot tell who wrote the file (the Windows hook guardian, which runs
// as SYSTEM).
const ActorUnattributedHandEdit = ActorPrefixHandEdit + "unattributed"

// IsHandEditActor reports whether actor recorded bytes that no config writer
// wrote (an edit in a text editor, configuration management).
func IsHandEditActor(actor string) bool { return strings.HasPrefix(actor, ActorPrefixHandEdit) }

// RecordUnrecorded records raw, the bytes now at path, as the next generation
// when config.generation.json does not record them (a hand edit), with the
// actor and reason in opt. It takes the writer lock, so a writer in progress
// records its own generation first, and it records nothing when the file
// changed again since raw was read (the next reload handles that). recorded
// says whether a generation was written.
func RecordUnrecorded(ctx context.Context, path string, raw []byte, opt Options) (recorded bool, err error) {
	sum := cfgtxn.SHA256Hex(raw)
	_, err = Locked(ctx, path, opt, func() (bool, error) {
		current, err := os.ReadFile(path)
		if err != nil || cfgtxn.SHA256Hex(current) != sum {
			return false, err
		}
		state, err := cfgtxn.ReadGenerationState(path)
		recorded = err != nil || !strings.EqualFold(strings.TrimPrefix(state.ConfigSHA256, "sha256:"), sum)
		return recorded, nil
	})
	return recorded && err == nil, err
}

// LockPath returns the writer lock path for a config path.
func LockPath(configPath string) string { return cfgtxn.LockPath(configPath) }

// GenerationPath returns the config.generation.json path for a config path.
func GenerationPath(configPath string) string { return cfgtxn.GenerationPath(configPath) }

// ReadGenerationState reads config.generation.json next to configPath. A
// missing file returns os.ErrNotExist (wrapped).
func ReadGenerationState(configPath string) (GenerationState, error) {
	return cfgtxn.ReadGenerationState(configPath)
}

// SHA256Hex is the hex sha256 the writer records and compares
// (Options.ExpectSHA256, Result.SHA256).
func SHA256Hex(raw []byte) string { return cfgtxn.SHA256Hex(raw) }

// WriteFileDurable replaces path with data through a temp file in the same
// directory: write, fsync, rename (MoveFileExW write-through on Windows) and
// a directory fsync. A reader sees the old or the new bytes, also after a
// crash. The enterprise bundle store writes its state with it.
func WriteFileDurable(path string, data []byte, mode os.FileMode) error {
	return cfgtxn.WriteFileDurable(path, data, mode)
}

// WriteFileDurablePublished is WriteFileDurable with publish run on the
// temp file before the rename (its final owner and access), so path never
// exists with the temp file's. A publish error leaves path as it was.
func WriteFileDurablePublished(path string, data []byte, mode os.FileMode, publish func(tmp string) error) error {
	return cfgtxn.WriteFileDurablePublished(path, data, mode, publish)
}

// SyncDir flushes dir so a file created or removed in it is durable (fsync
// on POSIX; a no-op on Windows, where NTFS journals the directory).
func SyncDir(dir string) error { return cfgtxn.SyncDir(dir) }

// MkdirDurable makes dir, whose parent exists, a folder whose entry
// survives a power loss before it returns (a write-through move on
// Windows). A folder already there is not an error.
func MkdirDurable(dir string) error { return cfgtxn.MkdirDurable(dir) }

// SyncFile flushes path, its owner and access included, after they were
// changed on a file already written.
func SyncFile(path string) error { return cfgtxn.SyncFile(path) }

// CurrentActor returns prefix + the OS user name ("cli:alice").
func CurrentActor(prefix string) string {
	name := ""
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	if name == "" {
		name = os.Getenv("USER")
	}
	if name == "" {
		name = os.Getenv("USERNAME")
	}
	if name == "" {
		name = "unknown"
	}
	return prefix + name
}

// CurrentOSActor identifies the account executing a managed bundle apply.
// The spelling fits the existing audit actor_ref field on every platform.
func CurrentOSActor() string {
	account, err := user.Current()
	if err != nil || account.Uid == "" {
		return "os:unknown"
	}
	kind := "uid"
	if runtime.GOOS == "windows" {
		kind = "sid"
	}
	name := strings.ReplaceAll(account.Username, `\`, "/")
	name = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '.' || r == '_' || r == ':' || r == '/' || r == '-' {
			return r
		}
		return '_'
	}, name)
	actor := "os:" + kind + ":" + account.Uid
	if name != "" {
		actor += ":" + name
	}
	if len(actor) > 256 {
		actor = actor[:256]
	}
	return actor
}

// BundleReason is the generation reason the enterprise lifecycle records
// for the config of a signed policy bundle:
// "policy bundle <id> version <n>[: <change summary>]".
func BundleReason(id string, version uint64, summary string) string {
	reason := fmt.Sprintf("policy bundle %s version %d", id, version)
	if summary = strings.TrimSpace(summary); summary != "" {
		reason += ": " + summary
	}
	return reason
}

// BundleChangeSummary is the change summary BundleReason put into the
// reason of state ("" when state names no bundle or no summary).
func BundleChangeSummary(state GenerationState) string {
	if state.BundleID == "" {
		return ""
	}
	prefix := BundleReason(state.BundleID, state.BundleVersion, "") + ": "
	if !strings.HasPrefix(state.Reason, prefix) {
		return ""
	}
	return strings.TrimPrefix(state.Reason, prefix)
}

// RestoreOptions is how a rollback records the config bytes it put back.
// When before, the record the change replaced, named a signed policy bundle
// for exactly those bytes, the restored config is recorded as that bundle
// again (its principal, reason and bundle fields), so
// config.generation.json, /health and config.change.applied keep naming the
// bundle that enforces after a failed apply. Otherwise fallback is used.
// fallback's ExpectSHA256 and Timeout are kept either way.
func RestoreOptions(before GenerationState, restoredSHA256 string, fallback Options) Options {
	norm := func(v string) string { return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "sha256:") }
	if before.BundleID == "" || !IsPrincipalActor(before.Actor) || !validPrincipal(before.Actor) ||
		norm(before.ConfigSHA256) == "" || norm(before.ConfigSHA256) != norm(restoredSHA256) {
		return fallback
	}
	out := fallback
	out.Actor, out.Lifecycle = before.Actor, true
	out.Reason = BundleReason(before.BundleID, before.BundleVersion, BundleChangeSummary(before))
	out.Bundle = BundleRef{ID: before.BundleID, Version: before.BundleVersion, SignerKeyID: before.SignerKeyID}
	return out
}

// IsPrincipalActor reports whether actor is a bundle principal
// (control-plane:<tenant>/<admin> or operator:<os-admin>).
func IsPrincipalActor(actor string) bool {
	return strings.HasPrefix(actor, ActorPrefixControlPlane) || strings.HasPrefix(actor, ActorPrefixOperator)
}

// validPrincipal checks the shape of a bundle principal: a non-empty
// tenant and admin for control-plane:, a non-empty name for operator:, and
// no control characters (the actor reaches audit lines).
func validPrincipal(actor string) bool {
	if len(actor) > MaxPrincipalBytes {
		return false
	}
	for _, r := range actor {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	if rest, ok := strings.CutPrefix(actor, ActorPrefixControlPlane); ok {
		tenant, admin, found := strings.Cut(rest, "/")
		return found && strings.TrimSpace(tenant) != "" && strings.TrimSpace(admin) != "" && !strings.Contains(admin, "/")
	}
	rest, _ := strings.CutPrefix(actor, ActorPrefixOperator)
	return strings.TrimSpace(rest) != ""
}

func checkActor(opt Options) error {
	if strings.TrimSpace(opt.Actor) == "" {
		return errors.New("configwrite: an actor is required")
	}
	principal := IsPrincipalActor(opt.Actor)
	if (principal || opt.Bundle != (BundleRef{}) || opt.TransactionBundle != (BundleRef{}) || opt.TransactionActor != "") && !opt.Lifecycle {
		return ErrPrincipalNotLifecycle
	}
	if (opt.TransactionBundle == (BundleRef{})) != (opt.TransactionActor == "") ||
		(opt.TransactionBundle != (BundleRef{}) && (!IsPrincipalActor(opt.TransactionActor) || !validPrincipal(opt.TransactionActor))) {
		return errors.New("configwrite: rollback transaction requires a bundle principal")
	}
	if principal && !validPrincipal(opt.Actor) {
		return fmt.Errorf("configwrite: actor %q is not control-plane:<tenant>/<admin> or operator:<os-admin>", opt.Actor)
	}
	if opt.Lifecycle && !principal && opt.Actor != ActorLifecycle {
		return fmt.Errorf("configwrite: the lifecycle writes as %q or a bundle principal, not %q", ActorLifecycle, opt.Actor)
	}
	return nil
}

// installsAsGiven reports whether opt installs what it was given without
// the asset check of the editing writers: a migration, the lifecycle, or a
// bundle principal the lifecycle writes for (the bundle was verified first).
func installsAsGiven(opt Options) bool {
	return opt.Actor == ActorLifecycle || opt.Actor == ActorMigration || (opt.Lifecycle && IsPrincipalActor(opt.Actor))
}

// managedRefuses reports whether the managed gate refuses opt for the
// current bytes: a standalone managed document (or environment) and an
// actor other than the lifecycle, a migration or a lifecycle principal.
func managedRefuses(current []byte, opt Options) bool {
	if installsAsGiven(opt) {
		return false
	}
	return config.StandaloneManagedSource(current)
}

// ErrUnprovenBundleBinding is returned when a bundle would be bound to
// config bytes already in place while config.generation.json is there but
// cannot be read: the record is the only proof of what installed those
// bytes, and recording the bundle would replace it.
var ErrUnprovenBundleBinding = errors.New("configwrite: cannot bind a bundle to an unreadable generation record")

// RefuseUnprovenBundleBinding returns ErrUnprovenBundleBinding (wrapped,
// with the next step) when opt binds a bundle and something is at the
// generation record's path next to configPath that is not a readable regular
// record: a corrupt or unreadable file, a directory, or a link or other
// reparse point, dangling or not. Only a path that is not there at all is no
// evidence to lose; the path is inspected without following links, since a
// read through a dangling link reports it missing and recording the bundle
// would then replace the link. Callers that bind installed bytes outside
// this package (the Windows lifecycle's config step) check it before they
// change anything.
func RefuseUnprovenBundleBinding(configPath string, opt Options) error {
	return refuseUnprovenBundleBinding(configPath, opt)
}

func refuseUnprovenBundleBinding(configPath string, opt Options) error {
	if opt.Bundle.ID == "" {
		return nil
	}
	path := cfgtxn.GenerationPath(configPath)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file (%s)", path, info.Mode().Type())
	}
	if err == nil {
		// Read after the check: a record that vanishes in between is not
		// proven absent either.
		_, err = cfgtxn.ReadGenerationState(configPath)
	}
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w; it was left as it was. Run `enterprise bundle status --json` and restore the protected generation record before retrying", ErrUnprovenBundleBinding, err)
}

type mutateFunc func(current []byte) (candidate []byte, changed []string, err error)

func transact(ctx context.Context, path string, opt Options, mutate mutateFunc) (Result, error) {
	if err := checkActor(opt); err != nil {
		return Result{}, err
	}
	if strings.TrimSpace(path) == "" {
		path = config.ConfigPath()
	}
	// Refuse a managed host before the lock opens: taking it creates the
	// lock file and, on a read-only or admin-owned directory, would fail
	// with a permission error that hides the managed refusal. The check is
	// repeated under the lock below.
	if unlocked, readErr := os.ReadFile(path); readErr == nil || os.IsNotExist(readErr) {
		if managedRefuses(unlocked, opt) {
			return Result{}, ErrManaged
		}
	}
	txn, err := cfgtxn.Begin(ctx, path, opt.Timeout)
	if err != nil {
		return Result{}, err
	}
	defer txn.Close()

	current, mode, exists, err := txn.Read()
	if err != nil {
		return Result{}, err
	}
	sum := cfgtxn.SHA256Hex(current)
	if opt.ExpectSHA256 != "" && !strings.EqualFold(opt.ExpectSHA256, sum) {
		return Result{}, ErrConflict
	}
	if managedRefuses(current, opt) {
		return Result{}, ErrManaged
	}
	candidate, changed, err := mutate(current)
	if err != nil {
		return Result{}, err
	}
	if exists && bytes.Equal(candidate, current) {
		if err := refuseUnprovenBundleBinding(txn.Path(), opt); err != nil {
			return Result{}, err
		}
		state, stateErr := cfgtxn.ReadGenerationState(txn.Path())
		// A first bundle (or another bundle with equal config bytes) still
		// changes the policy's provenance and digest scope. The lifecycle
		// must also clear that identity when undoing to the equal-byte base.
		// Other writers retain the ordinary unchanged-document behavior.
		bundleTransition := (opt.Lifecycle || opt.Actor == ActorLifecycle) &&
			(opt.Bundle.ID != "" || state.BundleID != "") &&
			(stateErr != nil || state.ConfigSHA256 != sum || state.BundleID != opt.Bundle.ID ||
				state.BundleVersion != opt.Bundle.Version || state.SignerKeyID != opt.Bundle.SignerKeyID ||
				(opt.Bundle.Dir != "" && state.BundleDir != opt.Bundle.Dir))
		if !bundleTransition {
			return Result{Generation: state.Generation, SHA256: sum}, nil
		}
	}
	if err := config.ValidateCandidate(txn.Path(), candidate); err != nil {
		return Result{}, fmt.Errorf("configwrite: the change does not validate: %w", err)
	}
	// An editing writer also proves the rule packs and rule IDs load, so a
	// bad reference is refused here instead of failing every later reload.
	// Migrations and the lifecycle install what they were given.
	if !installsAsGiven(opt) {
		if err := config.ValidateCandidateAssets(txn.Path(), candidate); err != nil {
			return Result{}, fmt.Errorf("configwrite: the change does not validate: %w", err)
		}
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	state, err := txn.Commit(current, candidate, exists, mode, opt.writer())
	if err != nil {
		return Result{}, err
	}
	return Result{
		Generation:      state.Generation,
		SHA256:          state.ConfigSHA256,
		Changed:         changed,
		RestartRequired: RestartRequired(changed),
	}, nil
}

// restartKeys are the keys a running gateway applies only after a restart:
// the process-level keys of spec section 4, plus what its reload still
// treats as restart-required (internal/gateway diffConfigs and
// guardrailNeedsRestart): claw and agent (paths and identity captured at
// start), the vLLM Semantic Router process settings of routing (the rest of
// routing is per-generation policy), plugin_dir (the connector plugins
// discovered at start), the guardrail listener and enablement, and the hook
// self-heal settings. The connector set (guardrail.connectors.<c>.enabled)
// applies in-process.
// "*" matches one segment. Everything else is hot; a
// running gateway keeps a restart-required value at its running value and
// applies the rest of the change, except for the storage paths and
// deployment_mode, which fail the reload until a restart.
var restartKeys = []string{
	"data_dir",
	"observability.local.path",
	"observability.local.judge_bodies_path",
	"gateway",
	"guardrail.host", "guardrail.port", "guardrail.enabled", "guardrail.connector",
	"guardrail.scanner_mode", "guardrail.retain_judge_bodies",
	"guardrail.hook_self_heal", "guardrail.hook_self_heal_debounce_ms",
	"guardrail.protected_files",
	// routing: the vLLM Semantic Router settings, plus the keys its container
	// was started with under classifier vllm_sr. The writer cannot see the
	// classifier of the running gateway, so it predicts conservatively; the
	// gateway reloads the last five hot with an in-process classifier.
	"claw", "agent", "routing.port", "routing.version", "routing.remote", "routing.algorithm",
	"routing.enabled", "routing.classifier", "routing.models", "routing.signals", "routing.decisions", "plugin_dir",
	"deployment_mode", "enterprise.profile", "enterprise.network", "enterprise.openshell", "enterprise.sandbox", "sandbox.backend", "sandbox.box", "enterprise.cowork_vm_sensor",
	"environment", "tenant_id", "workspace_id", "discovery_source",
	// Fleet keys that require a restart (MQTT connections, signing keys,
	// registration and verdict cache initialized at startup).
	// Hot-reloadable Fleet keys: allow_key_over_http, trust_proxy_headers.
	"fleet.mqtt_broker_url", "fleet.mqtt_require_tls",
	"fleet.ota_key_env", "fleet.emergency_key_env", "fleet.device_key_env",
	"fleet.mqtt_user_env", "fleet.mqtt_pass_env",
	"fleet.auto_register", "fleet.verdict_cache_size",
	"fleet.enabled",
}

// ManagedRestartRequired is RestartRequired for a managed standalone host. It
// also counts the enterprise block outside enterprise.inspection and
// enterprise.owner_selection: the
// gateway reads enrollment and the hook-socket authorizer built from it once,
// at start, and its reload refuses such a change. A connector enabled flip
// also goes through the lifecycle transaction there: the enterprise hook
// guardian, not the gateway, installs and removes the hooks.
func ManagedRestartRequired(changed []string) []string {
	out := RestartRequired(changed)
	for _, path := range changed {
		if restartKeyMatches(restartSegments(path), []string{"guardrail", "connectors", "*", "enabled"}) && !slices.Contains(out, path) {
			out = append(out, path)
			continue
		}
		if path != "enterprise" && !strings.HasPrefix(path, "enterprise.") {
			continue
		}
		if path == "enterprise.inspection" || strings.HasPrefix(path, "enterprise.inspection.") {
			continue
		}
		// enterprise.owner_selection is read by the lifecycle alone (the
		// machine owner's overlay is merged into config.yaml at apply), so
		// the gateway takes it hot; the overlay's own keys are classified
		// one by one.
		if path == "enterprise.owner_selection" || strings.HasPrefix(path, "enterprise.owner_selection.") {
			continue
		}
		if !slices.Contains(out, path) {
			out = append(out, path)
		}
	}
	return out
}

// ManagedConfigRestartRequired classifies a managed config change for the
// gateway on every platform. Callers may have additional platform-specific
// work (such as refreshing hook targets), but use this classification for
// the gateway's reload decision. A setting one config omits and the other
// spells out at the value the device resolves the omission to (defaults)
// is no change. Bundle verify's restart_prediction and the apply both
// classify with it, so they agree (F03).
func ManagedConfigRestartRequired(before, after []byte, defaults ManagedDefaults) ([]string, error) {
	// The loader folds key case; the classification reads both documents
	// the same way (foldConfigKeys), so a key it loads as start-only is
	// classified start-only however it is spelled.
	before, after = foldConfigKeys(before, "before"), foldConfigKeys(after, "after")
	changed, err := ChangedPaths(before, after)
	if err != nil {
		return nil, err
	}
	restart := ManagedRestartRequired(defaults.dropUnchanged(before, after, changed))
	if defaults.GOOS != "linux" && defaults.GOOS != "darwin" {
		return restart, nil
	}
	var installed, candidate any
	if yaml.Unmarshal(before, &installed) != nil || yaml.Unmarshal(after, &candidate) != nil {
		// A malformed installed document is replaced wholesale. Keep its
		// conservative restart prediction until the lifecycle validates it.
		return restart, nil
	}
	// Unix publishes vendor machine policy in the same lifecycle transaction,
	// and the running gateway follows the updated runtime descriptor. Windows
	// keeps these paths so its hot path refreshes the guardian targets.
	out := restart[:0]
	for _, path := range restart {
		if !managedConnectorSetPath(path) {
			out = append(out, path)
		}
	}
	out = append(out, PrimaryConnectorChange(before, after)...)
	return out, nil
}

// PrimaryConnectorChange reports a start-only change to the gateway's
// primary connector. When guardrail.connector is omitted, the first key in
// guardrail.connectors supplies it. A connector set can therefore be hot
// applied only while that primary stays the same.
func PrimaryConnectorChange(before, after []byte) []string {
	b, errB := primaryConnector(before)
	a, errA := primaryConnector(after)
	if errB == nil && errA == nil && a == b {
		return nil
	}
	return []string{"guardrail.connector"}
}

func primaryConnector(raw []byte) (string, error) {
	var doc struct {
		Guardrail struct {
			Connector  string               `yaml:"connector"`
			Connectors map[string]yaml.Node `yaml:"connectors"`
		} `yaml:"guardrail"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return "", err
	}
	if primary := strings.ToLower(strings.TrimSpace(doc.Guardrail.Connector)); primary != "" {
		return primary, nil
	}
	keys := make([]string, 0, len(doc.Guardrail.Connectors))
	for key := range doc.Guardrail.Connectors {
		keys = append(keys, strings.ToLower(strings.TrimSpace(key)))
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return "", nil
	}
	return keys[0], nil
}

// managedConnectorSetPath names membership or enabled changes only. Other
// per-connector settings keep their own restart classification.
func managedConnectorSetPath(path string) bool {
	segments := restartSegments(path)
	return len(segments) >= 2 && segments[0] == "guardrail" && segments[1] == "connectors" &&
		(len(segments) == 2 || len(segments) == 3 || (len(segments) == 4 && segments[3] == "enabled"))
}

// RestartRequired returns the paths in changed that need a gateway restart.
func RestartRequired(changed []string) []string {
	var out []string
	for _, path := range changed {
		segs := restartSegments(path)
		if hotGatewayPath(segs) {
			continue
		}
		for _, key := range restartKeys {
			if restartKeyMatches(segs, strings.Split(key, ".")) {
				out = append(out, path)
				break
			}
		}
	}
	return out
}

// hotGatewayPath reports the gateway keys a reload applies in place: the
// install watcher settings and every config_reload key but its mode.
func hotGatewayPath(segs []string) bool {
	if len(segs) >= 3 && segs[0] == "gateway" && segs[1] == "config_reload" {
		return segs[2] != "mode"
	}
	return len(segs) >= 2 && segs[0] == "gateway" && segs[1] == "watcher"
}

// restartKeyMatches reports whether a change at path touches key: path is
// key, under it, or an ancestor of it.
func restartKeyMatches(path, key []string) bool {
	n := len(path)
	if len(key) < n {
		n = len(key)
	}
	for i := 0; i < n; i++ {
		if key[i] != "*" && key[i] != path[i] {
			return false
		}
	}
	return true
}

// restartSegments splits a change path into its key segments, dropping list
// indexes and quoting (a.b[0]["c.d"] is a, b, c.d), in lower case: the
// config loader folds key case, so Gateway.Port is gateway.port to it and
// must be classified as that.
func restartSegments(path string) []string {
	parts, err := parsePath(path)
	if err != nil {
		return strings.Split(strings.ToLower(path), ".")
	}
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if !part.isIdx {
			out = append(out, strings.ToLower(part.key))
		}
	}
	return out
}

// foldConfigKeys returns raw with every mapping key in lower case, as the
// config loader reads it. Keys inside lists stay as written: a list compares
// as a whole, so any change in one is still a change. Two keys that fold to
// one name hold a value marked with side, which differs from the other
// document's, so that path is always a change. raw comes back unchanged
// when no key needs folding or it does not parse.
func foldConfigKeys(raw []byte, side string) []byte {
	var document any
	if len(bytes.TrimSpace(raw)) == 0 || yaml.Unmarshal(raw, &document) != nil {
		return raw
	}
	folded, changed := foldMappingKeys(document, side)
	if !changed {
		return raw
	}
	out, err := yaml.Marshal(folded)
	if err != nil {
		return raw
	}
	return out
}

func foldMappingKeys(value any, side string) (any, bool) {
	mapping, ok := value.(map[string]any)
	if !ok {
		return value, false
	}
	out := make(map[string]any, len(mapping))
	changed := false
	for key, child := range mapping {
		lower := strings.ToLower(key)
		foldedChild, childChanged := foldMappingKeys(child, side)
		changed = changed || childChanged || lower != key
		if _, taken := out[lower]; taken {
			out[lower] = "configwrite: keys that differ only in case (" + side + ")"
			changed = true
			continue
		}
		out[lower] = foldedChild
	}
	return out, changed
}

// pathPart is one segment of a change path: a mapping key or a list index.
type pathPart struct {
	key   string
	index int
	isIdx bool
}

// parsePath splits a change path (a.b[0]["c.d"]) into its segments.
func parsePath(path string) ([]pathPart, error) {
	var parts []pathPart
	i := 0
	expectKey := true
	for i < len(path) {
		switch path[i] {
		case '.':
			if expectKey {
				return nil, fmt.Errorf("configwrite: empty segment in path %q", path)
			}
			expectKey = true
			i++
		case '[':
			end := strings.IndexByte(path[i:], ']')
			if end < 0 {
				return nil, fmt.Errorf("configwrite: unclosed [ in path %q", path)
			}
			inner := path[i+1 : i+end]
			if strings.HasPrefix(inner, `"`) && strings.HasSuffix(inner, `"`) && len(inner) >= 2 {
				// A quoted key may itself contain ']'; find the closing quote.
				close := strings.Index(path[i+2:], `"]`)
				if close < 0 {
					return nil, fmt.Errorf("configwrite: unclosed quoted key in path %q", path)
				}
				parts = append(parts, pathPart{key: path[i+2 : i+2+close]})
				i = i + 2 + close + 2
			} else {
				var n int
				if _, err := fmt.Sscanf(inner, "%d", &n); err != nil || n < 0 || fmt.Sprint(n) != inner {
					return nil, fmt.Errorf("configwrite: bad list index [%s] in path %q", inner, path)
				}
				parts = append(parts, pathPart{index: n, isIdx: true})
				i += end + 1
			}
			expectKey = false
		default:
			if !expectKey {
				return nil, fmt.Errorf("configwrite: missing . before %q in path %q", path[i:], path)
			}
			end := strings.IndexAny(path[i:], ".[")
			if end < 0 {
				end = len(path) - i
			}
			parts = append(parts, pathPart{key: path[i : i+end]})
			i += end
			expectKey = false
		}
	}
	if len(parts) == 0 || expectKey {
		return nil, fmt.Errorf("configwrite: empty path %q", path)
	}
	if parts[0].isIdx {
		return nil, fmt.Errorf("configwrite: path %q must start with a key", path)
	}
	return parts, nil
}

// ErrMultipleDocuments refuses a config.yaml that holds more than one YAML
// document. DefenseClaw reads only the first, and a patch re-encodes only
// that one, so writing would silently delete the rest (GAP-1400).
var ErrMultipleDocuments = errors.New("configwrite: config.yaml holds more than one YAML document (a --- line " +
	"starts another); DefenseClaw reads only the first and does not rewrite the file. Merge the documents into one " +
	"or remove the later one, then try again")

// ErrInvalidDocument marks a config.yaml the writer cannot edit as it is: a
// second YAML document (ErrMultipleDocuments), a YAML syntax error or a root
// that is not a mapping. The operator fixes the file, not the request, so the
// REST API answers 409 for it, not 500 (GAP-1421).
var ErrInvalidDocument = errors.New("configwrite: config.yaml cannot be edited as it is")

// invalidDocument keeps the cause's text and matches both the cause and
// ErrInvalidDocument with errors.Is.
type invalidDocument struct{ cause error }

func (e invalidDocument) Error() string   { return e.cause.Error() }
func (e invalidDocument) Unwrap() []error { return []error{ErrInvalidDocument, e.cause} }

func parseDocument(current []byte) (*yaml.Node, error) {
	var doc yaml.Node
	if len(bytes.TrimSpace(current)) > 0 {
		if err := yaml.Unmarshal(current, &doc); err != nil {
			return nil, invalidDocument{fmt.Errorf("configwrite: parse config.yaml: %w", err)}
		}
		if err := singleDocument(current); err != nil {
			return nil, invalidDocument{err}
		}
	}
	if doc.Kind == 0 {
		doc.Kind = yaml.DocumentNode
	}
	if len(doc.Content) == 0 {
		doc.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	if doc.Content[0].Kind != yaml.MappingNode {
		return nil, invalidDocument{errors.New("configwrite: config.yaml root must be a mapping")}
	}
	return &doc, nil
}

// singleDocument fails with ErrMultipleDocuments when a document with content
// follows the first. An empty one (a trailing --- or ...) holds nothing to
// lose.
func singleDocument(current []byte) error {
	dec := yaml.NewDecoder(bytes.NewReader(current))
	for first := true; ; first = false {
		var next yaml.Node
		err := dec.Decode(&next)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("configwrite: parse config.yaml: %w", err)
		}
		empty := len(next.Content) == 0 || (len(next.Content) == 1 && next.Content[0].Tag == "!!null" && len(next.Content[0].Content) == 0)
		if !first && !empty {
			return ErrMultipleDocuments
		}
	}
}

// sandboxChangePath spells a sandbox key path the way a document of the
// given config_version holds it. Writers name config_version 10 paths
// (sandbox.*); a config_version 9 document keeps them under openshell:,
// so they are translated (config.SandboxKeyV9), and a path it has no place
// for is refused with the migrate hint. A config_version 10 document
// refuses an old openshell path with its new name.
func sandboxChangePath(version int, change *Change) error {
	if version >= config.ConfigVersionV10 {
		if p, ok := config.SandboxKeyV10(change.Path); ok && p != change.Path {
			return fmt.Errorf("configwrite: %s was renamed %s in config_version 10", change.Path, p)
		} else if !ok {
			return fmt.Errorf("configwrite: %s was split into %s and %s in config_version 10",
				change.Path, config.SandboxKey, config.SandboxOpenShellKey)
		}
		return nil
	}
	p, ok := config.SandboxKeyV9(change.Path)
	if !ok {
		return fmt.Errorf("configwrite: %s needs config_version %d; run `defenseclaw config migrate` first",
			change.Path, config.ConfigVersionV10)
	}
	change.Path = p
	return nil
}

func encodeDocument(doc *yaml.Node) ([]byte, error) {
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		_ = enc.Close()
		return nil, fmt.Errorf("configwrite: encode config.yaml: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("configwrite: encode config.yaml: %w", err)
	}
	return out.Bytes(), nil
}

func patchDocument(current []byte, changes []Change) ([]byte, []string, error) {
	doc, err := parseDocument(current)
	if err != nil {
		return nil, nil, err
	}
	var changed []string
	version := config.DocumentConfigVersion(doc.Content[0])
	for _, change := range changes {
		if err := sandboxChangePath(version, &change); err != nil {
			return nil, nil, err
		}
		parts, err := parsePath(change.Path)
		if err != nil {
			return nil, nil, err
		}
		before := lookup(doc.Content[0], parts)
		if change.Unset {
			if before == nil {
				continue
			}
			if err := unsetPath(doc.Content[0], parts); err != nil {
				return nil, nil, fmt.Errorf("configwrite: unset %s: %w", change.Path, err)
			}
			changed = append(changed, change.Path)
			continue
		}
		value, err := valueNode(change.Value)
		if err != nil {
			return nil, nil, fmt.Errorf("configwrite: value for %s: %w", change.Path, err)
		}
		if before != nil && sameValue(before, value) {
			continue
		}
		if err := setPath(doc.Content[0], parts, value); err != nil {
			return nil, nil, fmt.Errorf("configwrite: set %s: %w", change.Path, err)
		}
		changed = append(changed, change.Path)
	}
	if len(changed) == 0 {
		return current, nil, nil
	}
	out, err := encodeDocument(doc)
	if err != nil {
		return nil, nil, err
	}
	return out, changed, nil
}

func valueNode(value any) (*yaml.Node, error) {
	if node, ok := value.(*yaml.Node); ok {
		return node, nil
	}
	var node yaml.Node
	if err := node.Encode(value); err != nil {
		return nil, err
	}
	return &node, nil
}

func sameValue(a, b *yaml.Node) bool {
	var left, right any
	if a.Decode(&left) != nil || b.Decode(&right) != nil {
		return false
	}
	return reflect.DeepEqual(left, right)
}

func mapLookup(m *yaml.Node, key string) (int, *yaml.Node) {
	if m == nil || m.Kind != yaml.MappingNode {
		return -1, nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return i, m.Content[i+1]
		}
	}
	return -1, nil
}

func lookup(root *yaml.Node, parts []pathPart) *yaml.Node {
	cur := root
	for _, part := range parts {
		if cur == nil {
			return nil
		}
		if part.isIdx {
			if cur.Kind != yaml.SequenceNode || part.index >= len(cur.Content) {
				return nil
			}
			cur = cur.Content[part.index]
			continue
		}
		_, cur = mapLookup(cur, part.key)
	}
	return cur
}

func setPath(root *yaml.Node, parts []pathPart, value *yaml.Node) error {
	cur := root
	for i, part := range parts {
		last := i == len(parts)-1
		var next *yaml.Node
		if part.isIdx {
			if cur.Kind != yaml.SequenceNode {
				return fmt.Errorf("segment %d is not a list", i)
			}
			switch {
			case part.index < len(cur.Content):
				next = cur.Content[part.index]
				if last {
					keepComments(value, next)
					cur.Content[part.index] = value
					return nil
				}
			case part.index == len(cur.Content):
				next = newContainer(parts, i+1, value, last)
				cur.Content = append(cur.Content, next)
				if last {
					return nil
				}
			default:
				return fmt.Errorf("list index %d is past the end (%d items)", part.index, len(cur.Content))
			}
		} else {
			if cur.Kind != yaml.MappingNode {
				return fmt.Errorf("segment %q is not a mapping", part.key)
			}
			idx, existing := mapLookup(cur, part.key)
			if existing != nil {
				if last {
					keepComments(value, existing)
					cur.Content[idx+1] = value
					return nil
				}
				if existing.Kind == yaml.ScalarNode && existing.Tag == "!!null" {
					*existing = *newContainer(parts, i+1, value, false)
				}
				next = existing
			} else {
				next = newContainer(parts, i+1, value, last)
				cur.Content = append(cur.Content,
					&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: part.key}, next)
				if last {
					return nil
				}
			}
		}
		cur = next
	}
	return nil
}

// newContainer returns value for the last segment, else an empty mapping or
// list matching the next segment.
func newContainer(parts []pathPart, nextIndex int, value *yaml.Node, last bool) *yaml.Node {
	if last {
		return value
	}
	if parts[nextIndex].isIdx {
		return &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	}
	return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
}

func keepComments(dst, src *yaml.Node) {
	keepNodeComments(dst, src)
	if dst.Kind == yaml.SequenceNode && src.Kind == yaml.SequenceNode {
		keepRetainedListComments(dst, src)
	}
}

func keepNodeComments(dst, src *yaml.Node) {
	if dst.HeadComment == "" {
		dst.HeadComment = src.HeadComment
	}
	if dst.LineComment == "" {
		dst.LineComment = src.LineComment
	}
	if dst.FootComment == "" {
		dst.FootComment = src.FootComment
	}
}

// Match retained items by value, not index: list edits can insert, remove, or
// reorder items, and comments must follow the item they describe.
func keepRetainedListComments(dst, src *yaml.Node) {
	used := make([]bool, len(src.Content))
	for _, item := range dst.Content {
		for i, old := range src.Content {
			if used[i] || !sameValue(item, old) {
				continue
			}
			keepItemComments(item, old)
			used[i] = true
			break
		}
	}
}

func keepItemComments(dst, src *yaml.Node) {
	keepNodeComments(dst, src)
	switch {
	case dst.Kind == yaml.MappingNode && src.Kind == yaml.MappingNode:
		for i := 0; i+1 < len(dst.Content); i += 2 {
			j, oldValue := mapLookup(src, dst.Content[i].Value)
			if oldValue == nil {
				continue
			}
			keepNodeComments(dst.Content[i], src.Content[j])
			keepItemComments(dst.Content[i+1], oldValue)
		}
	case dst.Kind == yaml.SequenceNode && src.Kind == yaml.SequenceNode:
		keepRetainedListComments(dst, src)
	}
}

func unsetPath(root *yaml.Node, parts []pathPart) error {
	parent := lookup(root, parts[:len(parts)-1])
	if len(parts) == 1 {
		parent = root
	}
	if parent == nil {
		return nil
	}
	last := parts[len(parts)-1]
	if last.isIdx {
		if parent.Kind != yaml.SequenceNode || last.index >= len(parent.Content) {
			return nil
		}
		parent.Content = append(parent.Content[:last.index], parent.Content[last.index+1:]...)
		return nil
	}
	idx, _ := mapLookup(parent, last.key)
	if idx < 0 {
		return nil
	}
	parent.Content = append(parent.Content[:idx], parent.Content[idx+2:]...)
	return nil
}

// ChangedPaths lists the leaf paths whose values differ between two config
// documents (what Result.Changed carries), for a caller that installs the
// document itself and still needs to know what it changed.
func ChangedPaths(before, after []byte) ([]string, error) { return diffDocuments(before, after) }

// diffDocuments lists the leaf paths whose values differ between two
// documents. Lists compare as a whole.
func diffDocuments(before, after []byte) ([]string, error) {
	var left, right any
	if len(bytes.TrimSpace(before)) > 0 {
		if err := yaml.Unmarshal(before, &left); err != nil {
			// An unparseable current file is replaced wholesale.
			left = nil
		}
	}
	if err := yaml.Unmarshal(after, &right); err != nil {
		return nil, fmt.Errorf("configwrite: parse the new document: %w", err)
	}
	var out []string
	diffValues("", left, right, &out)
	sort.Strings(out)
	return out, nil
}

func diffValues(prefix string, left, right any, out *[]string) {
	lm, lok := left.(map[string]any)
	rm, rok := right.(map[string]any)
	// A block added or removed whole (a first enterprise.enrollment, for
	// example) is compared with an empty one, so its leaves are named and
	// a caller that classifies by key sees enterprise.enrollment.exclude_users
	// and not the block (GAP-0887). An empty block has no leaf to name: it
	// stays a change of the block itself (guardrail.connectors.cursor: {}).
	if (lok && len(lm) > 0 && right == nil) || (rok && len(rm) > 0 && left == nil) {
		lok, rok = true, true
	}
	if lok && rok {
		keys := map[string]struct{}{}
		for k := range lm {
			keys[k] = struct{}{}
		}
		for k := range rm {
			keys[k] = struct{}{}
		}
		for k := range keys {
			child := k
			if prefix != "" {
				child = prefix + "." + k
			}
			diffValues(child, lm[k], rm[k], out)
		}
		return
	}
	if !reflect.DeepEqual(left, right) {
		if prefix == "" {
			prefix = "$"
		}
		*out = append(*out, prefix)
	}
}
