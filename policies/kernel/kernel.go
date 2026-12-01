// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

// Package kernel embeds DefenseClaw's fixed kernel control set for Tetragon
// and computes its kernel_policy digest.
//
// The set ships inside the binary and is the only thing that can ever become
// a kernel deny: there are no per-host or per-user control paths. Besides the
// built-in controls it carries opt-in controls (Preview), off unless
// enterprise.kernel.controls names them (Selection, DigestOf). It is kept
// out of policyassets.Files, so it is never seeded into a per-user policy
// directory and never installed as a vendor policy file.
//
// The digest is what an administrator approves. It covers the embedded files
// and the Tetragon schema they are rendered for, and nothing that varies per
// host (uids, pids, paths of homes), so every host running the same build
// reports the same value and the value read in observe mode is the one that
// goes into enterprise.tetragon.enforce_ack. The sensor helper, the gateway's
// effective-digest component and the enterprise lifecycle all call Digest.
package kernel

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

//go:embed linux/*.yaml
var files embed.FS

// optinFiles are the opt-in controls (Preview). They are a separate tree so
// the default digest input stays exactly the files above.
//
//go:embed optin/linux/*.yaml
var optinFiles embed.FS

const (
	// ControlSSHPrivateKeyRead denies agent descendants opens of the user's
	// SSH private keys.
	ControlSSHPrivateKeyRead = "kernel.ssh_private_key_read"
	// ControlPersistenceWrite denies agent descendants write opens of the
	// user's shell startup files and user autostart units.
	ControlPersistenceWrite = "kernel.persistence_write"
	// ControlSSHAuthorizedKeysWrite denies agent descendants write opens of
	// the user's SSH authorized keys files, new hard links to them and
	// renames onto or away from them or of the .ssh directory.
	ControlSSHAuthorizedKeysWrite = "kernel.ssh_authorized_keys_write"

	// Schema names the lowest Tetragon release the policies are rendered
	// for. It is part of the digest: rendering for another schema is a
	// different control set.
	Schema = "tetragon-1.7"

	// digestVersion versions the digest's own input format.
	digestVersion = 1

	// AckHexLength is the number of hex characters of the kernel_policy
	// digest an administrator puts in enforce_ack.
	AckHexLength = 12

	// AccessOpen matches any open; AccessWrite only opens for writing.
	AccessOpen  = "open"
	AccessWrite = "write"

	// SubjectDescendants: the processes an agent starts and their children,
	// never the agent process itself. Every opt-in control has it.
	SubjectDescendants = "descendants"

	// FamilyCredentialFileRead names every kernel.credential_file_read.*
	// opt-in control at once in enterprise.kernel.controls.
	FamilyCredentialFileRead = "kernel.credential_file_read"
	// ControlAgentHookConfigWrite denies agent descendants writes of the
	// agents' hook registration and settings files.
	ControlAgentHookConfigWrite = "kernel.agent_hook_config_write"

	// optinDigestVersion versions the digest input of a selection with
	// opt-in controls (the default selection keeps digestVersion).
	optinDigestVersion = 2
)

var ackPattern = regexp.MustCompile(`^sha256:[0-9a-f]{12}$`)

// Control is one enforce-capable kernel control.
type Control struct {
	ID     string `yaml:"id"`
	RuleID string `yaml:"rule_id"`
	Access string `yaml:"access"`
	// Files are home-relative exact names; Dirs are home-relative
	// directories with a trailing slash.
	Files []string `yaml:"files"`
	Dirs  []string `yaml:"dirs"`
	// ExemptBinaries are absolute paths, resolved on the host before use,
	// whose own opens never match the control.
	ExemptBinaries []string `yaml:"exempt_binaries"`
	// Links also denies a new hard link to Files or at their names
	// (path_link) and a rename onto or away from them (path_rename).
	Links bool `yaml:"links"`
	// RenameDirs are home-relative directories (trailing slash) that may
	// not be renamed away or replaced by a rename (path_rename). Only a
	// control with Links names them.
	RenameDirs []string `yaml:"rename_dirs"`
	// Subject is SubjectDescendants for an opt-in control, empty for the
	// built-in ones (which anchor on the agent and its descendants).
	Subject string `yaml:"subject"`
	// Postfixes match the end of any opened path ("/.claude/settings.json"
	// in any folder). Only opt-in controls name them.
	Postfixes []string `yaml:"postfixes"`
}

// ObserveGroup is one path group of the observe policy.
type ObserveGroup struct {
	Name string `yaml:"name"`
	// Scope is "home" (paths relative to each enrolled home) or "system"
	// (absolute paths).
	Scope  string   `yaml:"scope"`
	Access string   `yaml:"access"`
	Files  []string `yaml:"files"`
	Dirs   []string `yaml:"dirs"`
	// FromControl takes Files and Dirs from the named control.
	FromControl string `yaml:"from_control"`
}

// Observe is the post-only file policy.
type Observe struct {
	Version   int            `yaml:"version"`
	RateLimit string         `yaml:"rate_limit"`
	Groups    []ObserveGroup `yaml:"groups"`
}

// Connect is the post-only tcp_connect policy.
type Connect struct {
	Version             int      `yaml:"version"`
	RateLimit           string   `yaml:"rate_limit"`
	ExcludeDestinations []string `yaml:"exclude_destinations"`
}

// Set is the whole embedded control set.
type Set struct {
	Controls []Control
	Observe  Observe
	Connect  Connect
	// OptIn are the opt-in controls, rendered only when selected.
	OptIn []Control
}

// OptInControl returns the opt-in control with id.
func (s Set) OptInControl(id string) (Control, bool) {
	for _, control := range s.OptIn {
		if control.ID == id {
			return control, true
		}
	}
	return Control{}, false
}

type controlsFile struct {
	Version  int       `yaml:"version"`
	Controls []Control `yaml:"controls"`
}

// Control returns the control with id.
func (s Set) Control(id string) (Control, bool) {
	for _, control := range s.Controls {
		if control.ID == id {
			return control, true
		}
	}
	return Control{}, false
}

type embeddedFile struct {
	name string
	data []byte
}

var (
	loadOnce sync.Once
	loaded   Set
	loadErr  error
	sums     digests
)

type digests struct {
	controls string // hex sha256 of the embedded files
	full     string // hex sha256 of the canonical digest input
	optin    string // hex sha256 of the opt-in files
}

// embeddedFiles returns the embedded files in name order.
func embeddedFiles() ([]embeddedFile, error) {
	var out []embeddedFile
	err := fs.WalkDir(files, "linux", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || path.Ext(name) != ".yaml" {
			return err
		}
		data, err := files.ReadFile(name)
		if err != nil {
			return err
		}
		out = append(out, embeddedFile{name: name, data: data})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out, err
}

// Load parses and validates the embedded set once.
func Load() (Set, error) {
	loadOnce.Do(func() { loaded, sums, loadErr = load() })
	return loaded, loadErr
}

// MustLoad is Load for callers that run after the package's own tests have
// proven the embedded set valid.
func MustLoad() Set {
	set, err := Load()
	if err != nil {
		panic(err)
	}
	return set
}

func load() (Set, digests, error) {
	embedded, err := embeddedFiles()
	if err != nil {
		return Set{}, digests{}, err
	}
	byName := map[string][]byte{}
	hash := sha256.New()
	for _, file := range embedded {
		byName[path.Base(file.name)] = file.data
		// Length-prefixed, so no two different sets hash the same.
		fmt.Fprintf(hash, "%s\x00%d\x00", file.name, len(file.data))
		hash.Write(file.data)
	}
	var set Set
	var controls controlsFile
	if err := strictYAML(byName["controls.yaml"], &controls); err != nil {
		return Set{}, digests{}, fmt.Errorf("kernel controls: controls.yaml: %w", err)
	}
	set.Controls = controls.Controls
	if err := strictYAML(byName["observe.yaml"], &set.Observe); err != nil {
		return Set{}, digests{}, fmt.Errorf("kernel controls: observe.yaml: %w", err)
	}
	if err := strictYAML(byName["connect.yaml"], &set.Connect); err != nil {
		return Set{}, digests{}, fmt.Errorf("kernel controls: connect.yaml: %w", err)
	}
	if controls.Version != 1 || set.Observe.Version != 1 || set.Connect.Version != 1 {
		return Set{}, digests{}, fmt.Errorf("kernel controls: unsupported file version")
	}
	if err := validate(set); err != nil {
		return Set{}, digests{}, err
	}
	controlsSum := hex.EncodeToString(hash.Sum(nil))
	canonical, err := json.Marshal(map[string]any{
		"v":        digestVersion,
		"controls": controlsSum,
		"schema":   Schema,
	})
	if err != nil {
		return Set{}, digests{}, err
	}
	full := sha256.Sum256(canonical)
	optin, optinSum, err := loadOptIn()
	if err != nil {
		return Set{}, digests{}, err
	}
	set.OptIn = optin
	return set, digests{controls: controlsSum, full: hex.EncodeToString(full[:]), optin: optinSum}, nil
}

// loadOptIn parses and validates the opt-in controls and hashes their files
// the way load hashes the built-in ones.
func loadOptIn() ([]Control, string, error) {
	var names []string
	err := fs.WalkDir(optinFiles, "optin", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || path.Ext(name) != ".yaml" {
			return err
		}
		names = append(names, name)
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	sort.Strings(names)
	hash := sha256.New()
	var controls []Control
	for _, name := range names {
		data, err := optinFiles.ReadFile(name)
		if err != nil {
			return nil, "", err
		}
		fmt.Fprintf(hash, "%s\x00%d\x00", name, len(data))
		hash.Write(data)
		var file controlsFile
		if err := strictYAML(data, &file); err != nil {
			return nil, "", fmt.Errorf("kernel opt-in controls: %s: %w", name, err)
		}
		if file.Version != 1 {
			return nil, "", fmt.Errorf("kernel opt-in controls: %s: unsupported file version", name)
		}
		controls = append(controls, file.Controls...)
	}
	if err := validateOptIn(controls); err != nil {
		return nil, "", err
	}
	return controls, hex.EncodeToString(hash.Sum(nil)), nil
}

// optInID reports whether id has the shape of an opt-in control.
func optInID(id string) bool {
	return id == ControlAgentHookConfigWrite || strings.HasPrefix(id, FamilyCredentialFileRead+".")
}

func validateOptIn(controls []Control) error {
	seen := map[string]bool{}
	for _, control := range controls {
		switch {
		case !optInID(control.ID):
			return fmt.Errorf("kernel opt-in controls: unknown control %q", control.ID)
		case seen[control.ID]:
			return fmt.Errorf("kernel opt-in controls: duplicate control %q", control.ID)
		case control.RuleID == "":
			return fmt.Errorf("kernel opt-in controls: %s has no rule_id", control.ID)
		case control.Subject != SubjectDescendants:
			return fmt.Errorf("kernel opt-in controls: %s subject %q (only %s)", control.ID, control.Subject, SubjectDescendants)
		case control.Access != AccessOpen && control.Access != AccessWrite:
			return fmt.Errorf("kernel opt-in controls: %s access %q", control.ID, control.Access)
		case len(control.Dirs) != 0 || len(control.RenameDirs) != 0 || len(control.ExemptBinaries) != 0:
			// No exemption: an exempt CLI could print the secret it reads.
			return fmt.Errorf("kernel opt-in controls: %s names only files and postfixes", control.ID)
		case len(control.Files)+len(control.Postfixes) == 0:
			return fmt.Errorf("kernel opt-in controls: %s names no path", control.ID)
		case !control.Links:
			// A rename of the file, or of a folder it is in, and a new hard
			// link to it are other names a child could open it by.
			return fmt.Errorf("kernel opt-in controls: %s must set links (every opt-in control denies the name changes of its files)", control.ID)
		}
		seen[control.ID] = true
		if err := validateRelative(control.ID, control.Files, nil); err != nil {
			return err
		}
		for _, postfix := range control.Postfixes {
			if !path.IsAbs(postfix) || path.Clean(postfix) != postfix || strings.Count(postfix, "/") < 2 ||
				strings.Contains(postfix, "/../") || strings.HasSuffix(postfix, "/") {
				return fmt.Errorf("kernel opt-in controls: %s postfix %q is not a clean /dir/name suffix", control.ID, postfix)
			}
		}
	}
	return nil
}

func strictYAML(data []byte, out any) error {
	if len(bytes.TrimSpace(data)) == 0 {
		return fmt.Errorf("missing")
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	return decoder.Decode(out)
}

func validate(set Set) error {
	seen := map[string]bool{}
	for _, control := range set.Controls {
		if control.Subject != "" || len(control.Postfixes) != 0 {
			return fmt.Errorf("kernel controls: %s: subject and postfixes are for opt-in controls only", control.ID)
		}
		switch control.ID {
		case ControlSSHPrivateKeyRead, ControlPersistenceWrite, ControlSSHAuthorizedKeysWrite:
		default:
			return fmt.Errorf("kernel controls: unknown control %q", control.ID)
		}
		if seen[control.ID] {
			return fmt.Errorf("kernel controls: duplicate control %q", control.ID)
		}
		seen[control.ID] = true
		if control.RuleID == "" {
			return fmt.Errorf("kernel controls: %s has no rule_id", control.ID)
		}
		if control.Access != AccessOpen && control.Access != AccessWrite {
			return fmt.Errorf("kernel controls: %s access %q", control.ID, control.Access)
		}
		if len(control.Files)+len(control.Dirs) == 0 {
			return fmt.Errorf("kernel controls: %s names no path", control.ID)
		}
		// The ssh exemption (NoPost for ssh, ssh-keygen, ssh-add) is keyed to
		// exact key names; a directory here would be denied without it.
		if control.ID == ControlSSHPrivateKeyRead && len(control.Dirs) != 0 {
			return fmt.Errorf("kernel controls: %s must name exact files only", control.ID)
		}
		if err := validateRelative(control.ID, control.Files, control.Dirs); err != nil {
			return err
		}
		// Link and rename selectors match exact names; a directory prefix
		// cannot be matched on a dentry, and an open-access control has no
		// write to protect.
		if control.Links && (control.Access != AccessWrite || len(control.Dirs) != 0 || len(control.Files) == 0) {
			return fmt.Errorf("kernel controls: %s links needs a write control of exact files only", control.ID)
		}
		if len(control.RenameDirs) != 0 && !control.Links {
			return fmt.Errorf("kernel controls: %s rename_dirs needs links", control.ID)
		}
		if err := validateRelative(control.ID+" rename_dirs", nil, control.RenameDirs); err != nil {
			return err
		}
		for _, binary := range control.ExemptBinaries {
			if !path.IsAbs(binary) || path.Clean(binary) != binary {
				return fmt.Errorf("kernel controls: %s exempt binary %q is not a clean absolute path", control.ID, binary)
			}
		}
	}
	if len(seen) != 3 {
		return fmt.Errorf("kernel controls: want exactly the three controls, have %d", len(seen))
	}
	for _, group := range set.Observe.Groups {
		if group.Access != AccessOpen && group.Access != AccessWrite {
			return fmt.Errorf("kernel observe: group %s access %q", group.Name, group.Access)
		}
		if group.FromControl != "" {
			if _, ok := set.Control(group.FromControl); !ok || len(group.Files)+len(group.Dirs) != 0 {
				return fmt.Errorf("kernel observe: group %s from_control %q", group.Name, group.FromControl)
			}
			continue
		}
		switch group.Scope {
		case "home":
			if err := validateRelative("observe "+group.Name, group.Files, group.Dirs); err != nil {
				return err
			}
		case "system":
			for _, p := range append(append([]string{}, group.Files...), group.Dirs...) {
				if !path.IsAbs(p) || path.Clean(p) != strings.TrimSuffix(p, "/") || p == "/" {
					return fmt.Errorf("kernel observe: system path %q is not a clean absolute path", p)
				}
			}
		default:
			return fmt.Errorf("kernel observe: group %s scope %q", group.Name, group.Scope)
		}
	}
	if set.Observe.RateLimit == "" || set.Connect.RateLimit == "" {
		return fmt.Errorf("kernel policies: rate_limit is required")
	}
	return nil
}

func validateRelative(owner string, files, dirs []string) error {
	for _, p := range files {
		if p == "" || path.IsAbs(p) || strings.HasSuffix(p, "/") || path.Clean(p) != p || strings.HasPrefix(p, "..") {
			return fmt.Errorf("kernel controls: %s file %q is not a clean home-relative name", owner, p)
		}
	}
	for _, p := range dirs {
		trimmed := strings.TrimSuffix(p, "/")
		if !strings.HasSuffix(p, "/") || trimmed == "" || path.IsAbs(p) || path.Clean(trimmed) != trimmed || strings.HasPrefix(trimmed, "..") {
			return fmt.Errorf("kernel controls: %s dir %q is not a clean home-relative directory with a trailing slash", owner, p)
		}
	}
	return nil
}

// FullDigest is the whole kernel_policy digest, "sha256:" and 64 hex.
func FullDigest() string {
	MustLoad()
	return "sha256:" + sums.full
}

// Digest is the kernel_policy digest in the form every surface prints and
// compares: "sha256:" and the first AckHexLength hex characters. It is the
// value enforce_ack must equal.
func Digest() string {
	MustLoad()
	return "sha256:" + sums.full[:AckHexLength]
}

// ValidAck reports whether value has the enforce_ack shape. The empty string
// is the unset value and is valid config, but never matches Digest.
func ValidAck(value string) bool {
	return value == "" || ackPattern.MatchString(value)
}

// AckMatches reports whether ack approves this build's control set.
func AckMatches(ack string) bool {
	return ack != "" && ack == Digest()
}

// Selection is what a host renders beyond the built-in controls: the
// opt-in controls enterprise.kernel.controls turns on (ids, as Expand
// returns them). The zero Selection is the built-in set alone.
type Selection struct {
	Controls []string
}

// OptInFamilies are the names enterprise.kernel.controls accepts besides
// the individual opt-in control ids.
func OptInFamilies() []string {
	return []string{ControlAgentHookConfigWrite, FamilyCredentialFileRead}
}

// Expand turns enterprise.kernel.controls (control ids and family names, in
// any order and case) into the sorted opt-in control ids they name. A name
// that is neither is an error.
func Expand(names []string) ([]string, error) {
	set := MustLoad()
	chosen := map[string]bool{}
	for _, raw := range names {
		name := strings.ToLower(strings.TrimSpace(raw))
		if name == "" {
			continue
		}
		matched := false
		for _, control := range set.OptIn {
			if control.ID == name || (name == FamilyCredentialFileRead && strings.HasPrefix(control.ID, FamilyCredentialFileRead+".")) {
				chosen[control.ID], matched = true, true
			}
		}
		if !matched {
			return nil, fmt.Errorf("kernel controls: unknown opt-in control %q (known: %s and the %s.* ids)",
				raw, strings.Join(OptInFamilies(), ", "), FamilyCredentialFileRead)
		}
	}
	out := make([]string, 0, len(chosen))
	for id := range chosen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out, nil
}

// FullDigestOf is the kernel_policy digest of a selection, "sha256:" and 64
// hex. The zero Selection is FullDigest: its input is exactly the input the
// digest had before opt-in controls existed, so every existing enforce_ack
// keeps approving a host that enables none. Any opt-in control adds the
// sorted ids and the opt-in files' hash to the input (version 2), so an ack
// of the built-in set never approves a host that denies more.
func FullDigestOf(sel Selection) (string, error) {
	MustLoad()
	ids, err := Expand(sel.Controls)
	if err != nil {
		return "", err
	}
	if len(ids) == 0 {
		return FullDigest(), nil
	}
	canonical, err := json.Marshal(map[string]any{
		"v":           optinDigestVersion,
		"controls":    sums.controls,
		"schema":      Schema,
		"optin":       ids,
		"optin_files": sums.optin,
	})
	if err != nil {
		return "", err
	}
	full := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(full[:]), nil
}

// DigestOf is FullDigestOf's short form, the value enforce_ack must equal for
// a host that renders sel. A selection that does not expand yields "",
// which no ack matches.
func DigestOf(sel Selection) string {
	full, err := FullDigestOf(sel)
	if err != nil {
		return ""
	}
	return full[:len("sha256:")+AckHexLength]
}

// AckMatchesFor reports whether ack approves sel on this build.
func AckMatchesFor(sel Selection, ack string) bool {
	digest := DigestOf(sel)
	return ack != "" && digest != "" && ack == digest
}

// OptInControlOf returns the opt-in control a path belongs to, by its home
// file or postfix, for attributing an event; false when none matches.
func OptInControlOf(file string) (Control, bool) {
	for _, control := range MustLoad().OptIn {
		for _, rel := range control.Files {
			if strings.HasSuffix(file, "/"+rel) {
				return control, true
			}
		}
		for _, postfix := range control.Postfixes {
			if strings.HasSuffix(file, postfix) {
				return control, true
			}
		}
	}
	return Control{}, false
}
