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

package connector

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

// Hermes named profiles (GitHub #1472): a synthetic Hermes root with a
// default profile and two named profiles, alpha and beta, each with its own
// settings and a third-party hook of the operator's.

const hermesProfileTestVersion = "Hermes Agent v0.21.3 (2026.9.14)"

type hermesProfileFixture struct {
	root     string // the Hermes root (~/.hermes)
	dataDir  string
	files    map[string]string // path -> pristine bytes
	defaults string
	alpha    string
	beta     string
}

func newHermesProfileFixture(t *testing.T, profiles ...string) *hermesProfileFixture {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Hermes named profiles are refused on Windows (TestHermesProfilesRefusedOnWindowsAndManaged)")
	}
	base := testenv.PrivateTempDir(t)
	f := &hermesProfileFixture{root: filepath.Join(base, ".hermes"), dataDir: filepath.Join(base, "dc"), files: map[string]string{}}
	f.defaults = filepath.Join(f.root, "config.yaml")
	f.write(t, f.defaults, "model:\n  default: root-model\nhooks:\n  pre_tool_call:\n    - command: /usr/local/bin/operator-root-hook.sh\n")
	for _, id := range profiles {
		path := filepath.Join(f.root, "profiles", id, "config.yaml")
		f.write(t, path, "model:\n  default: "+id+"-model\n"+id+"_only: keep\nhooks:\n  post_tool_call:\n    - command: /usr/local/bin/operator-"+id+"-hook.sh\n")
		switch id {
		case "alpha":
			f.alpha = path
		case "beta":
			f.beta = path
			// beta already approved its own operator hook.
			f.write(t, filepath.Join(filepath.Dir(path), HermesAllowlistFileName),
				`{"approvals": [{"event": "post_tool_call", "command": "/usr/local/bin/operator-beta-hook.sh", "approved_at": "2026-11-01T00:00:00Z"}]}`+"\n")
		}
	}
	previous := HermesConfigPathOverride
	HermesConfigPathOverride = f.defaults
	t.Cleanup(func() { HermesConfigPathOverride = previous })
	return f
}

func (f *hermesProfileFixture) write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	f.files[path] = content
}

func (f *hermesProfileFixture) opts(t *testing.T, profiles ...string) SetupOpts {
	t.Helper()
	opts := SetupOpts{DataDir: f.dataDir, APIAddr: "127.0.0.1:18970", APIToken: "tok-test", AgentVersion: hermesProfileTestVersion, HermesProfiles: profiles}
	return prepareHermesSetupAdmissionFixture(t, opts)
}

// tree is every file under the Hermes root with its bytes.
func (f *hermesProfileFixture) tree(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	if err := filepath.WalkDir(f.root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			out[path+"@"] = target
			return err
		}
		if d.IsDir() {
			out[path+"/"] = ""
			return nil
		}
		data, err := os.ReadFile(path)
		out[path] = string(data)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// assertPristine checks every fixture file is back as it was: byte for byte,
// or for the configs in semantic (put back by surgical removal, which keeps
// every setting and hook but can change whitespace) as the same document.
func (f *hermesProfileFixture) assertPristine(t *testing.T, when string, semantic ...string) {
	t.Helper()
	for path, want := range f.files {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: read %s: %v", when, path, err)
		}
		if contains(semantic, path) {
			gotDoc, gotErr := readYAMLObject(path)
			wantPath := filepath.Join(t.TempDir(), "want.yaml")
			if err := os.WriteFile(wantPath, []byte(want), 0o600); err != nil {
				t.Fatal(err)
			}
			wantDoc, wantErr := readYAMLObject(wantPath)
			if gotErr != nil || wantErr != nil || !reflect.DeepEqual(gotDoc, wantDoc) {
				t.Fatalf("%s: %s is not the pristine document\n got %q\nwant %q", when, path, got, want)
			}
			continue
		}
		if string(got) != want {
			t.Fatalf("%s: %s changed\n got %q\nwant %q", when, path, got, want)
		}
	}
	for _, dir := range []string{f.root, filepath.Join(f.root, "profiles", "alpha"), filepath.Join(f.root, "profiles", "beta")} {
		path := filepath.Join(dir, HermesAllowlistFileName)
		if _, tracked := f.files[path]; tracked {
			continue
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("%s: %s exists (%v), want absent", when, path, err)
		}
	}
}

func hermesHomeHoldsDefenseClawHooks(t *testing.T, conn *hookOnlyConnector, opts SetupOpts, config string) bool {
	t.Helper()
	document, err := readYAMLObject(config)
	if err != nil {
		t.Fatalf("read %s: %v", config, err)
	}
	return conn.renderedHookEntriesPresent(opts, document)
}

func TestHermesProfilesSetupVerifyTeardownKeepEachProfile(t *testing.T) {
	f := newHermesProfileFixture(t, "alpha", "beta")
	conn := NewHermesConnector()
	opts := f.opts(t, "alpha", "beta")
	if err := conn.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	command := hermesConfiguredHookCommand(conn.hookCommand(opts), opts.HookExecutable)
	for _, config := range []string{f.defaults, f.alpha, f.beta} {
		if !hermesHomeHoldsDefenseClawHooks(t, conn, opts, config) {
			t.Fatalf("%s lacks the DefenseClaw hooks after Setup", config)
		}
		present, err := hermesOwnedApprovalsPresent(filepath.Join(filepath.Dir(config), HermesAllowlistFileName), command)
		if err != nil || !present {
			t.Fatalf("%s approvals present = %v, %v", config, present, err)
		}
		data := readHookFileForTest(t, config)
		for _, other := range []string{"alpha", "beta"} {
			// No profile's own settings reach another profile.
			if strings.Contains(config, string(filepath.Separator)+other+string(filepath.Separator)) != strings.Contains(data, other+"_only: keep") {
				t.Fatalf("%s: profile settings crossed homes:\n%s", config, data)
			}
		}
	}
	for config, hook := range map[string]string{f.defaults: "operator-root-hook.sh", f.alpha: "operator-alpha-hook.sh", f.beta: "operator-beta-hook.sh"} {
		if !strings.Contains(readHookFileForTest(t, config), hook) {
			t.Fatalf("%s lost the operator's own hook %s", config, hook)
		}
	}
	if !strings.Contains(readHookFileForTest(t, filepath.Join(filepath.Dir(f.beta), HermesAllowlistFileName)), "operator-beta-hook.sh") {
		t.Fatal("beta's allowlist lost the operator's own approval")
	}
	if got := readHermesSetUpRecord(f.dataDir).Profiles; !reflect.DeepEqual(got, []string{"alpha", "beta"}) {
		t.Fatalf("setup record profiles = %v", got)
	}
	paths := HookConfigPathsForConnector(conn, opts)
	sort.Strings(paths)
	want := []string{f.defaults, f.alpha, f.beta}
	sort.Strings(want)
	if !reflect.DeepEqual(paths, want) {
		t.Fatalf("hook config paths = %v, want %v", paths, want)
	}
	if present, err := conn.ownedHookContractPresent(opts); err != nil || !present {
		t.Fatalf("verify after Setup = %v, %v", present, err)
	}
	// A caller that does not pass the selection still verifies every home
	// Setup recorded.
	bare := opts
	bare.HermesProfiles = nil
	if present, err := conn.ownedHookContractPresent(bare); err != nil || !present {
		t.Fatalf("verify without the selection = %v, %v", present, err)
	}
	// A profile that lost its hooks is a failed verify, not a pass on the
	// other homes.
	if err := os.WriteFile(f.beta, []byte(f.files[f.beta]), 0o600); err != nil {
		t.Fatal(err)
	}
	if present, _ := conn.ownedHookContractPresent(opts); present {
		t.Fatal("verify passed with beta's DefenseClaw hooks removed")
	}
	if err := conn.Setup(context.Background(), opts); err != nil {
		t.Fatalf("re-Setup: %v", err)
	}

	if err := conn.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	for _, config := range []string{f.defaults, f.alpha, f.beta} {
		if hermesHomeHoldsDefenseClawHooks(t, conn, opts, config) {
			t.Fatalf("%s still holds DefenseClaw hooks after Teardown", config)
		}
	}
	// beta was rewritten by hand above, so its receipt no longer matched and
	// Teardown removed DefenseClaw's entries surgically.
	f.assertPristine(t, "after Teardown", f.beta)
	if err := conn.VerifyClean(opts); err != nil {
		t.Fatalf("VerifyClean: %v", err)
	}
	if got := readHermesSetUpRecord(f.dataDir).Profiles; len(got) != 0 {
		t.Fatalf("setup record keeps profiles after Teardown: %v", got)
	}
}

func TestHermesProfilesRefusedUnchanged(t *testing.T) {
	cases := []struct {
		name     string
		profiles []string
		selected []string
		version  string
		prepare  func(t *testing.T, f *hermesProfileFixture)
		want     string
	}{
		{name: "named profile with none selected", profiles: []string{"alpha"}, want: "unsupported by the single-HERMES_HOME connector"},
		{name: "unselected profile", profiles: []string{"alpha", "beta"}, selected: []string{"alpha"}, want: `"beta" is not selected`},
		{name: "selected profile missing", profiles: []string{"alpha"}, selected: []string{"alpha", "beta"}, want: `"beta" is selected but`},
		{name: "old Hermes", profiles: []string{"alpha"}, selected: []string{"alpha"}, version: "Hermes Agent v0.21.2 (2026.9.11)", want: "need Hermes 0.21.3"},
		{name: "git build without a date", profiles: []string{"alpha"}, selected: []string{"alpha"}, version: "Hermes Agent vgit.5bba024", want: "need Hermes 0.21.3"},
		{name: "unknown version", profiles: []string{"alpha"}, selected: []string{"alpha"}, version: "-", want: "need Hermes 0.21.3"},
		{name: "active profile not selected", profiles: []string{"alpha"}, selected: []string{"alpha"}, prepare: func(t *testing.T, f *hermesProfileFixture) {
			f.write(t, filepath.Join(f.root, "active_profile"), "gamma\n")
		}, want: `active named profile "gamma" is not selected`},
		{name: "profile dir is a symbolic link", profiles: []string{"alpha"}, selected: []string{"alpha", "beta"}, prepare: func(t *testing.T, f *hermesProfileFixture) {
			if err := os.Symlink(filepath.Join(f.root, "profiles", "alpha"), filepath.Join(f.root, "profiles", "beta")); err != nil {
				t.Fatal(err)
			}
		}, want: "symbolic link"},
		{name: "case-folded profile name", profiles: []string{"alpha"}, selected: []string{"alpha", "beta"}, prepare: func(t *testing.T, f *hermesProfileFixture) {
			f.write(t, filepath.Join(f.root, "profiles", "Beta", "config.yaml"), "x: 1\n")
		}, want: "ambiguous"},
		{name: "profile config is a symbolic link", profiles: []string{"alpha", "beta"}, selected: []string{"alpha", "beta"}, prepare: func(t *testing.T, f *hermesProfileFixture) {
			if err := os.Remove(f.beta); err != nil {
				t.Fatal(err)
			}
			delete(f.files, f.beta)
			if err := os.Symlink(f.defaults, f.beta); err != nil {
				t.Fatal(err)
			}
		}, want: "is not a regular file"},
		{name: "deselect an existing profile", profiles: []string{"alpha", "beta"}, selected: []string{"alpha"}, want: `"beta" is not selected`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newHermesProfileFixture(t, tc.profiles...)
			if tc.prepare != nil {
				tc.prepare(t, f)
			}
			opts := f.opts(t, tc.selected...)
			switch tc.version {
			case "":
			case "-":
				opts.AgentVersion = ""
			default:
				opts.AgentVersion = tc.version
			}
			before := f.tree(t)
			err := NewHermesConnector().Setup(context.Background(), opts)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Setup error = %v, want %q", err, tc.want)
			}
			if !errors.Is(err, ErrSetupRefusedUnchanged) {
				t.Fatalf("Setup error %v is not a refusal that changed nothing", err)
			}
			if after := f.tree(t); !reflect.DeepEqual(before, after) {
				t.Fatalf("refused Setup changed the Hermes root:\nbefore %v\nafter  %v", before, after)
			}
		})
	}
}

func TestHermesProfilesRefusedOnWindowsAndManaged(t *testing.T) {
	root := testenv.PrivateTempDir(t)
	config := filepath.Join(root, ".hermes", "config.yaml")
	if err := os.MkdirAll(filepath.Join(root, ".hermes", "profiles", "alpha"), 0o700); err != nil {
		t.Fatal(err)
	}
	previous := HermesConfigPathOverride
	HermesConfigPathOverride = config
	t.Cleanup(func() { HermesConfigPathOverride = previous })
	for name, opts := range map[string]SetupOpts{
		"windows": {GOOS: "windows"},
		"managed": {GOOS: "linux", ManagedEnterprise: true},
	} {
		err := validateHermesProfiles(opts, config, []string{"alpha"}, hermesProfileTestVersion, true)
		if err == nil || !strings.Contains(err.Error(), "not supported on") {
			t.Errorf("%s: err = %v, want a named refusal", name, err)
		}
	}
	// Without a selection both keep the default-profile refusal.
	if err := validateHermesProfiles(SetupOpts{GOOS: "windows"}, config, nil, "", true); err == nil || !strings.Contains(err.Error(), "single-HERMES_HOME") {
		t.Errorf("default-only windows: err = %v", err)
	}
}

func TestHermesProfilesPartialSetupFailureRollsBackEveryHome(t *testing.T) {
	f := newHermesProfileFixture(t, "alpha", "beta")
	// beta's config cannot be parsed, so its step fails after the default
	// profile and alpha were written.
	f.write(t, f.beta, "hooks: [unterminated\n")
	conn := NewHermesConnector()
	opts := f.opts(t, "alpha", "beta")
	err := conn.Setup(context.Background(), opts)
	if err == nil {
		t.Fatal("Setup succeeded with beta's config unreadable")
	}
	if !strings.Contains(err.Error(), "beta") {
		t.Fatalf("Setup error %v does not name the failing profile", err)
	}
	f.assertPristine(t, "after the failed Setup")
	for _, logical := range []string{"config.yaml", hermesAllowlistLogicalName, "profile-alpha-config.yaml", "profile-alpha-" + hermesAllowlistLogicalName, "profile-beta-config.yaml"} {
		if _, statErr := os.Stat(managedFileBackupPath(f.dataDir, "hermes", logical)); !os.IsNotExist(statErr) {
			t.Fatalf("receipt %s survived the rolled-back Setup: %v", logical, statErr)
		}
	}
	// The record still names both: Verify fails closed until a Setup works.
	if got := readHermesSetUpRecord(f.dataDir).Profiles; !reflect.DeepEqual(got, []string{"alpha", "beta"}) {
		t.Fatalf("setup record profiles = %v", got)
	}
	if present, _ := conn.ownedHookContractPresent(opts); present {
		t.Fatal("verify passed after a rolled-back Setup")
	}
}

func TestHermesProfilesRenamedProfileMovesItsReceipts(t *testing.T) {
	f := newHermesProfileFixture(t, "alpha")
	conn := NewHermesConnector()
	if err := conn.Setup(context.Background(), f.opts(t, "alpha")); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	renamed := filepath.Join(f.root, "profiles", "alpha2")
	if err := os.Rename(filepath.Dir(f.alpha), renamed); err != nil {
		t.Fatal(err)
	}
	// Selecting the old name is refused (its directory is gone) ...
	if err := conn.Setup(context.Background(), f.opts(t, "alpha")); err == nil {
		t.Fatal("Setup with the renamed-away profile selected succeeded")
	}
	// ... and the new name sets up over the hooks the directory carried.
	opts := f.opts(t, "alpha2")
	if err := conn.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup after rename: %v", err)
	}
	if _, err := os.Stat(managedFileBackupPath(f.dataDir, "hermes", "profile-alpha-config.yaml")); !os.IsNotExist(err) {
		t.Fatalf("the old name's receipt survived: %v", err)
	}
	if _, err := os.Lstat(filepath.Dir(f.alpha)); !os.IsNotExist(err) {
		t.Fatalf("DefenseClaw recreated the renamed-away profile directory: %v", err)
	}
	if err := conn.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	config := filepath.Join(renamed, "config.yaml")
	if hermesHomeHoldsDefenseClawHooks(t, conn, opts, config) {
		t.Fatal("the renamed profile keeps DefenseClaw hooks after Teardown")
	}
	data := readHookFileForTest(t, config)
	if !strings.Contains(data, "alpha_only: keep") || !strings.Contains(data, "operator-alpha-hook.sh") {
		t.Fatalf("the renamed profile lost its own settings or hook:\n%s", data)
	}
	if err := conn.VerifyClean(opts); err != nil {
		t.Fatalf("VerifyClean: %v", err)
	}
}

func TestHermesProfilesDeletedProfileIsNeverRecreated(t *testing.T) {
	f := newHermesProfileFixture(t, "alpha", "beta")
	conn := NewHermesConnector()
	opts := f.opts(t, "alpha", "beta")
	if err := conn.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if err := os.RemoveAll(filepath.Dir(f.beta)); err != nil {
		t.Fatal(err)
	}
	if present, err := conn.ownedHookContractPresent(opts); present || err == nil || !strings.Contains(err.Error(), "beta") {
		t.Fatalf("verify with beta deleted = %v, %v; want a failure naming beta", present, err)
	}
	if err := conn.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if _, err := os.Lstat(filepath.Dir(f.beta)); !os.IsNotExist(err) {
		t.Fatalf("Teardown recreated the deleted profile: %v", err)
	}
	for _, logical := range []string{"profile-beta-config.yaml", "profile-beta-" + hermesAllowlistLogicalName} {
		if _, err := os.Stat(managedFileBackupPath(f.dataDir, "hermes", logical)); !os.IsNotExist(err) {
			t.Fatalf("receipt %s survived: %v", logical, err)
		}
	}
	if hermesHomeHoldsDefenseClawHooks(t, conn, opts, f.alpha) || hermesHomeHoldsDefenseClawHooks(t, conn, opts, f.defaults) {
		t.Fatal("Teardown left DefenseClaw hooks in a remaining home")
	}
}

func TestHermesProfilesDefaultOnlyInstallKeepsItsReceipts(t *testing.T) {
	f := newHermesProfileFixture(t)
	conn := NewHermesConnector()
	opts := f.opts(t)
	if err := conn.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	for _, logical := range []string{"config.yaml", hermesAllowlistLogicalName} {
		if _, err := os.Stat(managedFileBackupPath(f.dataDir, "hermes", logical)); err != nil {
			t.Fatalf("default-only Setup did not keep the 1.0.11 receipt %s: %v", logical, err)
		}
	}
	if got := readHermesSetUpRecord(f.dataDir).Profiles; got != nil {
		t.Fatalf("default-only Setup recorded profiles %v", got)
	}
	if paths := HookConfigPathsForConnector(conn, opts); !reflect.DeepEqual(paths, []string{f.defaults}) {
		t.Fatalf("hook config paths = %v", paths)
	}
}

func TestHermesVersionSupportsProfiles(t *testing.T) {
	for version, want := range map[string]bool{
		"Hermes Agent v0.21.3 (2026.9.14)":      true,
		"Hermes Agent v0.21.4 (2026.9.21)":      true,
		"Hermes Agent v0.21.2 (2026.9.11)":      false,
		"Hermes Agent v0.20.0 (2026.8.27)":      false,
		"2026.9.24":                             true,
		"2026.8.16.2":                           false,
		"Hermes Agent vunknown (2026.9.24)":     true,
		"Hermes Agent vgit.5bba024 (2026.9.24)": true,
		"Hermes Agent vgit.5bba024":             false,
		"v0.21.3":                               true,
		"0.21.2":                                false,
		"":                                      false,
		"unknown":                               false,
	} {
		if got := hermesVersionSupportsProfiles(version); got != want {
			t.Errorf("hermesVersionSupportsProfiles(%q) = %v, want %v", version, got, want)
		}
	}
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// A profile file swapped for a link after Setup is never written through.
func TestHermesProfilesTeardownLeavesALinkedProfileFile(t *testing.T) {
	f := newHermesProfileFixture(t, "alpha")
	conn := NewHermesConnector()
	opts := f.opts(t, "alpha")
	if err := conn.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	outside := filepath.Join(t.TempDir(), "elsewhere.yaml")
	const elsewhere = "other: file\n"
	if err := os.WriteFile(outside, []byte(elsewhere), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f.alpha); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, f.alpha); err != nil {
		t.Fatal(err)
	}
	err := conn.Teardown(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("Teardown error = %v, want the linked profile file named", err)
	}
	if got := readHookFileForTest(t, outside); got != elsewhere {
		t.Fatalf("Teardown wrote through the link: %q", got)
	}
	if hermesHomeHoldsDefenseClawHooks(t, conn, opts, f.defaults) {
		t.Fatal("Teardown left the default profile's hooks")
	}
}
