// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package enterpriseunix

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/enterprisepolicy"
	"github.com/defenseclaw/defenseclaw/internal/enterprisestatus"
)

// writeFreshLedger publishes a current guardian authorization ledger, which
// strict verify requires.
func writeFreshLedger(t *testing.T, h *testHost) {
	t.Helper()
	data, _ := json.Marshal(map[string]any{"version": 1, "updated_at": h.env.Now().UTC().Format("2006-01-02T15:04:05Z"), "ok": true})
	h.publishLedger(data)
}

func messagesOf(messages []enterprisestatus.Message, code string) string {
	joined := ""
	for _, m := range messages {
		if m.Code == code {
			joined += m.Message + "\n"
		}
	}
	return joined
}

// A package manager that replaced the binaries while the package's own install
// run failed leaves the record at the previous version. verify names that
// state once instead of calling each binary modified after install
// (GAP-0111).
func TestVerifyNamesAPackageUpgradeThatDidNotFinishApplying(t *testing.T) {
	h := packageHost(t, "1.0.0")
	requireOK(t, h.run(Options{Action: ActionInstall, FromPackage: true}))
	writeFreshLedger(t, h)
	requireOK(t, h.run(Options{Action: ActionVerify}))
	bin := h.env.P(h.env.Layout.BinDir)
	newer := h.payload("1.1.0")
	for _, name := range []string{binGateway, binHook, binSensorHelper} {
		if err := h.env.copyFileAtomic(filepath.Join(newer, name), filepath.Join(bin, name), 0o755, rootOwner()); err != nil {
			t.Fatal(err)
		}
	}
	r := h.run(Options{Action: ActionVerify})
	requireError(t, r, codeVerify)
	got := messagesOf(r.Errors, codeVerify)
	if !strings.Contains(got, "installed package is version 1.1.0 but the deployment applied 1.0.0") ||
		!strings.Contains(got, "--from-package") || strings.Contains(got, "was modified after install") {
		t.Fatalf("verify after a package replaced the binaries: %s", got)
	}
}

// Verify promises every file and permission, but compared only digests: a
// loosened config.yaml (0644) and an installed binary any account could
// replace (0757) went unreported, while repair fixed the first and refused
// the second without saying how to recover.
func TestVerifyReportsInstalledModeDriftAndRepairNamesTheRemedy(t *testing.T) {
	type host struct {
		goos    string
		channel string
		make    func(t *testing.T) (*testHost, Options)
	}
	for _, c := range []host{
		{"linux", ChannelPayload, func(t *testing.T) (*testHost, Options) {
			h := newTestHost(t, "linux")
			return h, Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0")}
		}},
		{"linux", ChannelPackage, func(t *testing.T) (*testHost, Options) {
			return packageHost(t, "1.0.0"), Options{Action: ActionInstall, FromPackage: true}
		}},
		{"darwin", ChannelPayload, func(t *testing.T) (*testHost, Options) {
			h := newTestHost(t, "darwin")
			return h, Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0")}
		}},
	} {
		t.Run(c.goos+"-"+c.channel, func(t *testing.T) {
			h, install := c.make(t)
			requireOK(t, h.run(install))
			writeFreshLedger(t, h)
			requireOK(t, h.run(Options{Action: ActionVerify}))
			configPath := h.env.Layout.ConfigPath
			hook := filepath.Join(h.env.Layout.BinDir, binHook)

			if err := os.Chmod(h.env.P(configPath), 0o644); err != nil {
				t.Fatal(err)
			}
			loosened := h.run(Options{Action: ActionVerify})
			requireError(t, loosened, codeVerify)
			if got := messagesOf(loosened.Errors, codeVerify); !strings.Contains(got, configPath+" is 0644") || !strings.Contains(got, " repair`") {
				t.Fatalf("verify does not report the loosened config: %s", got)
			}
			requireOK(t, h.run(Options{Action: ActionRepair}))
			if mode := h.mode(configPath); mode != 0o640 {
				t.Fatalf("repair left config.yaml at %04o", mode)
			}
			requireOK(t, h.run(Options{Action: ActionVerify}))

			if err := os.Chmod(h.env.P(hook), 0o757); err != nil {
				t.Fatal(err)
			}
			writable := h.run(Options{Action: ActionVerify})
			requireError(t, writable, codeVerify)
			if got := messagesOf(writable.Errors, codeVerify); !strings.Contains(got, hook+" is writable by group or other (0757)") || !strings.Contains(got, "`chmod 0755 "+hook+"`") {
				t.Fatalf("verify does not report the replaceable binary: %s", got)
			}
			refused := h.run(Options{Action: ActionRepair})
			requireError(t, refused, codePayload)
			got := messagesOf(refused.Errors, codePayload)
			if !strings.Contains(got, "`chmod 0755 "+hook+"`") {
				t.Fatalf("the repair refusal names no remedy: %s", got)
			}
			if c.channel == ChannelPackage && !strings.Contains(got, "reinstall the DefenseClaw enterprise package") {
				t.Fatalf("the package-channel refusal does not offer a reinstall: %s", got)
			}
			if c.channel == ChannelPayload && !strings.Contains(got, "--payload") {
				t.Fatalf("the payload-channel refusal does not offer --payload: %s", got)
			}
			if err := os.Chmod(h.env.P(hook), 0o755); err != nil {
				t.Fatal(err)
			}
			requireOK(t, h.run(Options{Action: ActionVerify}))
		})
	}
}

// A package built from a checkout made under umask 0002 shipped every
// systemd unit 0664. The first install rolled back with verify_failed and
// left no deployment, so the advice to run repair led to not_installed.
// The problem names each unit with its mode, once, and the step that
// finishes the install (GAP-0108).
func TestPackageUnitsWritableByGroupNameEveryUnitAndTheFinishStep(t *testing.T) {
	h := packageHost(t, "1.0.0")
	var paths []string
	for _, unit := range h.services.Units() {
		path := h.services.DefinitionPath(unit, ChannelPackage)
		if _, err := os.Stat(h.env.P(path)); err == nil {
			paths = append(paths, path)
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	chmodAll := func(mode os.FileMode, paths ...string) {
		t.Helper()
		for _, path := range paths {
			if err := os.Chmod(h.env.P(path), mode); err != nil {
				t.Fatal(err)
			}
		}
	}
	requireNamed := func(got string, loosened ...string) {
		t.Helper()
		if strings.Count(got, "unit files the package installed are writable by group or other") != 1 {
			t.Fatalf("want one problem for the package units: %s", got)
		}
		for _, path := range loosened {
			if !strings.Contains(got, path+" (0664)") {
				t.Fatalf("the problem does not name %s with its mode: %s", path, got)
			}
		}
		if !strings.Contains(got, "`chmod 0644` on them") || !strings.Contains(got, " ensure --from-package`") || strings.Contains(got, " repair` to restore it") {
			t.Fatalf("the problem does not name the finish step: %s", got)
		}
	}

	chmodAll(0o664, paths...)
	failed := h.run(Options{Action: ActionInstall, FromPackage: true})
	requireError(t, failed, codeVerify)
	requireNamed(messagesOf(failed.Errors, codeVerify), paths...)

	chmodAll(0o644, paths...)
	requireOK(t, h.run(Options{Action: ActionEnsure, FromPackage: true}))
	writeFreshLedger(t, h)
	requireOK(t, h.run(Options{Action: ActionVerify}))

	chmodAll(0o664, paths[0])
	loosened := h.run(Options{Action: ActionVerify})
	requireError(t, loosened, codeVerify)
	requireNamed(messagesOf(loosened.Errors, codeVerify), paths[0])
	chmodAll(0o644, paths[0])
	requireOK(t, h.run(Options{Action: ActionVerify}))
}

// A hook binary replaced after the macOS package install (root copied
// /usr/bin/true over it) was recorded as the deployment by repair and by
// ensure --from-package, so verify turned green while agents ran without
// enforcement. Repair puts the recorded binary back from the sealed copy
// (GAP-0680); without that copy, any run but the package's own install
// refuses it until the package is reinstalled (GAP-0522). A hook binary
// that only lost its execute bit (digest unchanged) left status, verify and
// so detect.sh --require-healthy green while every agent hook failed to
// start (GAP-1219).
func TestRepairRefusesAPackageBinaryReplacedAfterInstall(t *testing.T) {
	h := newTestHost(t, "darwin")
	bin := h.env.P(h.env.Layout.BinDir)
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	staged := h.payload("1.0.0")
	for _, name := range []string{binGateway, binHook, binSensorHelper} {
		if err := h.env.copyFileAtomic(filepath.Join(staged, name), filepath.Join(bin, name), 0o755, rootOwner()); err != nil {
			t.Fatal(err)
		}
	}
	requireOK(t, h.run(Options{Action: ActionInstall, FromPackage: true, Reason: "package"}))
	hook := filepath.Join(bin, binHook)
	want, err := os.ReadFile(hook)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hook, []byte("replaced\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	requireOK(t, h.run(Options{Action: ActionRepair}))
	if got, _ := os.ReadFile(hook); string(got) != string(want) {
		t.Fatalf("repair did not put the recorded hook binary back: %q", got)
	}
	if err := os.Chmod(hook, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{ActionStatus, ActionVerify} {
		r := h.run(Options{Action: action})
		if got := messagesOf(r.Errors, codeVerify); !strings.Contains(got, filepath.Join(h.env.Layout.BinDir, binHook)+" is not executable (mode 0644)") ||
			!strings.Contains(got, "`"+h.env.lifecycleCommand(ActionRepair)+"`") || r.SecurityComplete {
			t.Fatalf("%s with a 0644 hook binary: security_complete=%v errors %q", action, r.SecurityComplete, got)
		}
	}
	requireOK(t, h.run(Options{Action: ActionRepair}))
	if info, err := os.Stat(hook); err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("repair did not make the hook binary executable again: %v %v", info, err)
	}
	if err := os.WriteFile(hook, []byte("replaced\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(h.env.sealedHookPath()); err != nil {
		t.Fatal(err)
	}
	for _, opts := range []Options{{Action: ActionRepair}, {Action: ActionEnsure, FromPackage: true}} {
		r := h.run(opts)
		requireError(t, r, codePayload)
		if got := messagesOf(r.Errors, codePayload); !strings.Contains(got, "installer -pkg defenseclaw-enterprise-1.0.0-darwin-arm64.pkg") {
			t.Fatalf("%s refusal names no reinstall: %s", opts.Action, got)
		}
	}
	requireError(t, h.run(Options{Action: ActionVerify}), codeVerify)
	if err := h.env.copyFileAtomic(filepath.Join(staged, binHook), hook, 0o755, rootOwner()); err != nil {
		t.Fatal(err)
	}
	requireOK(t, h.run(Options{Action: ActionRepair}))
}

// A support script ran chown -R root:wheel or chmod -R a+rX over the
// deployment. Repair, ensure and a package reinstall restored only the
// folders: the gateway could not open its audit store or refused its 0644
// key files, every retry rolled back, and a standard user could read
// runtime/device.key (GAP-0746, GAP-0747). status names the entries and
// repair gives each one back its owner and mode.
func TestRepairRestoresStateFilesAfterARecursiveChownOrChmod(t *testing.T) {
	for _, drift := range []string{"chown -R root:wheel", "chmod -R a+rX"} {
		t.Run(drift, func(t *testing.T) {
			h := newTestHost(t, "darwin")
			requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0")}))
			account := h.accounts.accounts[h.env.Layout.ServiceUser]
			service, rootService := [2]int{account.UID, account.GID}, [2]int{0, account.GID}
			l := h.env.Layout
			hooks := filepath.Join(l.DataDir, "hooks")
			if err := os.Mkdir(h.env.P(hooks), 0o700); err != nil {
				t.Fatal(err)
			}
			h.owners[h.env.P(hooks)] = service
			type state struct {
				mode  os.FileMode
				owner [2]int
			}
			// What the gateway and the hook guardian write, as they write it.
			written := map[string]state{
				filepath.Join(l.DataDir, "audit.db"):                                  {0o600, service},
				filepath.Join(l.DataDir, "device.key"):                                {0o600, service},
				filepath.Join(hooks, ".hook-claudecode.token"):                        {0o600, service},
				filepath.Join(l.DataDir, guardianStateFile):                           {0o640, rootService},
				filepath.Join(filepath.Dir(l.ManifestPath), "eligible-accounts.json"): {0o600, [2]int{0, 0}},
			}
			for canonical, want := range written {
				if err := os.WriteFile(h.env.P(canonical), []byte("state\n"), want.mode); err != nil {
					t.Fatal(err)
				}
				h.owners[h.env.P(canonical)] = want.owner
			}
			requireOK(t, h.run(Options{Action: ActionStatus}))

			_ = filepath.WalkDir(h.env.P(l.InstallRoot), func(path string, d fs.DirEntry, err error) error {
				if err != nil || d.Type()&fs.ModeSymlink != 0 {
					return err
				}
				if drift == "chown -R root:wheel" {
					h.owners[path] = [2]int{0, 0}
					return nil
				}
				info, _ := d.Info()
				add := os.FileMode(0o044)
				if d.IsDir() || info.Mode()&0o111 != 0 {
					add = 0o055
				}
				return os.Chmod(path, info.Mode().Perm()|add)
			})
			status := h.run(Options{Action: ActionStatus})
			requireError(t, status, codeVerify)
			if got := messagesOf(status.Errors, codeVerify); !strings.Contains(got, "under "+l.DataDir) || !strings.Contains(got, " repair`") {
				t.Fatalf("status does not name the state files and the fix: %s", got)
			}
			requireOK(t, h.run(Options{Action: ActionRepair}))
			written[hooks] = state{0o700, service}
			for canonical, want := range written {
				uid, gid, _ := h.env.OwnerOf(h.env.P(canonical))
				if mode := h.mode(canonical); mode != want.mode || [2]int{uid, gid} != want.owner {
					t.Errorf("after repair %s is %04o %d:%d, want %04o %d:%d", canonical, mode, uid, gid, want.mode, want.owner[0], want.owner[1])
				}
			}
			requireOK(t, h.run(Options{Action: ActionStatus}))
		})
	}
}

// The enumerator publishes targets.yaml root:root 0640. A repair of a
// healthy host after a publish has nothing to restore (GAP-0658).
func TestRepairLeavesThePublishedTargetsManifestAlone(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		t.Run(goos, func(t *testing.T) {
			h := newTestHost(t, goos)
			requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0")}))
			manifest := h.env.P(h.env.Layout.ManifestPath)
			if err := os.Chmod(manifest, 0o640); err != nil {
				t.Fatal(err)
			}
			h.owners[manifest] = [2]int{0, 0}
			for range 2 {
				r := h.run(Options{Action: ActionRepair})
				requireOK(t, r)
				if containsLine(r.Changes, "restored the owner and mode") {
					t.Fatalf("repair restored a manifest nothing changed: %v", r.Changes)
				}
			}
		})
	}
}

// GAP-0510: the subprocess shims the gateway writes at start (an upgrade
// starts the new gateway after the transaction settled the modes) are
// executable, 0700; verify passes them and ensure keeps them executable.
func TestStateModesKeepTheGatewayShimsExecutable(t *testing.T) {
	h := newTestHost(t, "linux")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0")}))
	account := h.accounts.accounts[h.env.Layout.ServiceUser]
	service := [2]int{account.UID, account.GID}
	shims := filepath.Join(h.env.Layout.DataDir, gatewayShimsDir)
	if err := os.Mkdir(h.env.P(shims), 0o700); err != nil {
		t.Fatal(err)
	}
	h.owners[h.env.P(shims)] = service
	written := map[string]os.FileMode{filepath.Join(shims, "curl"): 0o700, filepath.Join(shims, "npm"): 0o700, filepath.Join(shims, ".token"): 0o600}
	for canonical, mode := range written {
		if err := os.WriteFile(h.env.P(canonical), []byte("x\n"), mode); err != nil {
			t.Fatal(err)
		}
		h.owners[h.env.P(canonical)] = service
	}
	requireOK(t, h.run(Options{Action: ActionStatus}))
	r := h.run(Options{Action: ActionRepair})
	requireOK(t, r)
	if containsLine(r.Changes, "restored the owner and mode") {
		t.Errorf("repair changed the shims: %v", r.Changes)
	}
	for canonical, mode := range written {
		if got := h.mode(canonical); got != mode {
			t.Errorf("%s is %04o, want %04o", canonical, got, mode)
		}
	}
}

// chmod -R a+rX over the deployment fired the apply trigger, and its
// transaction rolled back: the rollback put the loosened folder modes back
// from its snapshot, so runtime stayed 0755 and a standard user could read
// device.key (GAP-0747). A run closes the private folders before anything
// else, so no rollback opens them again.
func TestARolledBackRunLeavesThePrivateFoldersClosed(t *testing.T) {
	h := newTestHost(t, "darwin")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0")}))
	for _, dir := range []string{h.env.Layout.DataDir, h.env.Layout.SecretsDir} {
		if err := os.Chmod(h.env.P(dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h.healthy = false
	requireError(t, h.run(Options{Action: ActionRepair}), codeActivate)
	if data, secrets := h.mode(h.env.Layout.DataDir), h.mode(h.env.Layout.SecretsDir); data != 0o700 || secrets != 0o750 {
		t.Fatalf("after the rolled-back repair runtime is %04o and secrets %04o", data, secrets)
	}
}

// macOS grants an ACL entry without changing the owner or the mode bits, so
// write entries for a standard user on the hook binary, bin/, the gateway
// LaunchDaemon plist and the Claude Code drop-in left status, verify and
// repair green and the entries in place (GAP-0946). status names each path
// and repair removes those entries; a deny entry elsewhere stays. A pkg
// install plans no binaries (the package placed them), and its repair left
// the entries of the hook and gateway binaries in place.
func TestRepairRemovesMacOSACLEntriesThatLetOtherAccountsChangeTheDeployment(t *testing.T) {
	for _, channel := range []string{ChannelPayload, ChannelPackage} {
		t.Run(channel, func(t *testing.T) {
			h := newTestHost(t, "darwin")
			l := h.env.Layout
			install := Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "claudecode")}
			if channel == ChannelPackage {
				staged := install.PayloadDir
				if err := os.MkdirAll(h.env.P(l.BinDir), 0o755); err != nil {
					t.Fatal(err)
				}
				for _, name := range []string{binGateway, binHook, binSensorHelper} {
					if err := h.env.copyFileAtomic(filepath.Join(staged, name), filepath.Join(h.env.P(l.BinDir), name), 0o755, rootOwner()); err != nil {
						t.Fatal(err)
					}
				}
				install.PayloadDir, install.FromPackage, install.Reason = "", true, "package"
			}
			requireOK(t, h.run(install))
			plist := "/Library/LaunchDaemons/" + labelGateway + ".plist"
			dropIn := "/Library/Application Support/ClaudeCode/managed-settings.d/" + enterprisepolicy.DefenseClawDropInName
			writable := map[string]string{
				filepath.Join(l.BinDir, binHook):    "user:dcm-w4h2 allow write,append",
				filepath.Join(l.BinDir, binGateway): "user:dcm-w4h2 allow write,append",
				plist:                               "user:dcm-w4h2 allow write,append",
				dropIn:                              "user:dcm-w4h2 allow write,append",
				l.BinDir:                            "user:dcm-w4h2 allow add_file,delete_child",
			}
			managedDir := h.env.P("/Library/Application Support/ClaudeCode/managed-settings.d")
			denyOnly := h.env.P(l.ConfigDir)
			h.runner.acls = map[string][]string{denyOnly: {"group:everyone deny delete"}, managedDir: {"group:everyone deny list,search"}}
			for canonical, entry := range writable {
				h.runner.acls[h.env.P(canonical)] = []string{"group:everyone deny delete", entry}
			}
			status := h.run(Options{Action: ActionStatus})
			requireError(t, status, codeVerify)
			got := messagesOf(status.Errors, codeVerify)
			if !strings.Contains(got, "deny users access to published machine-policy directories") || !strings.Contains(got, "/ClaudeCode/managed-settings.d") {
				t.Errorf("status does not report the denied managed directory: %s", got)
			}
			for canonical := range writable {
				if !strings.Contains(got, canonical) || !strings.Contains(got, " repair`") {
					t.Errorf("status does not name %s and the repair: %s", canonical, got)
				}
			}
			requireOK(t, h.run(Options{Action: ActionRepair}))
			// Only the harmful entries go; the deny delete entries stay (GAP-0034).
			if h.runner.acls[denyOnly] == nil || h.runner.acls[managedDir] != nil {
				t.Fatalf("after repair the ACL entries are %v, want the deny entry on %s and none on the managed directory", h.runner.acls, l.ConfigDir)
			}
			for canonical := range writable {
				if got := h.runner.acls[h.env.P(canonical)]; !slices.Equal(got, []string{"group:everyone deny delete"}) {
					t.Errorf("after repair %s has the ACL entries %v, want only the deny delete entry", canonical, got)
				}
			}
			requireOK(t, h.run(Options{Action: ActionStatus}))
		})
	}
}

// A recursive read entry for a group of standard users on the install root
// (chmod -R +a "group:staff allow read,..." /opt/cisco/defenseclaw) let every
// user read runtime/device.key, runtime/.env and the lifecycle record while
// status, verify and repair stayed green (GAP-0950). status names the
// private paths and repair removes their entries; on a file every user may
// read anyway, such as the hook binary, a read entry is harmless and stays.
func TestRepairRemovesMacOSACLReadEntriesOnPrivatePaths(t *testing.T) {
	h := newTestHost(t, "darwin")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0")}))
	l := h.env.Layout
	account := h.accounts.accounts[l.ServiceUser]
	secrets := []string{filepath.Join(l.DataDir, "device.key"), filepath.Join(l.DataDir, ".env"), filepath.Join(l.LifecycleDir, deploymentFileName)}
	for _, canonical := range secrets[:2] {
		if err := os.WriteFile(h.env.P(canonical), []byte("state\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		h.owners[h.env.P(canonical)] = [2]int{account.UID, account.GID}
	}
	h.runner.acls = map[string][]string{}
	_ = filepath.WalkDir(h.env.P(l.InstallRoot), func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.Type()&fs.ModeSymlink == 0 {
			h.runner.acls[path] = []string{"group:staff allow read,readattr,readextattr,list,search"}
		}
		return err
	})
	status := h.run(Options{Action: ActionStatus})
	requireError(t, status, codeVerify)
	got := messagesOf(status.Errors, codeVerify)
	for _, canonical := range secrets {
		if !strings.Contains(got, canonical) || !strings.Contains(got, " repair`") {
			t.Errorf("status does not name %s and the repair: %s", canonical, got)
		}
	}
	requireOK(t, h.run(Options{Action: ActionRepair}))
	for _, canonical := range append(secrets, l.DataDir, l.LifecycleDir, l.SecretsDir) {
		if entries := h.runner.acls[h.env.P(canonical)]; entries != nil {
			t.Errorf("after repair %s keeps the ACL entries %v", canonical, entries)
		}
	}
	if h.runner.acls[h.env.P(filepath.Join(l.BinDir, binHook))] == nil {
		t.Errorf("repair removed the read entry of the hook binary, which every user may read")
	}
	requireOK(t, h.run(Options{Action: ActionStatus}))
}

// A deny-read ACL on a published policy file leaves its mode and owner intact
// but prevents the affected user from loading the managed hook.
func TestRepairRemovesMacOSACLDenyReadOnPublishedPolicyFile(t *testing.T) {
	h := newTestHost(t, "darwin")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: machinePolicyConfig(t, h, "claudecode")}))
	dropIn := "/Library/Application Support/ClaudeCode/managed-settings.d/" + enterprisepolicy.DefenseClawDropInName
	rooted := h.env.P(dropIn)
	h.runner.acls = map[string][]string{rooted: {"user:developer deny read"}}

	for _, action := range []string{ActionStatus, ActionVerify} {
		result := h.run(Options{Action: action})
		requireError(t, result, codeVerify)
		if got := messagesOf(result.Errors, codeVerify); !strings.Contains(got, dropIn) || !strings.Contains(got, "deny") {
			t.Errorf("%s did not report the unreadable policy file: %s", action, got)
		}
	}
	requireOK(t, h.run(Options{Action: ActionRepair}))
	if entries := h.runner.acls[rooted]; entries != nil {
		t.Fatalf("repair kept the deny-read ACL: %v", entries)
	}
	writeFreshLedger(t, h)
	requireOK(t, h.run(Options{Action: ActionVerify}))
}
