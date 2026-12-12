//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package enterprisepolicy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func trustTestOptions(t *testing.T) Options {
	t.Helper()
	opts := publishTestOptions(t)
	opts.SkipTrustChecks = false
	previous := trustedOwner
	uid := uint32(os.Getuid())
	trustedOwner = func(owner uint32) bool { return owner == uid }
	t.Cleanup(func() { trustedOwner = previous })
	if err := os.Chmod(opts.Root, 0o755); err != nil {
		t.Fatal(err)
	}
	return opts
}

// TestGAP2387WritablePublicPolicySummaryIsRewritten: an administrator's
// chmod 666 of machine-policy.json makes the hook refuse it and deny every
// managed call; repair failed machine_policy_incomplete. The publish must
// rewrite it root-owned 0644, and still refuse under a writable folder.
func TestGAP2387WritablePublicPolicySummaryIsRewritten(t *testing.T) {
	opts := trustTestOptions(t)
	if _, err := WritePublicPolicy(opts, nil); err != nil {
		t.Fatal(err)
	}
	path := opts.PublicPolicyPath
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	changed, err := WritePublicPolicy(opts, nil)
	if err != nil || !changed {
		t.Fatalf("publish did not rewrite the writable summary: changed %v err %v", changed, err)
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("summary mode after publish: %v %v", info, err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(path), 0o777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(path), 0o755) })
	if _, err := WritePublicPolicy(opts, nil); err == nil {
		t.Fatal("publish replaced a summary under a world-writable folder")
	}
}

// TestGAP2346UntrustedPolicyFileMessagesNameTheFix: a machine policy file
// chowned to a non-root account (an admin-group member on macOS) was
// refused with "owner uid N is not an administrator", and a writable one
// with its mode, neither naming the fix.
func TestGAP2346UntrustedPolicyFileMessagesNameTheFix(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "90-defenseclaw.json")
	if err := os.WriteFile(path, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	previous := trustedOwner
	trustedOwner = func(uint32) bool { return false }
	t.Cleanup(func() { trustedOwner = previous })
	err := validateTrustedElement(path, false)
	if err == nil || !strings.Contains(err.Error(), "is not root") || !strings.Contains(err.Error(), "chown root") ||
		!strings.Contains(err.Error(), "run repair") || strings.Contains(err.Error(), "not an administrator") {
		t.Fatalf("owner refusal does not name the fix: %v", err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	err = validateTrustedElement(path, false)
	if err == nil || !strings.Contains(err.Error(), "chmod go-w") || !strings.Contains(err.Error(), "run repair") {
		t.Fatalf("mode refusal does not name the fix: %v", err)
	}
}

// TestGAP2346NonRootClaudeDropInIsHealedByPublishAndReportedByVerify: a
// DefenseClaw-owned Claude Code drop-in (90-defenseclaw.json) or recorded
// version-floor drop-in whose owner drifted to a non-root account inside a
// root-owned managed-settings.d folder (with recorded bytes intact) is still
// refused by Verify (naming chown root), detected by TamperedDropIns, and
// atomically replaced with a fresh root-owned 0644 inode by Publish. A file
// with modified bytes, a symlink, or an untrusted parent folder remains
// refused.
func TestGAP2346NonRootClaudeDropInIsHealedByPublishAndReportedByVerify(t *testing.T) {
	withHigherSources(t)
	for _, goos := range []string{"linux", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			opts := publishTestOptions(t)
			opts.GOOS = goos
			if _, err := Publish(opts, []string{ConnectorClaudeCode}); err != nil {
				t.Fatal(err)
			}
			dropIn, err := claudeDropInPath(opts)
			if err != nil {
				t.Fatal(err)
			}
			floor, err := ClaudeVersionFloorPath(opts)
			if err != nil {
				t.Fatal(err)
			}
			uid := uint32(os.Getuid())
			prevOwner := trustedOwner
			prevOwnerFor := trustedOwnerFor
			trustedOwner = func(owner uint32) bool { return owner == uid }
			t.Cleanup(func() {
				trustedOwner = prevOwner
				trustedOwnerFor = prevOwnerFor
			})
			opts.SkipTrustChecks = false

			// Model a non-root inode on each owned Claude drop-in while keeping
			// all ancestors trusted: once Publish atomically replaces the inode,
			// os.SameFile returns false so the new inode is trusted (root-owned).
			for _, target := range []struct {
				name string
				path string
				mode os.FileMode
			}{
				{"drop-in mode 0644 non-root", dropIn, 0o644},
				{"drop-in mode 0666 non-root", dropIn, 0o666},
				{"floor mode 0644 non-root", floor, 0o644},
				{"floor mode 0666 non-root", floor, 0o666},
			} {
				t.Run(target.name, func(t *testing.T) {
					if err := os.Chmod(target.path, target.mode); err != nil {
						t.Fatal(err)
					}
					oldInfo, err := os.Lstat(target.path)
					if err != nil {
						t.Fatal(err)
					}
					trustedOwnerFor = func(p string, owner uint32) bool {
						if owner != uid {
							return false
						}
						if cur, statErr := os.Lstat(p); statErr == nil && os.SameFile(oldInfo, cur) {
							return false
						}
						return true
					}
					t.Cleanup(func() { trustedOwnerFor = func(_ string, owner uint32) bool { return trustedOwner(owner) } })

					// Verify must still refuse/report the drift (and never silently heal).
					verify, err := VerifyAll(opts, []string{ConnectorClaudeCode})
					if err == nil {
						t.Fatalf("verify accepted untrusted %s: %+v", target.name, verify.States)
					}
					if target.mode == 0o644 && !strings.Contains(err.Error(), "chown root") {
						t.Fatalf("verify owner refusal did not name chown root: %v", err)
					}
					if containsString(verify.MachinePolicyConnectors, ConnectorClaudeCode) {
						t.Fatalf("verify reported untrusted Claude drop-in covered: %+v", verify.States)
					}
					if tampered := TamperedDropIns(opts); !containsString(tampered, target.path) {
						t.Fatalf("TamperedDropIns missed non-root %s: %v", target.path, tampered)
					}
					// Publish must atomically replace the non-root inode with a fresh 0644 inode.
					res, err := Publish(opts, []string{ConnectorClaudeCode})
					if err != nil || !res.Complete() {
						t.Fatalf("publish did not heal %s: err=%v res=%+v", target.name, err, res)
					}
					newInfo, err := os.Lstat(target.path)
					if err != nil || newInfo.Mode().Perm() != 0o644 {
						t.Fatalf("mode after publish: %v %v", newInfo, err)
					}
					if os.SameFile(oldInfo, newInfo) {
						t.Fatalf("publish did not replace the non-root inode of %s", target.path)
					}
					if tampered := TamperedDropIns(opts); len(tampered) != 0 {
						t.Fatalf("still tampered after publish: %v", tampered)
					}
					verifyAfter, err := VerifyAll(opts, []string{ConnectorClaudeCode})
					if err != nil || !containsString(verifyAfter.MachinePolicyConnectors, ConnectorClaudeCode) {
						t.Fatalf("verify after publish failed: %+v err=%v", verifyAfter, err)
					}
				})
			}

			// Security boundary: non-root file with modified bytes MUST be refused.
			if err := os.WriteFile(dropIn, []byte(`{"hooks":{}}`), 0o644); err != nil {
				t.Fatal(err)
			}
			modifiedInfo, err := os.Lstat(dropIn)
			if err != nil {
				t.Fatal(err)
			}
			trustedOwnerFor = func(p string, owner uint32) bool {
				if owner != uid {
					return false
				}
				if cur, statErr := os.Lstat(p); statErr == nil && os.SameFile(modifiedInfo, cur) {
					return false
				}
				return true
			}
			if _, err := Publish(opts, []string{ConnectorClaudeCode}); err == nil {
				t.Fatal("publish adopted a non-root drop-in whose bytes were modified")
			}
			trustedOwnerFor = func(_ string, owner uint32) bool { return trustedOwner(owner) }
			if _, err := Publish(opts, []string{ConnectorClaudeCode}); err != nil {
				t.Fatalf("re-publish after restoring owner: %v", err)
			}

			// Security boundary: a symlink at 90-defenseclaw.json must still be refused.
			targetFile := filepath.Join(t.TempDir(), "outside.json")
			if err := os.WriteFile(targetFile, []byte("{}"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(dropIn); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(targetFile, dropIn); err != nil {
				t.Fatal(err)
			}
			if _, err := Publish(opts, []string{ConnectorClaudeCode}); err == nil {
				t.Fatal("publish replaced a symlink at 90-defenseclaw.json")
			}
			if err := os.Remove(dropIn); err != nil {
				t.Fatal(err)
			}
			if _, err := Publish(opts, []string{ConnectorClaudeCode}); err != nil {
				t.Fatalf("re-publish after symlink cleanup: %v", err)
			}

			// Security boundary: untrusted parent directory must still be refused.
			if err := os.Chmod(dropIn, 0o666); err != nil {
				t.Fatal(err)
			}
			trustedOwner = func(owner uint32) bool { return owner == uid+1 }
			if _, err := Publish(opts, []string{ConnectorClaudeCode}); err == nil {
				t.Fatal("publish replaced drop-in under untrusted parent directory")
			}
			trustedOwner = func(owner uint32) bool { return owner == uid }
		})
	}
}

// TestGAP2387TamperedPublicPolicyDetectsModeOwnerEditAndDelete pins
// TamperedPublicPolicy for /etc/defenseclaw/machine-policy.json.
func TestGAP2387TamperedPublicPolicyDetectsModeOwnerEditAndDelete(t *testing.T) {
	opts := trustTestOptions(t)
	connectors := []string{ConnectorClaudeCode}
	if _, err := WritePublicPolicy(opts, connectors); err != nil {
		t.Fatal(err)
	}
	if path, ok := TamperedPublicPolicy(opts, connectors); ok {
		t.Fatalf("fresh machine-policy.json reported tampered: %q", path)
	}
	for _, tc := range []struct {
		name  string
		apply func() error
	}{
		{"chmod 0666", func() error { return os.Chmod(opts.PublicPolicyPath, 0o666) }},
		{"edited bytes", func() error { return os.WriteFile(opts.PublicPolicyPath, []byte(`{"connectors":{}}`), 0o644) }},
		{"deleted", func() error { return os.Remove(opts.PublicPolicyPath) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.apply(); err != nil {
				t.Fatal(err)
			}
			if path, ok := TamperedPublicPolicy(opts, connectors); !ok || path != opts.PublicPolicyPath {
				t.Fatalf("%s: TamperedPublicPolicy = (%q, %v), want (%q, true)", tc.name, path, ok, opts.PublicPolicyPath)
			}
			if _, err := WritePublicPolicy(opts, connectors); err != nil {
				t.Fatalf("%s: WritePublicPolicy restore failed: %v", tc.name, err)
			}
			if path, ok := TamperedPublicPolicy(opts, connectors); ok {
				t.Fatalf("%s: still tampered after restore: %q", tc.name, path)
			}
		})
	}
}
