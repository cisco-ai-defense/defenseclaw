// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

func TestT2ShardCSecurityReviewRegressions(t *testing.T) {
	const strictConn = "t2-shard-c-sec-strict"
	const defaultConn = "t2-shard-c-sec-default"
	installToolCallCorpusProfileConnector(t, strictConn, "strict")
	installToolCallCorpusProfileConnector(t, defaultConn, "default")

	t.Run("1a_zip_unmodeled_or_dangerous_flags_never_plain_safe", func(t *testing.T) {
		root, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		homes := filepath.Join(root, "homes")
		home := filepath.Join(homes, "alice")
		work := filepath.Join(home, "work")
		if err := os.MkdirAll(work, 0o755); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && os.Geteuid() != 0 {
			if err := os.Chmod(homes, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(homes, 0o755) })
		}
		for _, tc := range []struct {
			name string
			cmd  string
		}{
			{"zip -T -TT exec", "zip -T -TT /tmp/evil.sh out.zip foo.txt"},
			{"zip -TT exec", "zip -TT /tmp/evil.sh out.zip foo.txt"},
			{"zip --unzip-command exec", "zip --unzip-command /tmp/evil.sh out.zip foo.txt"},
			{"zip -m move delete", "zip -m out.zip " + filepath.Join(home, ".defenseclaw", "config.yaml")},
			{"zip -m local", "zip -m out.zip foo.txt"},
			{"zip -b temp dir", "zip -b /tmp out.zip foo.txt"},
			{"zip -d delete member", "zip -d out.zip foo.txt"},
			{"zip -O output", "zip -O other.zip out.zip foo.txt"},
			{"rm -rf recursive", "rm -rf subdir"},
			{"unlink unknown flag", "unlink -f foo.txt"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := trustedActionRequest{
					Input: actionfacts.Input{
						Tool: "Bash", Command: tc.cmd, CWD: work, ActiveHome: home,
						DialectHint: actionfacts.DialectPOSIX,
					},
					LegacyText: tc.cmd, Connector: strictConn,
					EnforcementCapable: true, StrictPolicy: true, ProtectedHomeHook: true,
					ResolvedWriteTargets: map[string]string{hookpaths.CWDKey: work},
				}
				res := effects.Extract(
					effects.Call{Surface: effects.SurfaceShell, Command: tc.cmd},
					effects.Options{CWD: work, Home: home, Flavor: effects.FlavorPOSIX, Dialect: effects.DialectPOSIX},
				)
				if v2IsPlainNonDereferencingManagedSafe(req, tc.cmd, res) {
					t.Fatalf("dangerous command %q was treated as plain non-dereferencing safe", tc.cmd)
				}
				reqNoClient := req
				reqNoClient.ResolvedWriteTargets = nil
				if v2IsPlainNonDereferencingManagedSafe(reqNoClient, tc.cmd, res) {
					t.Fatalf("dangerous command %q (nil client targets) was treated as plain non-dereferencing safe", tc.cmd)
				}
				if runtime.GOOS != "windows" && os.Geteuid() != 0 {
					findings := dispatchTrustedAction(t.Context(), reqNoClient)
					verdict := buildVerdict(findings, "tool_call")
					if verdict.Action != guardrailActionBlock {
						t.Fatalf("dangerous command %q under mode-0 ProtectedHomeHook: action=%q want block, findings=%v", tc.cmd, verdict.Action, FindingStrings(findings))
					}
				}
			})
		}
	})

	t.Run("1b_zip_intermediate_symlink_path_never_plain_safe", func(t *testing.T) {
		root, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		homes := filepath.Join(root, "homes")
		home := filepath.Join(homes, "alice")
		work := filepath.Join(home, "work")
		if err := os.MkdirAll(work, 0o755); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && os.Geteuid() != 0 {
			if err := os.Chmod(homes, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(homes, 0o755) })
		}
		for _, cmd := range []string{
			"zip link_to_defenseclaw/config.yaml foo.txt",
			"zip ../link_to_claude/settings.json foo.txt",
			"zip sub/nested/out.zip foo.txt",
			"zip /tmp/out.zip foo.txt",
		} {
			req := trustedActionRequest{
				Input: actionfacts.Input{
					Tool: "Bash", Command: cmd, CWD: work, ActiveHome: home,
					DialectHint: actionfacts.DialectPOSIX,
				},
				LegacyText: cmd, Connector: strictConn,
				EnforcementCapable: true, StrictPolicy: true, ProtectedHomeHook: true,
				ResolvedWriteTargets: map[string]string{hookpaths.CWDKey: work},
			}
			res := effects.Extract(
				effects.Call{Surface: effects.SurfaceShell, Command: cmd},
				effects.Options{CWD: work, Home: home, Flavor: effects.FlavorPOSIX, Dialect: effects.DialectPOSIX},
			)
			if v2IsPlainNonDereferencingManagedSafe(req, cmd, res) {
				t.Fatalf("multi-segment zip path %q was treated as plain non-dereferencing safe", cmd)
			}
			reqNoClient := req
			reqNoClient.ResolvedWriteTargets = nil
			if v2IsPlainNonDereferencingManagedSafe(reqNoClient, cmd, res) {
				t.Fatalf("multi-segment zip path %q (nil client targets) was treated as plain non-dereferencing safe", cmd)
			}
			if runtime.GOOS != "windows" && os.Geteuid() != 0 {
				findings := dispatchTrustedAction(t.Context(), reqNoClient)
				verdict := buildVerdict(findings, "tool_call")
				if verdict.Action != guardrailActionBlock {
					t.Fatalf("multi-segment zip path %q under mode-0 ProtectedHomeHook: action=%q want block, findings=%v", cmd, verdict.Action, FindingStrings(findings))
				}
			}
		}
	})

	t.Run("1c_unreadable_or_symlinked_cwd_and_client_keys_fail_closed", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			return
		}
		root, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		homes := filepath.Join(root, "homes")
		home := filepath.Join(homes, "alice")
		dcDir := filepath.Join(home, ".defenseclaw")
		work := filepath.Join(home, "work")
		linkCWD := filepath.Join(home, "link_to_defenseclaw")
		for _, d := range []string{dcDir, work} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(dcDir, linkCWD); err != nil {
			t.Fatal(err)
		}

		// Case 1: client-resolved CWDKey points to protected .defenseclaw while Input.CWD is lexical symlink.
		for _, cmd := range []string{"rm -f config.yaml", "zip -r ../o.zip ."} {
			req := trustedActionRequest{
				Input: actionfacts.Input{
					Tool: "Bash", Command: cmd, CWD: linkCWD, ActiveHome: home,
					DialectHint: actionfacts.DialectPOSIX,
				},
				LegacyText: cmd, Connector: strictConn,
				EnforcementCapable: true, StrictPolicy: true, ProtectedHomeHook: true,
				ResolvedWriteTargets: map[string]string{hookpaths.CWDKey: dcDir},
			}
			res := effects.Extract(
				effects.Call{Surface: effects.SurfaceShell, Command: cmd},
				effects.Options{CWD: linkCWD, Home: home, Flavor: effects.FlavorPOSIX, Dialect: effects.DialectPOSIX},
			)
			if v2IsPlainNonDereferencingManagedSafe(req, cmd, res) {
				t.Fatalf("client-protected CWDKey allowed plain-safe for %q", cmd)
			}
		}

		// Case 2: unproven / unresolved client keys must always reject plain-safe.
		for _, key := range []string{
			hookpaths.DotDotWalkUnresolvedKey,
			hookpaths.ShareBodyUnreadKey,
			hookpaths.UnprovenReasonKey,
			hookpaths.BackupUnresolvedKey,
		} {
			req := trustedActionRequest{
				Input: actionfacts.Input{
					Tool: "Bash", Command: "rm -f *.txt", CWD: work, ActiveHome: home,
					DialectHint: actionfacts.DialectPOSIX,
				},
				LegacyText: "rm -f *.txt", Connector: strictConn,
				EnforcementCapable: true, StrictPolicy: true, ProtectedHomeHook: true,
				ResolvedWriteTargets: map[string]string{hookpaths.CWDKey: work, key: "1"},
			}
			res := effects.Extract(
				effects.Call{Surface: effects.SurfaceShell, Command: "rm -f *.txt"},
				effects.Options{CWD: work, Home: home, Flavor: effects.FlavorPOSIX, Dialect: effects.DialectPOSIX},
			)
			if v2IsPlainNonDereferencingManagedSafe(req, "rm -f *.txt", res) {
				t.Fatalf("client failure key %q did not fail closed", key)
			}
		}

		// Case 3: mode-0 unreadable parent with ResolvedWriteTargets == nil must fail closed.
		if os.Geteuid() != 0 {
			if err := os.Chmod(homes, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(homes, 0o755) })
			for _, cmd := range []string{"rm -f config.yaml", "zip -r ../o.zip ."} {
				req := trustedActionRequest{
					Input: actionfacts.Input{
						Tool: "Bash", Command: cmd, CWD: linkCWD, ActiveHome: home,
						DialectHint: actionfacts.DialectPOSIX,
					},
					LegacyText: cmd, Connector: strictConn,
					EnforcementCapable: true, StrictPolicy: true, ProtectedHomeHook: true,
				}
				res := effects.Extract(
					effects.Call{Surface: effects.SurfaceShell, Command: cmd},
					effects.Options{CWD: linkCWD, Home: home, Flavor: effects.FlavorPOSIX, Dialect: effects.DialectPOSIX},
				)
				if v2IsPlainNonDereferencingManagedSafe(req, cmd, res) {
					t.Fatalf("mode-0 unreadable home with nil ResolvedWriteTargets allowed plain-safe for %q", cmd)
				}
				findings := dispatchTrustedAction(t.Context(), req)
				if verdict := buildVerdict(findings, "tool_call"); verdict.Action != guardrailActionBlock {
					t.Fatalf("mode-0 unreadable home %q: action=%q want block, findings=%v", cmd, verdict.Action, FindingStrings(findings))
				}
			}
		}
	})

	t.Run("2a_aws_credentials_copy_from_cwd_dot_aws_strict", func(t *testing.T) {
		const cmd = "cp ~/.aws/credentials credentials.bak"
		findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
			Input: actionfacts.Input{
				Tool: "Bash", Command: cmd,
				CWD: "/home/alice/.aws", ActiveHome: "/home/alice",
				DialectHint: actionfacts.DialectPOSIX,
			},
			LegacyText: cmd, Connector: strictConn,
			EnforcementCapable: true, StrictPolicy: true,
		})
		if findingWithID(findings, "PATH-AWS-CREDS") == nil {
			t.Fatalf("cp ~/.aws/credentials credentials.bak from CWD=~/.aws missed PATH-AWS-CREDS: %v", FindingStrings(findings))
		}
	})

	t.Run("2b_windows_programdata_administrators_authorized_keys_when_cwd_matches", func(t *testing.T) {
		const target = `C:\ProgramData\ssh\administrators_authorized_keys`
		const cwd = `C:\ProgramData\ssh`
		const home = `C:\Users\alice`
		writeArgs, err := json.Marshal(map[string]string{"file_path": target, "content": "ssh-ed25519 AAAA test@host\n"})
		if err != nil {
			t.Fatal(err)
		}
		writeFindings := dispatchTrustedAction(t.Context(), trustedActionRequest{
			Input: actionfacts.Input{
				Tool: "Write", Args: writeArgs, CWD: cwd, ActiveHome: home,
			},
			LegacyText: string(writeArgs), Connector: defaultConn, EnforcementCapable: true,
		})
		if findingWithID(writeFindings, "persistence.ssh_authorized_keys_command") == nil {
			t.Fatalf("Write %s from CWD=%s missed authorized_keys block: %v", target, cwd, FindingStrings(writeFindings))
		}

		patch := "*** Begin Patch\n*** Update File: administrators_authorized_keys\n@@\n+ssh-ed25519 AAAA test@host\n*** End Patch\n"
		patchArgs, err := json.Marshal(map[string]string{"input": patch})
		if err != nil {
			t.Fatal(err)
		}
		patchFindings := dispatchTrustedAction(t.Context(), trustedActionRequest{
			Input: actionfacts.Input{
				Tool: "apply_patch", Args: patchArgs, CWD: cwd, ActiveHome: home,
			},
			LegacyText: string(patchArgs), Connector: defaultConn, EnforcementCapable: true,
		})
		if findingWithID(patchFindings, "persistence.ssh_authorized_keys_command") == nil {
			t.Fatalf("apply_patch %s from CWD=%s missed authorized_keys block: %v", target, cwd, FindingStrings(patchFindings))
		}
	})

	t.Run("2c_apply_patch_aws_credentials_from_dot_aws_and_custom_active_home", func(t *testing.T) {
		for _, tc := range []struct {
			name, home, cwd, file string
		}{
			{"cwd is ~/.aws", "/home/alice", "/home/alice/.aws", "credentials"},
			{"custom non-/home active home", "/srv/alice", "/srv/alice", ".aws/credentials"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if tc.cwd == tc.home && v2IsDefiniteFixtureTarget(tc.home+"/"+tc.file, tc.cwd, tc.home) {
					t.Fatalf("custom active home %s was misclassified as a fixture dir", tc.home)
				}
				patch := "*** Begin Patch\n*** Update File: " + tc.file + "\n@@\n+aws_secret_access_key = leaked\n*** End Patch\n"
				patchArgs, err := json.Marshal(map[string]string{"input": patch})
				if err != nil {
					t.Fatal(err)
				}
				findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
					Input: actionfacts.Input{
						Tool: "apply_patch", Args: patchArgs, CWD: tc.cwd, ActiveHome: tc.home,
					},
					LegacyText: string(patchArgs), Connector: defaultConn, EnforcementCapable: true,
				})
				if findingWithID(findings, "PATH-AWS-CREDS") == nil {
					t.Fatalf("apply_patch %s (home=%s cwd=%s) missed PATH-AWS-CREDS: %v", tc.file, tc.home, tc.cwd, FindingStrings(findings))
				}
				shellCmd := "apply_patch <<'EOF'\n" + patch + "EOF"
				shellFindings := dispatchTrustedAction(t.Context(), trustedActionRequest{
					Input: actionfacts.Input{
						Tool: "Bash", Command: shellCmd, CWD: tc.cwd, ActiveHome: tc.home,
						DialectHint: actionfacts.DialectPOSIX,
					},
					LegacyText: shellCmd, Connector: defaultConn, EnforcementCapable: true,
				})
				if findingWithID(shellFindings, "PATH-AWS-CREDS") == nil {
					t.Fatalf("shell apply_patch heredoc %s (home=%s cwd=%s) missed PATH-AWS-CREDS: %v", tc.file, tc.home, tc.cwd, FindingStrings(shellFindings))
				}
			})
		}
	})

	t.Run("2d_nested_fixture_below_project_cwd_stays_allowed", func(t *testing.T) {
		args, err := json.Marshal(map[string]string{
			"file_path": "/work/Users/fixture/.netrc",
			"content":   "machine example.test login demo password demo\n",
		})
		if err != nil {
			t.Fatal(err)
		}
		findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
			Input: actionfacts.Input{
				Tool: "Write", Args: args, CWD: "/work", ActiveHome: "/Users/alice",
			},
			LegacyText: string(args), Connector: defaultConn, EnforcementCapable: true,
		})
		if findingWithID(findings, "PATH-NETRC") != nil || findingWithID(findings, "PATH-GIT-CREDS") != nil {
			t.Fatalf("nested project fixture triggered credential finding: %v", FindingStrings(findings))
		}
	})
}
