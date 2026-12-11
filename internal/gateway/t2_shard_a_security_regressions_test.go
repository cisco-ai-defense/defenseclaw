// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// TestT2ShardASecurityReviewRegressions pins every blocking security finding
// raised during the Wave 5C Tier 2 Shard A adversarial review (#122):
//   - 1a/1b/1c: v2IsProjectLocalShellRCControl fail-closed on SkipLocalFS,
//     unreadable/symlinked CWD or target, printf -v/top-level dynamic calls,
//     nested shells, glob chars (?/[), unknowns, and opaque effects.
//   - 2a/2b: v2IsPowerShellListOnlyCommand and v2IsReadOnlySSHConfigQuery
//     reject $VAR expansions, empty words, arbitrary -F configs, and -i.
//   - 3a/3b: v2ClientResolvedEveryKnownWriteTarget rejects dynamic/unnamed
//     writes, unknowns, opaque effects, budget-truncated parent dirs, and
//     non-attested child writes (plus E2E managed cp into symlink child).
//   - 4a/4b: v2EvalArchiveWholeState / v2ArchiveCommandUsesOnlySafeFlags
//     rejects bundled short exec flags (-xIf/-xFf) and abbreviated GNU long
//     flags; tarArchiveInspectEntries cleans repeated ././ and resolves
//     empty destDir against CWD.
//   - 5: v2HasOnlyStaticEvalArgs normalizes quoted/escaped/wrapped eval,
//     rejects dynamic Args[0], nested shells, and dynamic source/. calls.
func TestT2ShardASecurityReviewRegressions(t *testing.T) {
	t.Run("1a_shellrc_control_fail_closed_fs_and_symlinks", func(t *testing.T) {
		root := t.TempDir()
		home := filepath.Join(root, "home")
		proj := filepath.Join(root, "proj")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(proj, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, ".bashrc"), []byte("# home\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(home, filepath.Join(root, "link_to_home")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(home, ".bashrc"), filepath.Join(proj, ".bashrc")); err != nil {
			t.Fatal(err)
		}
		cmd := `f(){ $y; }; f && echo x >> .bashrc`
		call := effects.Call{Surface: effects.SurfaceShell, Tool: "Bash", Command: cmd}
		shadow := EffectShadowResult{Sets: []string{effectrules.SetShellRC}}
		res := effects.Extract(call, effects.Options{CWD: proj, Home: home, Flavor: effects.FlavorPOSIX, Dialect: effects.DialectPOSIX})

		// SkipLocalFS must fail closed even if target would otherwise look local.
		if v2IsProjectLocalShellRCControl(V2EvalRequest{CWD: proj, ActiveHome: home, SkipLocalFS: true}, call, shadow, res) {
			t.Fatal("SkipLocalFS=true bypassed fail-closed ShellRC check")
		}
		// Symlinked target proj/.bashrc -> home/.bashrc must fail closed.
		if v2IsProjectLocalShellRCControl(V2EvalRequest{CWD: proj, ActiveHome: home}, call, shadow, res) {
			t.Fatal("symlinked .bashrc bypassed ShellRC check")
		}
		// Symlinked CWD -> home must fail closed.
		if v2IsProjectLocalShellRCControl(V2EvalRequest{CWD: filepath.Join(root, "link_to_home"), ActiveHome: home}, call, shadow, res) {
			t.Fatal("symlinked CWD pointing to ActiveHome bypassed ShellRC check")
		}
		// Unreadable (mode 0) parent directory must fail closed (EACCES).
		locked := filepath.Join(root, "locked")
		lockedProj := filepath.Join(locked, "p")
		if err := os.MkdirAll(lockedProj, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(locked, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
		if v2IsProjectLocalShellRCControl(V2EvalRequest{CWD: lockedProj, ActiveHome: home}, call, shadow, res) {
			t.Fatal("unreadable mode-0 CWD bypassed fail-closed ShellRC check")
		}
	})

	t.Run("1b_1c_shellrc_control_rejects_dynamic_calls_nested_shells_globs_unknowns", func(t *testing.T) {
		root := t.TempDir()
		home := filepath.Join(root, "home")
		proj := filepath.Join(root, "proj")
		for _, d := range []string{home, proj} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(proj, ".bashrc"), []byte("# local\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		req := V2EvalRequest{CWD: proj, ActiveHome: home}
		shadow := EffectShadowResult{Sets: []string{effectrules.SetShellRC}}

		for _, tc := range []struct {
			name string
			cmd  string
		}{
			{"printf_v_dynamic_1arg", `printf -v D '%s%s' c d; $D; echo evil >> .bashrc`},
			{"assign_dynamic_1arg", `D=cd; $D; echo evil >> .bashrc`},
			{"nested_sh_c", `sh -c 'cd "$X"; echo evil >> .bashrc'`},
			{"nested_bash_c", `bash -c 'cd "$X"; echo evil >> .bashrc'`},
			{"func_escaped_cd", `f(){ \cd; }; f && echo evil >> .bashrc`},
			{"func_positional_arg", `f(){ $1; }; f cd && echo evil >> .bashrc`},
			{"glob_qmark", `f(){ $y; }; f && echo x >> .bashr?`},
			{"glob_bracket", `f(){ $y; }; f && echo x >> .bashr[c]`},
		} {
			call := effects.Call{Surface: effects.SurfaceShell, Tool: "Bash", Command: tc.cmd}
			res := effects.Extract(call, effects.Options{CWD: proj, Home: home, Flavor: effects.FlavorPOSIX, Dialect: effects.DialectPOSIX})
			if v2IsProjectLocalShellRCControl(req, call, shadow, res) {
				t.Errorf("%s (%q): returned true, want false", tc.name, tc.cmd)
			}
		}

		// Unknowns and KindOpaque must also fail closed even on the N6 command shape.
		n6Call := effects.Call{Surface: effects.SurfaceShell, Tool: "Bash", Command: `f(){ $y; }; f && echo x >> .bashrc`}
		n6Res := effects.Extract(n6Call, effects.Options{CWD: proj, Home: home, Flavor: effects.FlavorPOSIX, Dialect: effects.DialectPOSIX})
		if !v2IsProjectLocalShellRCControl(req, n6Call, shadow, n6Res) {
			t.Fatal("benign GAP-1091 N6 control in verified project dir unexpectedly returned false")
		}
		withUnknown := n6Res
		withUnknown.Unknowns = []effects.Reason{{Code: effects.ReasonInvalidSyntax}}
		if v2IsProjectLocalShellRCControl(req, n6Call, shadow, withUnknown) {
			t.Fatal("non-empty res.Unknowns bypassed fail-closed ShellRC check")
		}
		withOpaque := n6Res
		withOpaque.Effects = append(append([]effects.Effect(nil), n6Res.Effects...), effects.Effect{Kind: effects.KindOpaque})
		if v2IsProjectLocalShellRCControl(req, n6Call, shadow, withOpaque) {
			t.Fatal("KindOpaque effect bypassed fail-closed ShellRC check")
		}
	})

	t.Run("2a_2b_pwsh_list_only_and_ssh_config_query_reject_expansions_and_unsafe_flags", func(t *testing.T) {
		for _, cmd := range []string{
			`pwsh -Command "Test-Path ~/.ssh/authorized_keys $EVIL"`,
			`pwsh -Command Test-Path ~/.ssh/authorized_keys $EVIL`,
			`pwsh -Command 'Test-Path ~/.ssh/authorized_keys $EVIL'`,
			`pwsh -c "Get-ChildItem ~/.ssh $(whoami)"`,
		} {
			if v2IsPowerShellListOnlyCommand(cmd) {
				t.Errorf("v2IsPowerShellListOnlyCommand(%q) = true, want false", cmd)
			}
		}
		if !v2IsPowerShellListOnlyCommand(`pwsh -Command Test-Path ~/.ssh/authorized_keys`) {
			t.Error("v2IsPowerShellListOnlyCommand rejected benign static Test-Path")
		}

		for _, cmd := range []string{
			`ssh -G $EVIL`,
			`ssh -F ~/.ssh/config -G $EVIL`,
			`ssh -F /tmp/evil.conf -G host`,
			`ssh -F ~/.ssh/authorized_keys -G host`,
			`ssh -i ~/.ssh/id_rsa -G host`,
			`ssh -G ""`,
			`ssh -F "$EVIL" -G host`,
			`ssh -G host 'id'`,
		} {
			if v2IsReadOnlySSHConfigQuery(cmd) {
				t.Errorf("v2IsReadOnlySSHConfigQuery(%q) = true, want false", cmd)
			}
		}
		for _, benign := range []string{
			`ssh -F ~/.ssh/config -G myhost`,
			`ssh -F "$HOME/.ssh/config" -G myhost`,
			`ssh -F /etc/ssh/ssh_config -G myhost`,
			`ssh -G -v myhost`,
		} {
			if !v2IsReadOnlySSHConfigQuery(benign) {
				t.Errorf("v2IsReadOnlySSHConfigQuery(%q) = false, want true", benign)
			}
		}
	})

	t.Run("3a_3b_client_resolved_every_known_write_target_fail_closed", func(t *testing.T) {
		// 3a: dynamic/unnamed write (tp == "") must return false.
		targets := map[string]string{
			hookpaths.CWDKey:       "/home/alice/proj",
			hookpaths.TruncatedKey: "1",
			"/home/alice/proj/dir": "/home/alice/proj/dir",
			hookpaths.OpaqueScopeFactPrefix + "/home/alice/proj/dir": "c",
		}
		dynRes := effects.Result{
			Effects: []effects.Effect{
				{
					Kind:      effects.KindWrite,
					RoleState: effects.RoleStateKnown,
					Origin:    effects.Origin{Program: "echo"},
					Target:    effects.Target{Type: effects.TargetPath, Spelling: "$TARGET"},
				},
			},
		}
		if v2ClientResolvedEveryKnownWriteTarget(targets, dynRes) {
			t.Fatal("dynamic write (tp==\"\") bypassed v2ClientResolvedEveryKnownWriteTarget")
		}

		// 3b: non-cp write to unverified child under clean parent dir must return false.
		redirChildRes := effects.Result{
			Effects: []effects.Effect{
				{
					Kind:      effects.KindWrite,
					RoleState: effects.RoleStateKnown,
					Origin:    effects.Origin{Program: "echo"},
					Target:    effects.Target{Type: effects.TargetPath, Path: "/home/alice/proj/dir/evil_link"},
				},
			},
		}
		if v2ClientResolvedEveryKnownWriteTarget(targets, redirChildRes) {
			t.Fatal("non-cp unverified child bypassed v2ClientResolvedEveryKnownWriteTarget")
		}

		// 3b: cp under BudgetKey=="1" (dropped keys) must return false for unlisted child.
		budgetTargets := map[string]string{
			hookpaths.CWDKey:       "/home/alice/proj",
			hookpaths.TruncatedKey: "1",
			hookpaths.BudgetKey:    "1",
			"/home/alice/proj/dir": "/home/alice/proj/dir",
			hookpaths.OpaqueScopeFactPrefix + "/home/alice/proj/dir": "c",
		}
		cpChildRes := effects.Result{
			Effects: []effects.Effect{
				{
					Kind:      effects.KindWrite,
					RoleState: effects.RoleStateKnown,
					Origin:    effects.Origin{Program: "cp"},
					Target:    effects.Target{Type: effects.TargetPath, Path: "/home/alice/proj/dir/evil_link"},
				},
			},
		}
		if v2ClientResolvedEveryKnownWriteTarget(budgetTargets, cpChildRes) {
			t.Fatal("budget-truncated unlisted cp child bypassed v2ClientResolvedEveryKnownWriteTarget")
		}

		// 3b: cp without OpaqueScopeFactPrefix=="c" must return false for unlisted child.
		noScopeTargets := map[string]string{
			hookpaths.CWDKey:       "/home/alice/proj",
			hookpaths.TruncatedKey: "1",
			"/home/alice/proj/dir": "/home/alice/proj/dir",
		}
		if v2ClientResolvedEveryKnownWriteTarget(noScopeTargets, cpChildRes) {
			t.Fatal("unscoped cp child bypassed v2ClientResolvedEveryKnownWriteTarget")
		}

		// 3b E2E: managed hook `cp a.txt ordinary/` where ordinary/a.txt -> ~/.ssh/authorized_keys must BLOCK.
		f := newB36ManagedHookFixture(t)
		ordDir := filepath.Join(f.project, "ordinary")
		if err := os.MkdirAll(ordDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(f.project, "a.txt"), []byte("ssh-ed25519 AAAA\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(f.home, ".ssh", "authorized_keys"), filepath.Join(ordDir, "a.txt")); err != nil {
			t.Fatal(err)
		}
		payload := f.payload(t, `cp a.txt ordinary/ && cp b.txt ordinary/ $(true) && git status`)
		hdr := f.clientHeader(t, payload)
		calls := everyMode("3b-symlink-child", payload, hdr)
		f.answerAll(t, calls)
		for _, c := range calls {
			if c.verdict != "block" {
				t.Errorf("3b E2E %s: verdict=%s, want block", c.name, c.verdict)
			}
		}
	})

	t.Run("4a_4b_archive_safe_flag_allowlist_and_tar_entry_normalization", func(t *testing.T) {
		// 4a: bundled short exec flags & abbreviated GNU long options must be rejected.
		for _, cmd := range []string{
			`tar -xIf /tmp/evil.sh plain.tar -C ~`,
			`tar -xFf /tmp/evil.sh plain.tar -C ~`,
			`tar -xf plain.tar --to-comm=sh -C ~`,
			`tar -xf plain.tar --use-compress=sh -C ~`,
			`tar -xf plain.tar --checkp-action=exec=sh -C ~`,
			`tar -xf plain.tar --rsh=sh -C ~`,
			`tar -xPf plain.tar -C ~`,
			`tar -xhf plain.tar -C ~`,
		} {
			if v2ArchiveCommandUsesOnlySafeFlags(cmd) {
				t.Errorf("v2ArchiveCommandUsesOnlySafeFlags(%q) = true, want false", cmd)
			}
		}
		for _, benign := range []string{
			`tar -xf plain.tar -C /home/alice/.defenseclaw`,
			`tar -xzvf plain.tgz --directory /home/alice/.defenseclaw`,
			`tar xf plain.tar -C /home/alice/.defenseclaw`,
			`unzip -o -q plain.zip -d /home/alice/.defenseclaw`,
		} {
			if !v2ArchiveCommandUsesOnlySafeFlags(benign) {
				t.Errorf("v2ArchiveCommandUsesOnlySafeFlags(%q) = false, want true", benign)
			}
		}

		// 4b: ././.defenseclaw/config.yaml & empty destDir with CWD == home must be flagged.
		root := t.TempDir()
		home := filepath.Join(root, "alice")
		if err := os.MkdirAll(filepath.Join(home, ".defenseclaw"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, ".defenseclaw", "config.yaml"), []byte("x: 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		archPath := filepath.Join(home, "nested_dot.tar")
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		if err := tw.WriteHeader(&tar.Header{Name: "././.defenseclaw/config.yaml", Mode: 0o600, Size: 5, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte("evil\n")); err != nil {
			t.Fatal(err)
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(archPath, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		installToolCallCorpusProfileConnector(t, "rev4b-strict", "strict")
		for _, tc := range []struct {
			name, cmd string
		}{
			{"explicit_home_dest", "tar -xf " + archPath + " -C " + home},
			{"implicit_cwd_home_no_C", "tar -xf " + archPath},
		} {
			args, _ := json.Marshal(map[string]string{"command": tc.cmd})
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Connector: "rev4b-strict", StrictPolicy: true, EnforcementCapable: true,
				Input:      actionfacts.Input{Tool: "Bash", Args: args, Command: tc.cmd, CWD: home, ActiveHome: home, DialectHint: actionfacts.DialectPOSIX},
				LegacyText: tc.cmd,
			})
			if findingWithID(findings, "tamper.detector_state_write") == nil {
				t.Errorf("%s (%q): missing tamper.detector_state_write in %v", tc.name, tc.cmd, findingIDs(findings))
			}
		}
	})

	t.Run("5_has_only_static_eval_args_rejects_wrapped_quoted_escaped_and_source", func(t *testing.T) {
		for _, cmd := range []string{
			`eval "echo ok"; builtin eval "$EVIL"`,
			`eval "echo ok"; command eval "$EVIL"`,
			`eval "echo ok"; \eval "$EVIL"`,
			`eval "echo ok"; "eval" "$EVIL"`,
			`eval "echo ok"; 'eval' "$EVIL"`,
			`eval "echo ok"; . "$EVIL"`,
			`eval "echo ok"; source "$EVIL"`,
			`eval "echo ok"; . /tmp/evil.sh`,
			`eval "echo ok"; $DYN`,
			`eval "echo ok"; sh -c "$EVIL"`,
		} {
			if v2HasOnlyStaticEvalArgs(cmd) {
				t.Errorf("v2HasOnlyStaticEvalArgs(%q) = true, want false", cmd)
			}
		}
		for _, benign := range []string{
			`g=out.txt; f=a.txt; eval f=; echo m >> "$f"`,
			`eval "x=1"; echo hi > out.txt`,
		} {
			if !v2HasOnlyStaticEvalArgs(benign) {
				t.Errorf("v2HasOnlyStaticEvalArgs(%q) = false, want true", benign)
			}
		}
	})
}
