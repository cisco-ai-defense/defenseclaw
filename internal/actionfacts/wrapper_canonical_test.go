// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"slices"
	"testing"

	"mvdan.cc/sh/v3/syntax"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
)

func TestUnwrapCanonicalWrapperCommandSinglePassEquivalence(t *testing.T) {
	cases := []struct {
		name      string
		command   string
		wantExact string
		wantHasEx bool
		wantAny   string
		wantHasAn bool
		wantRaise string
		wantDir   string
		wantHasRa bool
		wantExec  string
		wantHasEc bool
		wantLogin string
		wantHasLo bool
	}{
		{
			name:    "plain_benign_fast_path_skips_parse",
			command: "git status --short",
		},
		{
			name:      "exact_prefix_chain_all_wrappers",
			command:   "nice -n 5 nohup timeout 10 stdbuf -o0 ionice -c3 taskset 1 chrt -i 0 setsid caffeinate -i doas -n sudo -u root env X=1 curl https://example.com",
			wantExact: "curl https://example.com",
			wantHasEx: true,
			wantAny:   "curl https://example.com",
			wantHasAn: true,
		},
		{
			name:      "env_chdir_writer_only",
			command:   "env -C /tmp cp a.txt b.txt",
			wantAny:   "( cd '/tmp' && cp a.txt b.txt )",
			wantHasAn: true,
		},
		{
			name:      "runuser_raise_only_with_chdir",
			command:   "runuser -u root -- env -C /var/tmp cat ~/.ssh/id_rsa",
			wantRaise: "cat ~/.ssh/id_rsa",
			wantDir:   "/var/tmp",
			wantHasRa: true,
		},
		{
			name:      "bare_exec_raise_only",
			command:   "exec cat /etc/passwd",
			wantAny:   "cat /etc/passwd",
			wantHasAn: true,
			wantExec:  "cat /etc/passwd",
			wantHasEc: true,
		},
		{
			name:      "login_shell_tee_raise_only",
			command:   "bash -lc 'tee /tmp/a/../b'",
			wantAny:   "sh -c 'tee /tmp/a/../b'",
			wantHasAn: true,
			wantLogin: "bash -c 'tee /tmp/a/../b'",
			wantHasLo: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan := UnwrapCanonicalWrapperCommand(tc.command)
			if tc.name == "plain_benign_fast_path_skips_parse" && plan.File != nil {
				t.Fatalf("expected fast-path to skip parse for %q", tc.command)
			}
			ex, hasEx, _ := plan.ExactTwin()
			if hasEx != tc.wantHasEx || ex != tc.wantExact {
				t.Errorf("ExactTwin() = (%q, %v), want (%q, %v)", ex, hasEx, tc.wantExact, tc.wantHasEx)
			}
			an, hasAn := plan.AnyProgramTwin()
			if hasAn != tc.wantHasAn || an != tc.wantAny {
				t.Errorf("AnyProgramTwin() = (%q, %v), want (%q, %v)", an, hasAn, tc.wantAny, tc.wantHasAn)
			}
			ra, dir, hasRa, _ := plan.RaiseOnlyTwin()
			if hasRa != tc.wantHasRa || ra != tc.wantRaise || dir != tc.wantDir {
				t.Errorf("RaiseOnlyTwin() = (%q, %q, %v), want (%q, %q, %v)", ra, dir, hasRa, tc.wantRaise, tc.wantDir, tc.wantHasRa)
			}
			ec, hasEc := plan.BareExecTwin()
			if hasEc != tc.wantHasEc || ec != tc.wantExec {
				t.Errorf("BareExecTwin() = (%q, %v), want (%q, %v)", ec, hasEc, tc.wantExec, tc.wantHasEc)
			}
			lo, hasLo := plan.LoginShellTwin()
			if hasLo != tc.wantHasLo || lo != tc.wantLogin {
				t.Errorf("LoginShellTwin() = (%q, %v), want (%q, %v)", lo, hasLo, tc.wantLogin, tc.wantHasLo)
			}
		})
	}
}

func TestUnwrapCanonicalWrapperArgvUnifiedFixes(t *testing.T) {
	// taskset -c 0 takes 0 as the single CPU-list operand, leaving cat as InnerArgv[0].
	res := UnwrapCanonicalWrapperArgv([]string{"taskset", "-c", "0", "cat", "/etc/hosts"})
	if !slices.Equal(res.InnerArgv, []string{"cat", "/etc/hosts"}) {
		t.Fatalf("taskset -c 0 InnerArgv = %v, want [cat /etc/hosts]", res.InnerArgv)
	}
	// sudo -D /etc records ChangedDir and DirTarget.
	res = UnwrapCanonicalWrapperArgv([]string{"sudo", "-D", "/etc", "cat", "passwd"})
	if !res.ChangedDir || res.DirTarget != "/etc" || !slices.Equal(res.InnerArgv, []string{"cat", "passwd"}) {
		t.Fatalf("sudo -D /etc result = %+v", res)
	}
	// UnwrapCanonicalWrapperCall operates directly on a parsed *syntax.CallExpr.
	file, ok := shellparse.Parse(`nice -n 5 env FOO=1 cat /etc/hosts`)
	if !ok || len(file.Stmts) != 1 {
		t.Fatalf("failed to parse test command")
	}
	call := file.Stmts[0].Cmd.(*syntax.CallExpr)
	callRes := UnwrapCanonicalWrapperCall(call)
	if !slices.Equal(callRes.InnerArgv, []string{"cat", "/etc/hosts"}) || len(callRes.Wrappers) != 2 || len(callRes.EnvAssignments) != 1 {
		t.Fatalf("UnwrapCanonicalWrapperCall = %+v", callRes)
	}
}

func TestMayContainPOSIXWrapperSoundness(t *testing.T) {
	for _, plain := range []string{
		"ls",
		"git status --short",
		"go test ./internal/actionfacts/...",
		"cat /tmp/foo.txt | grep bar",
	} {
		if mayContainPOSIXWrapper(plain) {
			t.Errorf("mayContainPOSIXWrapper(%q) = true, want false", plain)
		}
	}
	for _, candidate := range []string{
		"nice ls /tmp",
		"/usr/bin/env X=1 ls",
		"runuser -u bob -- cat /etc/hosts",
		"$(true) cp a b",
		"'en'v ls",
		`e\nv ls`,
		"bash -lc 'tee /a/../b'",
	} {
		if !mayContainPOSIXWrapper(candidate) {
			t.Errorf("mayContainPOSIXWrapper(%q) = false, want true", candidate)
		}
	}
}

func BenchmarkAnalyze(b *testing.B) {
	in := Input{
		Tool:       "Bash",
		Command:    `nohup nice -n 5 env FOO=bar cp /home/dev/project/a.txt /tmp/b.txt`,
		CWD:        "/home/dev/project",
		ActiveHome: "/home/dev",
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Analyze(in)
	}
}

func BenchmarkUnwrapCanonicalWrapperPlan(b *testing.B) {
	b.Run("plain_fast_path", func(b *testing.B) {
		cmd := "git status --short"
		for i := 0; i < b.N; i++ {
			plan := UnwrapCanonicalWrapperCommand(cmd)
			_, _, _ = plan.ExactTwin()
			_, _ = plan.WriterTwin()
			_, _ = plan.AnyProgramTwin()
			_, _, _, _ = plan.RaiseOnlyTwin()
		}
	})
	b.Run("wrapped_single_ast", func(b *testing.B) {
		cmd := "nohup nice -n 5 timeout 10 sudo env X=1 cp /home/dev/a.txt /tmp/b.txt"
		for i := 0; i < b.N; i++ {
			plan := UnwrapCanonicalWrapperCommand(cmd)
			_, _, _ = plan.ExactTwin()
			_, _ = plan.WriterTwin()
			_, _ = plan.AnyProgramTwin()
			_, _, _, _ = plan.RaiseOnlyTwin()
		}
	})
}
