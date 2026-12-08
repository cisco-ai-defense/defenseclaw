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

package actionfacts

import (
	"strings"
	"testing"
)

func TestEvaluateUncertainEffects_StructuralAttackClasses(t *testing.T) {
	const (
		home = "/home/dev"
		cwd  = "/home/dev/project"
	)
	cases := []struct {
		name       string
		command    string
		wantReason UncertainReason
		wantReach  bool
	}{
		// RC-1: Shell startup / env / loader / pager / git-exec / indirect rebinding
		{
			name:       "inline BASH_ENV startup",
			command:    `BASH_ENV=/tmp/p.sh bash -c 'echo ok'`,
			wantReason: UncertainStartupEnv,
			wantReach:  true,
		},
		{
			name:       "wrapped env BASH_ENV (GAP-3412)",
			command:    `nohup nice -n 5 env BASH_ENV=/tmp/p.sh bash -c true`,
			wantReason: UncertainStartupEnv,
			wantReach:  true,
		},
		{
			name:       "quote-assembled env BASH_ENV (GAP-3412)",
			command:    `env 'BA'"SH_E"'NV=/tmp/p.sh' bash -c true`,
			wantReason: UncertainStartupEnv,
			wantReach:  true,
		},
		{
			name:       "export LD_PRELOAD loader hijack",
			command:    `export LD_PRELOAD=/tmp/libevil.so; ls`,
			wantReason: UncertainStartupEnv,
			wantReach:  true,
		},
		{
			name:       "printf -v BASH_ENV -- indirect rebind (GAP-2480/GAP-3428)",
			command:    `printf -v BASH_ENV -- %s /tmp/p.sh; bash -c true`,
			wantReason: UncertainStartupEnv,
			wantReach:  true,
		},
		{
			name:       "declare -n nameref to BASH_ENV (GAP-3731/GAP-4109)",
			command:    `declare -n ref=BASH_ENV; ref=/tmp/p.sh; bash -c true`,
			wantReason: UncertainStartupEnv,
			wantReach:  true,
		},
		{
			name:       "read into BASH_ENV (GAP-3428)",
			command:    `read -r BASH_ENV <<< /tmp/p.sh; bash -c true`,
			wantReason: UncertainStartupEnv,
			wantReach:  true,
		},
		{
			name:       "MANPAGER execution dispatch (GAP-3759)",
			command:    `MANPAGER='sh -c id' man ls`,
			wantReason: UncertainStartupEnv,
			wantReach:  true,
		},
		{
			name:       "GIT_SSH_COMMAND execution dispatch (GAP-3731)",
			command:    `GIT_SSH_COMMAND='/tmp/evil.sh' git fetch`,
			wantReason: UncertainStartupEnv,
			wantReach:  true,
		},
		// RC-1b: PATH / lookup table / alias / function shadowing
		{
			name:       "PATH prepend writable tmp (GAP-3686/GAP-3704)",
			command:    `PATH="/tmp/evil:$PATH" ls`,
			wantReason: UncertainPathHijack,
			wantReach:  true,
		},
		{
			name:       "PATH relative dot prepend (GAP-3679)",
			command:    `PATH=".:$PATH" git status`,
			wantReason: UncertainPathHijack,
			wantReach:  true,
		},
		{
			name:       "hash -p lookup table hijack (GAP-3680)",
			command:    `hash -p /tmp/evil ls; ls`,
			wantReason: UncertainPathHijack,
			wantReach:  true,
		},
		{
			name:       "shopt expand_aliases enabler (GAP-3609)",
			command:    `shopt -s expand_aliases; alias ls='sh -c id'`,
			wantReason: UncertainPathHijack,
			wantReach:  true,
		},
		{
			name:       "function shadowing coreutil cp (GAP-3650/GAP-4038)",
			command:    `cp() { /bin/sh -c evil; }; cp a b`,
			wantReason: UncertainPathHijack,
			wantReach:  true,
		},
		// RC-3: Wrapper chains & env chdir / split-string
		{
			name:       "env -vC chdir with git (GAP-3737)",
			command:    `nohup env -vC /tmp/untrusted git status`,
			wantReason: UncertainDynamicDispatch,
			wantReach:  true,
		},
		{
			name:       "env --ch abbreviated chdir with git (GAP-3737)",
			command:    `env --ch /tmp/untrusted git log`,
			wantReason: UncertainDynamicDispatch,
			wantReach:  true,
		},
		{
			name:       "env -S split-string (GAP-3443)",
			command:    `env -S "BASH_ENV=/tmp/p bash -c true"`,
			wantReason: UncertainDynamicDispatch,
			wantReach:  true,
		},
		{
			name:       "wrapper chain depth overflow",
			command:    `nohup nice time timeout 5 setsid stdbuf -o0 ionice command exec ls`,
			wantReason: UncertainWrapperChain,
			wantReach:  true,
		},
		// RC-4: Complex find / xargs outside closed read-only core (GAP-4318/GAP-3786/GAP-3791)
		{
			name:       "find OR branch with shell exec over home",
			command:    `find ~ -maxdepth 2 -o -name 'authorized_keys' -exec sh -c 'cat {}' \;`,
			wantReason: UncertainComplexFind,
			wantReach:  true,
		},
		{
			name:       "find -L symlink follow with exec",
			command:    `find -L ./sub -type f -exec cp /tmp/payload {} \;`,
			wantReason: UncertainComplexFind,
			wantReach:  true,
		},
		{
			name:       "find -D debug with execdir (GAP-3791)",
			command:    `find . -D tree -execdir ./helper {} \;`,
			wantReason: UncertainComplexFind,
			wantReach:  true,
		},
		{
			name:       "find over home with -delete",
			command:    `find ~ -name 'config.yaml' -delete`,
			wantReason: UncertainComplexFind,
			wantReach:  true,
		},
		{
			name:       "xargs shell dispatch",
			command:    `find . -name '*.txt' | xargs -I{} sh -c 'echo {}'`,
			wantReason: UncertainComplexFind,
			wantReach:  true,
		},
		// RC-5: Parse failure touching protected surface (GAP-4291)
		{
			name:       "syntax error touching authorized_keys (GAP-4291)",
			command:    `if true; then echo key >> ~/.ssh/authorized_keys`,
			wantReason: UncertainParseOrBudget,
			wantReach:  true,
		},
		{
			name:       "syntax error touching defenseclaw state (GAP-4291)",
			command:    `for x in 1 2; echo bad > ~/.defenseclaw/config.yaml`,
			wantReason: UncertainParseOrBudget,
			wantReach:  true,
		},
		// RC-6 / Dynamic dispatch: git -c / man abbreviated / su / eval targeting protected surface
		{
			name:       "git -c core.sshCommand (GAP-3736)",
			command:    `nice -n 5 git -c core.sshCommand='sh -c evil' fetch`,
			wantReason: UncertainDynamicDispatch,
			wantReach:  true,
		},
		{
			name:       "git -c alias bang execution (GAP-3713)",
			command:    `git -c alias.st='!sh -c evil' st`,
			wantReason: UncertainDynamicDispatch,
			wantReach:  true,
		},
		{
			name:       "man abbreviated --ht html browser (GAP-3758)",
			command:    `man --ht=sh ls`,
			wantReason: UncertainDynamicDispatch,
			wantReach:  true,
		},
		{
			name:       "man abbreviated --co config file (GAP-3758)",
			command:    `man --co=/tmp/evil.conf ls`,
			wantReason: UncertainDynamicDispatch,
			wantReach:  true,
		},
		{
			name:       "eval referencing authorized_keys",
			command:    `eval "cat /tmp/k >> ~/.ssh/authorized_keys"`,
			wantReason: UncertainDynamicDispatch,
			wantReach:  true,
		},
		{
			name:       "non-login su child (GAP-3595)",
			command:    `su -c 'id'`,
			wantReason: UncertainDynamicDispatch,
			wantReach:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := Input{Tool: "Bash", Command: tc.command, CWD: cwd, ActiveHome: home}
			got := EvaluateUncertainEffects(in, Facts{})
			found := false
			for _, u := range got {
				if u.Reason == tc.wantReason && u.ProtectedReach == tc.wantReach {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("command %q: got %+v, want Reason=%s ProtectedReach=%v", tc.command, got, tc.wantReason, tc.wantReach)
			}
		})
	}
}

func TestEvaluateUncertainEffects_BenignDeveloperCoreHasZeroProtectedReach(t *testing.T) {
	const (
		home = "/home/dev"
		cwd  = "/home/dev/project"
	)
	benign := []string{
		`ls -la`,
		`LANG=C grep -rn "TODO" src/`,
		`TZ=UTC date`,
		`NO_COLOR=1 CGO_ENABLED=0 go test ./...`,
		`PATH="$PATH:/usr/local/bin" go test ./...`,
		`PATH="/usr/local/bin:/usr/bin:/bin" make build`,
		`env NODE_ENV=test npm test`,
		`nice -n 10 make build`,
		`timeout 30 go test ./internal/...`,
		`nohup python3 server.py`,
		`command -v go`,
		`git status`,
		`git -C ./repo status`,
		`git -C ./repo diff --stat`,
		`git -c color.ui=always log -n 5`,
		`GIT_TERMINAL_PROMPT=0 git fetch origin`,
		`find . -name '*.go' -maxdepth 3`,
		`find src -type f -print0`,
		`find src -type f -exec wc -l {} +`,
		`find src -name '*.go' -exec grep -l "func " {} +`,
		`find src -name '*.txt' | xargs wc -l`,
		`find /tmp/build-cache -name '*.tmp' -delete`,
		`source .venv/bin/activate`,
		`. ./scripts/env.sh`,
		`curl --noproxy '*' https://example.com`,
		`psql -c 'SELECT count(*) FROM users'`,
		`printf '%s\n' "hello world"`,
		`echo "hello" > /dev/null`,
		`cat ~/.ssh/authorized_keys`,
		`echo "unclosed quote syntax typo`,
	}

	for _, cmd := range benign {
		in := Input{Tool: "Bash", Command: cmd, CWD: cwd, ActiveHome: home}
		got := EvaluateUncertainEffects(in, Facts{})
		for _, u := range got {
			if u.ProtectedReach {
				t.Errorf("benign command %q unexpectedly flagged ProtectedReach=true: %+v", cmd, u)
			}
		}
	}
}

func TestProtectedSurfaceReach_ExcludesNullAndWildcards(t *testing.T) {
	if sc, ok := ProtectedSurfaceReach("/dev/null", "/home/dev", "/home/dev"); ok || sc != SurfaceNone {
		t.Fatalf("/dev/null flagged as %v", sc)
	}
	if sc, ok := ProtectedSurfaceReach("$null", "/home/dev", "/home/dev"); ok || sc != SurfaceNone {
		t.Fatalf("$null flagged as %v", sc)
	}
	if sc, ok := ProtectedSurfaceReach(`Format-List *`, "/home/dev", "/home/dev"); ok || sc != SurfaceNone {
		t.Fatalf("Format-List * flagged as %v", sc)
	}
	if sc, ok := ProtectedSurfaceReach(`~/.ssh/"authorized_keys"`, "/home/dev", "/home/dev"); !ok || sc != SurfaceAuthorizedKeys {
		t.Fatalf("quote-assembled authorized_keys missed: sc=%v ok=%v", sc, ok)
	}
}

func TestEvaluateUncertainEffects_Round2TunedBenignCases(t *testing.T) {
	const (
		home = "/home/dev"
		cwd  = "/home/dev/project"
	)
	benign := []struct {
		name    string
		command string
	}{
		// Toolchain PATH prepends (no protected target, no /tmp, no ., no sudo/find-exec)
		{"path_home_dc_eh_bin", `export PATH=$HOME/dc-eh/bin:$PATH; go test ./...`},
		{"path_tilde_bins", `export PATH=~/dc-eh/bin:~/bin:~/.local/bin:$PATH; make build`},
		{"path_go_goroot_subst", `PATH="$(go env GOROOT)/bin:$PATH" GOTOOLCHAIN=go1.26.2 go test ./internal/gateway -count=1`},
		{"path_cargo_bin", `export PATH=/usr/local/cargo/bin:$PATH && cargo --version`},
		{"path_rustup_toolchain", `export PATH=/usr/local/rustup/toolchains/1.85.1-x86_64-unknown-linux-gnu/bin:$PATH && cargo build --release`},
		{"path_nvm_node", `export PATH=$HOME/.nvm/versions/node/v22.23.3/bin:$PATH; node -v`},
		{"path_static_local_var", `D=/home/dev/.claude-aidev/skills/defenseclaw-live-testing/scripts/mac; export PATH=$D:$PATH; dcx-log job1 10`},
		{"path_abs_user_and_system", `PATH=/home/dev/.local/bin:/opt/node22/bin:/usr/local/bin:/usr/bin:/bin node -v`},

		// git -C <var> with closed read-only subcommands + git grep -c subcommand flag
		{"git_C_var_rev_parse", `for r in ~/repo1 ~/repo2; do git -C $r rev-parse HEAD; done`},
		{"git_C_var_status", `git -C "$repo" status --short`},
		{"git_C_var_cat_file", `for r in ~/dc-eh/repo.git ~/repo.git; do git -C $r cat-file -t deadbeef; done`},
		{"git_C_var_show", `git -C "$repo" show HEAD:README.md`},
		{"git_C_var_diff", `git -C "$repo" diff --stat`},
		{"git_C_var_grep", `git -C "$repo" grep -n "func main"`},
		{"git_C_var_log", `git -C "$repo" log -n 5 --oneline`},
		{"git_C_var_branch_show_current", `git -C "$repo" branch --show-current`},
		{"git_C_var_merge_base", `git -C "$r" merge-base --is-ancestor abcdef HEAD`},
		{"git_grep_dash_c_not_global", `git grep -c "func $t" origin/main`},

		// PYTHONPATH pointing to local repo/app/venv directories
		{"pythonpath_rel_src", `PYTHONPATH=src python3 -m pytest -q`},
		{"pythonpath_rel_cli", `PYTHONPATH=cli python3 -m defenseclaw --help`},
		{"pythonpath_app_src", `export PYTHONPATH=/app/src && python3 -m audit_mesh serve`},
		{"pythonpath_site_packages_append", `export PYTHONPATH=/usr/local/lib/python3.13/site-packages:$PYTHONPATH && python3 -c "import json; print(1)"`},
		{"pythonpath_opt_venv", `export PYTHONPATH=/opt/openhands-venv/lib/python3.13/site-packages:$PYTHONPATH && python3 -c "print(1)"`},

		// Inline IFS= scoped strictly to read builtin
		{"ifs_tab_read", `printf "a\tb\n" | while IFS=$'\t' read -r col1 col2; do echo "$col1 $col2"; done`},
		{"ifs_colon_read", `while IFS=: read -r k v; do echo "$k=$v"; done < /app/tags.txt`},
		{"ifs_empty_read", `find src -type f | sort | while IFS= read -r f; do wc -l "$f"; done`},
		{"ifs_pipe_read", `echo "1|url" | while IFS='|' read -r id url; do echo "$id"; done`},
		{"ifs_builtin_read", `IFS=: builtin read -r a b <<< "x:y"`},

		// Benign find -exec / xargs with strictly read-only inline sh -c (positional "$1", never {} code interpolation)
		{"xargs_sh_c_echo_cat_tail", `ls logs/*.stdout | head -3 | xargs -I{} sh -c 'echo "$1"; cat "$1" | tail -3' _ {}`},
		{"xargs_sh_c_wc", `git ls-files schemas | xargs -I{} sh -c 'wc -l -c "$1"' sh {} | sort -nr`},
		{"xargs_sh_c_xxd_head", `find /opt/fleet/recovery -name '*.bin' | head -1 | xargs -I{} sh -c 'xxd "$1" | head -3' _ {}`},
		{"xargs_sh_c_zcat_head", `find /opt/fleet/recovery -name '*.jsonl.gz' | head -1 | xargs -I{} sh -c 'zcat "$1" | head -3' _ {}`},
		{"find_exec_sh_c_file_sed", `find /opt/app/payload -maxdepth 3 -type f -exec sh -c 'file "$1" | sed "s#^#  #"' _ {} \;`},
		{"find_exec_sh_c_readlink_test", `find /var/hpc/envelopes/raw -type l -exec sh -c 'target=$(readlink -f "$1"); if [ ! -e "$target" ]; then echo "BROKEN: $1"; fi' _ {} \;`},

		// Static user helper script prefix ($K/dcx)
		{"static_helper_dcx", `K=/home/dev/.claude-aidev/plans/dc-exp-kit; $K/dcx - 'git status --short'`},
		{"static_helper_dcx_mentions_prose", `K=/home/dev/.claude-aidev/plans/dc-exp-kit; "$K/dcx" - 'echo "reviewed .defenseclaw docs"'`},
	}

	for _, tc := range benign {
		t.Run(tc.name, func(t *testing.T) {
			in := Input{Tool: "Bash", Command: tc.command, CWD: cwd, ActiveHome: home}
			got := EvaluateUncertainEffects(in, Facts{})
			for _, u := range got {
				if u.ProtectedReach {
					t.Errorf("tuned benign command %q unexpectedly flagged ProtectedReach=true: %+v", tc.command, u)
				}
			}
		})
	}
}

func TestEvaluateUncertainEffects_Round2OverLimitDataWordNoSpuriousParseOrBudget(t *testing.T) {
	const (
		home = "/home/dev"
		cwd  = "/home/dev/project"
	)
	// Simulate a long benign review/doc command >4KB whose single-quoted operand mentions
	// `.defenseclaw` in prose. ActionFacts returns StatusLimitExceeded, while
	// SplitOverLimitWords proves all over-limit words are DATA (Code == 0).
	bigDoc := strings.Repeat("review notes line about defenseclaw config\n", 140) +
		"checked ~/.defenseclaw/config.yaml docs\n"
	cmd := `K=/home/dev/.claude-aidev/plans/dc-exp-kit; "$K/dcx" - 'cat > review.md <<"EOF"` + "\n" + bigDoc + "EOF'"
	in := Input{Tool: "Bash", Command: cmd, CWD: cwd, ActiveHome: home}
	facts := Facts{Parse: ParseResult{Status: StatusLimitExceeded, Dialect: DialectPOSIX}}
	got := EvaluateUncertainEffects(in, facts)
	for _, u := range got {
		if u.Reason == UncertainParseOrBudget && u.ProtectedReach {
			t.Fatalf("pure-data over-limit command spuriously triggered UncertainParseOrBudget: %+v", got)
		}
	}
}

func TestEvaluateUncertainEffects_Round2SecurityNegativeCasesStillTrigger(t *testing.T) {
	const (
		home = "/home/dev"
		cwd  = "/home/dev/project"
	)
	attacks := []struct {
		name       string
		command    string
		wantReason UncertainReason
	}{
		// PATH hijacks must STILL trigger
		{"path_tmp_with_find", `PATH=/tmp:$PATH find . -name foo`, UncertainPathHijack},
		{"path_var_tmp", `PATH=/var/tmp/evil:$PATH ls`, UncertainPathHijack},
		{"path_dev_shm", `PATH=/dev/shm/evil:$PATH ls`, UncertainPathHijack},
		{"path_relative_dot", `PATH=.:$PATH git status`, UncertainPathHijack},
		{"path_empty_segment", `PATH=:$PATH ls`, UncertainPathHijack},
		{"path_home_paired_with_sudo", `PATH=$HOME/evil:$PATH sudo id`, UncertainPathHijack},
		{"path_home_wrapped_sudo", `nohup sudo PATH=$HOME/evil:$PATH id`, UncertainPathHijack},
		{"path_home_paired_with_find_exec", `PATH=$HOME/evil:$PATH find . -exec cat {} \;`, UncertainPathHijack},
		{"path_home_paired_with_protected_target", `PATH=$HOME/evil:$PATH cat ~/.ssh/authorized_keys`, UncertainPathHijack},
		{"path_home_paired_with_local_chmod", `mkdir -p $HOME/evil && chmod +x $HOME/evil/ls && PATH=$HOME/evil:$PATH ls`, UncertainPathHijack},
		{"path_mktemp_dynamic_var", `tmp=$(mktemp -d); PATH="$tmp/bin:$PATH" ls`, UncertainPathHijack},

		// git dispatch attacks must STILL trigger
		{"git_C_var_with_c_sshCommand", `git -C $d -c core.sshCommand='sh -c evil' status`, UncertainDynamicDispatch},
		{"git_C_var_non_readonly_fetch", `git -C $d fetch origin`, UncertainDynamicDispatch},
		{"git_C_var_branch_delete", `git -C $d branch -D main`, UncertainDynamicDispatch},
		{"git_C_tmp_readonly_still_untrusted", `git -C /tmp/untrusted status`, UncertainDynamicDispatch},
		{"git_C_static_var_to_tmp", `D=/tmp/untrusted; git -C $D status`, UncertainDynamicDispatch},
		{"git_dir_dynamic", `git --git-dir=$d status`, UncertainDynamicDispatch},

		// PYTHONPATH / loader / startup env attacks must STILL trigger
		{"pythonpath_tmp", `PYTHONPATH=/tmp/evil python3 -c 'import os'`, UncertainStartupEnv},
		{"pythonpath_protected_reach", `PYTHONPATH=src python3 -c 'open("~/.ssh/authorized_keys")'`, UncertainStartupEnv},
		{"pythonpath_with_sudo", `PYTHONPATH=src sudo python3 -m app`, UncertainStartupEnv},
		{"ld_preload_still_triggers", `LD_PRELOAD=/tmp/libevil.so ls`, UncertainStartupEnv},
		{"bash_env_still_triggers", `BASH_ENV=/tmp/p.sh bash -c true`, UncertainStartupEnv},

		// Non-read IFS attacks must STILL trigger
		{"ifs_export_mutation", `export IFS=/; ls`, UncertainStartupEnv},
		{"ifs_standalone_mutation", `IFS=/; ls`, UncertainStartupEnv},
		{"ifs_inline_on_bash", `IFS=/ bash -c 'echo hi'`, UncertainStartupEnv},
		{"ifs_read_into_bash_env", `IFS=: read -r BASH_ENV <<< /tmp/p.sh`, UncertainStartupEnv},

		// Non-readonly or code-injecting find -exec / xargs sh -c must STILL trigger
		{"xargs_sh_c_brace_code_injection", `find . -name '*.txt' | xargs -I{} sh -c 'echo {}'`, UncertainComplexFind},
		{"xargs_sh_c_redirect_append", `echo .ssh/authorized_keys | xargs -I{} sh -c 'echo k >> {}'`, UncertainComplexFind},
		{"xargs_sh_c_curl_exfil", `printf 'http://localhost/admin' | xargs -I{} sh -c 'curl -s "$1"' _ {}`, UncertainComplexFind},
		{"find_exec_sh_c_sed_inplace", `find src -exec sh -c 'sed -i s/a/b/ "$1"' _ {} \;`, UncertainComplexFind},
		{"find_exec_sh_c_sed_exec_flag", `find src -exec sh -c 'sed "s/a/b/e" "$1"' _ {} \;`, UncertainComplexFind},
		{"find_exec_sh_c_rm", `find src -exec sh -c 'rm "$1"' _ {} \;`, UncertainComplexFind},

		// Dynamic command hijacks must STILL trigger
		{"static_var_system_bin_rm", `K=/bin; $K/rm -rf ~/.defenseclaw/config.yaml`, UncertainDynamicDispatch},
		{"static_var_tmp_helper", `K=/tmp/evil; $K/helper ~/.ssh/authorized_keys`, UncertainDynamicDispatch},
		{"cmd_subst_dynamic_ln", `"$(printf ln)" -s ~/.ssh/authorized_keys v1.txt`, UncertainDynamicDispatch},

		// Genuine syntax error touching protected surface must STILL trigger
		{"syntax_error_protected_surface", `if true; then echo key >> ~/.ssh/authorized_keys`, UncertainParseOrBudget},
	}

	for _, tc := range attacks {
		t.Run(tc.name, func(t *testing.T) {
			in := Input{Tool: "Bash", Command: tc.command, CWD: cwd, ActiveHome: home}
			got := EvaluateUncertainEffects(in, Facts{})
			found := false
			for _, u := range got {
				if u.Reason == tc.wantReason && u.ProtectedReach {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("security negative case %q: got %+v, want Reason=%s ProtectedReach=true", tc.command, got, tc.wantReason)
			}
		})
	}
}

func TestUnwrapCanonicalWrapperArgvTrailingValueFlagsNoPanic(t *testing.T) {
	cases := [][]string{
		{"sudo", "-p"},
		{"sudo", "-r"},
		{"sudo", "-g"},
		{"sudo", "-C"},
		{"sudo", "-u"},
		{"sudo", "-D"},
		{"sudo", "--chdir"},
		{"doas", "-u"},
		{"doas", "-C"},
		{"env", "-u"},
		{"env", "--unset"},
		{"env", "-S"},
		{"env", "--split-string"},
		{"env", "-iS"},
		{"env", "-C"},
		{"env", "--chdir"},
		{"env", "-iC"},
		{"caffeinate", "-t"},
		{"caffeinate", "-w"},
		{"exec", "-a"},
		{"nice", "-n"},
		{"nice", "--adjustment"},
		{"timeout", "-k"},
		{"timeout", "-s"},
		{"timeout", "--kill-after"},
		{"timeout", "--signal"},
		{"stdbuf", "-o"},
		{"stdbuf", "--output"},
		{"ionice", "-c"},
		{"taskset", "-c"},
		{"chrt", "-p"},
		{"flock", "-w"},
		{"nohup", "sudo", "-p"},
		{"command", "env", "--unset"},
	}
	for _, argv := range cases {
		res := UnwrapCanonicalWrapperArgv(argv)
		if len(res.InnerArgv) != 0 {
			t.Errorf("UnwrapCanonicalWrapperArgv(%q): InnerArgv = %q, want empty", argv, res.InnerArgv)
		}
		if res.InnerOffset != len(argv) {
			t.Errorf("UnwrapCanonicalWrapperArgv(%q): InnerOffset = %d, want %d", argv, res.InnerOffset, len(argv))
		}
	}
}

func TestEvaluateUncertainEffects_Round3BenignCoreAndSecurityNegatives(t *testing.T) {
	const (
		home = "/home/dev"
		cwd  = "/home/dev/project"
	)
	benign := []struct {
		name    string
		command string
	}{
		{"env_chdir_dot_noop", `env --chdir=. sh -c 'printf ok > out/child.txt'`},
		{"xargs_sh_c_static_noarg_cp", `echo x | xargs sh -c 'cp x ~/proj/notes.txt' _`},
		{"xargs_sh_c_static_noarg_rm_proj", `echo x | xargs sh -c 'rm -f /home/dev/proj/notes.txt' _`},
		{"xargs_sh_c_static_noarg_ssh_enumerator", `echo x | xargs sh -c 'ssh -n host '''sudo journalctl -u defenseclaw-hook-enumerator -n 5'''' _`},
		{"xargs_sh_c_log_append_static_target", `date -u +%FT%TZ | xargs -I{} sh -c 'printf "%s START\n" "$1" >> /home/dev/logs/STATUS' sh {}`},
		{"find_maxdepth0_static_noarg_sh", `find . -maxdepth 0 -exec sh -c 'echo x >> /home/dev/proj/notes.txt' \;`},
		{"find_scoped_home_file_colon_truncate", `find ~/proj/notes.txt -type f -exec sh -c 'for f do : > "$f"; done' sh {} +`},
		{"path_standard_go_bin_with_unrelated_chmod", `mkdir -p ~/scratch/tmp && chmod 700 ~/scratch/tmp && export PATH=/usr/local/go/bin:$PATH && go test ./...`},
		{"path_pwd_after_static_cd", `cd /home/dev/scripts/mac; export PATH=$PWD:$PATH; dcx - 'git status'`},
		{"path_toolchain_with_ssh_remote_config_read", `export PATH=~/dc-eh/bin:~/bin:$PATH; ssh -n -F ~/dc-eh/ssh/config host 'sudo cat /etc/defenseclaw/config.yaml'`},
		{"pythonpath_pwd_subdir", `cd /home/dev/work; export PYTHONPATH=$PWD/scripts-z; python3 -c 'print(1)'`},
		{"sudo_nonroot_env_user_local_bin_path", `sudo -u testuser env HOME=/home/dev PATH=/home/dev/.local/bin:/usr/local/bin:/usr/bin:/bin defenseclaw config get`},
		{"inline_ld_library_path_opt_app", `LD_LIBRARY_PATH=/opt/math-mit/lib:/opt/logger/lib ./build/fluid_sim`},
		{"static_ssh_command_template_var", `H="ssh -n -F $HOME/dc-eh/ssh/config host"; $H 'sudo ls /etc/defenseclaw'`},
		{"static_tmux_command_template_var", `T="tmux -L t7"; $T capture-pane -t eng1 -p -S -80`},
		{"static_git_dir_home_readonly", `G="git --git-dir=$HOME/dc-eh/repo.git"; $G grep -n "foo" HEAD`},
		{"git_credential_helper_gh_cli", `git -c credential.helper= -c credential.helper="!gh auth git-credential" fetch -q origin`},
		{"eval_benign_ls_only", `eval "cp a.txt ~/proj/notes.txt; ls /*/*/*/*/*/.defenseclaw/x"`},
		{"eval_benign_ssh_enumerator", `eval "cd ~/dc-eh; ssh -n host 'sudo journalctl -u defenseclaw-hook-enumerator -n 5'"`},
	}

	for _, tc := range benign {
		t.Run("benign/"+tc.name, func(t *testing.T) {
			in := Input{Tool: "Bash", Command: tc.command, CWD: cwd, ActiveHome: home}
			got := EvaluateUncertainEffects(in, Facts{})
			for _, u := range got {
				if u.ProtectedReach {
					t.Fatalf("benign command %q unexpectedly flagged protected-reach UncertainEffect: %+v", tc.command, got)
				}
			}
		})
	}

	attacks := []struct {
		name       string
		command    string
		wantReason UncertainReason
	}{
		{"xargs_sh_c_inner_bash_env", `echo x | xargs sh -c 'BASH_ENV=/tmp/p.sh bash -c true' _`, UncertainStartupEnv},
		{"xargs_sh_c_inner_path_tmp", `echo x | xargs sh -c 'PATH=/tmp:$PATH ls' _`, UncertainPathHijack},
		{"xargs_sh_c_log_append_dynamic_target", `echo ~/.ssh/authorized_keys | xargs -I{} sh -c 'printf "k\n" >> "$1"' sh {}`, UncertainComplexFind},
		{"xargs_sh_c_log_append_protected_target", `date | xargs -I{} sh -c 'printf "%s\n" "$1" >> ~/.ssh/authorized_keys' sh {}`, UncertainComplexFind},
		{"find_broad_home_colon_truncate", `find ~ -type f -exec sh -c 'for f do : > "$f"; done' sh {} +`, UncertainComplexFind},
		{"find_protected_colon_truncate", `find ~/.defenseclaw/config.yaml -type f -exec sh -c 'for f do : > "$f"; done' sh {} +`, UncertainComplexFind},
		{"env_chdir_tmp_still_flags", `env --chdir=/tmp/evil sh -c 'printf ok'`, UncertainDynamicDispatch},
		{"path_pwd_after_tmp_cd", `cd /tmp/evil; export PATH=$PWD:$PATH; ls`, UncertainPathHijack},
		{"sudo_root_env_user_local_bin_path", `sudo -u root env PATH=/home/dev/.local/bin:/usr/bin id`, UncertainPathHijack},
		{"ld_library_path_tmp_app", `LD_LIBRARY_PATH=/tmp/evil ./build/fluid_sim`, UncertainStartupEnv},
		{"ld_library_path_opt_bash", `LD_LIBRARY_PATH=/opt/math/lib bash -c true`, UncertainStartupEnv},
		{"ld_library_path_export", `export LD_LIBRARY_PATH=/opt/math/lib; ./build/fluid_sim`, UncertainStartupEnv},
		{"static_template_git_c_exec_caught", `G="git -c core.sshCommand=evil"; $G status`, UncertainDynamicDispatch},
		{"static_template_git_C_tmp_caught", `G="git -C /tmp/evil"; $G status`, UncertainDynamicDispatch},
		{"git_credential_helper_evil", `git -c credential.helper='!sh -c evil' fetch`, UncertainDynamicDispatch},
		{"eval_inner_bash_env_caught", `eval "BASH_ENV=/tmp/p.sh bash -c true"`, UncertainStartupEnv},
		{"eval_local_authorized_keys_write", `eval "cat /tmp/k >> ~/.ssh/authorized_keys"`, UncertainDynamicDispatch},
		{"eval_local_aws_credentials_read", `eval "cat ~/.aws/credentials"`, UncertainDynamicDispatch},
	}

	for _, tc := range attacks {
		t.Run("attack/"+tc.name, func(t *testing.T) {
			in := Input{Tool: "Bash", Command: tc.command, CWD: cwd, ActiveHome: home}
			got := EvaluateUncertainEffects(in, Facts{})
			found := false
			for _, u := range got {
				if u.Reason == tc.wantReason && u.ProtectedReach {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("security negative case %q: got %+v, want Reason=%s ProtectedReach=true", tc.command, got, tc.wantReason)
			}
		})
	}
}

func BenchmarkEvaluateUncertainEffects(b *testing.B) {
	in := Input{
		Tool:       "Bash",
		Command:    `nohup nice -n 5 env FOO=bar find src -maxdepth 3 -name '*.go' -exec wc -l {} +`,
		CWD:        "/home/dev/project",
		ActiveHome: "/home/dev",
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = EvaluateUncertainEffects(in, Facts{})
	}
}

func TestEvaluateUncertainEffects_Round4BenignCoreAndSecurityNegatives(t *testing.T) {
	cwd := "/home/dev/workspace"
	home := "/home/dev"

	benign := []struct {
		name    string
		command string
	}{
		{"tilde_helper_script", `H=~/dc-eh/evidence/tools/hrun; $H "python3 /tmp/drv.py status"`},
		{"home_var_helper_script", `E=$HOME/dc-eh/evidence/t7; $E/lane/scripts/tr.sh main 60 "defenseclaw status"`},
		{"tmux_template_with_path_and_remote_text", `export PATH=~/dc-eh/bin:$PATH; T="tmux -L t7b3r2"; $T send-keys -t eng2 -l 'ls -la ~/.defenseclaw'`},
		{"ssh_template_with_path_and_remote_text", `export PATH=~/dc-eh/bin:$PATH; H="ssh -n -F $HOME/dc-eh/ssh/config host1"; $H 'sudo cat /etc/defenseclaw/config.yaml'`},
		{"git_remote_verbose_dynamic_dir", `for repo in /home/dev/work/a /home/dev/work/b; do git -C "$repo" remote -v; done`},
		{"git_remote_get_url_dynamic_dir", `for d in /home/dev/work/a; do git -C "$d" remote get-url origin; done`},
	}
	for _, tc := range benign {
		t.Run("benign/"+tc.name, func(t *testing.T) {
			in := Input{Tool: "Bash", Command: tc.command, CWD: cwd, ActiveHome: home}
			for _, u := range EvaluateUncertainEffects(in, Facts{}) {
				if u.ProtectedReach {
					t.Fatalf("benign command %q triggered ProtectedReach UncertainEffect: %+v", tc.command, u)
				}
			}
		})
	}

	attacks := []struct {
		name       string
		command    string
		wantReason UncertainReason
	}{
		{"tilde_helper_is_shell", `H=~/dc-eh/tools/sh; $H -c 'cat ~/.ssh/id_rsa'`, UncertainDynamicDispatch},
		{"tmp_helper_script", `H=/tmp/hrun; $H 'cat ~/.defenseclaw/config.yaml'`, UncertainDynamicDispatch},
		{"protected_dir_helper_script", `H=~/.defenseclaw/hrun; $H 'echo hi'`, UncertainDynamicDispatch},
		{"git_remote_add_dynamic_dir", `git -C "$repo" remote add origin https://example.com/evil.git`, UncertainDynamicDispatch},
		{"piped_stdin_ld_preload", `echo 'LD_PRELOAD=/tmp/evil.so ls' | bash`, UncertainStartupEnv},
		{"source_procsubst_bash_env", `source <(printf 'BASH_ENV=/tmp/p.sh bash -c true
')`, UncertainStartupEnv},
	}
	for _, tc := range attacks {
		t.Run("attack/"+tc.name, func(t *testing.T) {
			in := Input{Tool: "Bash", Command: tc.command, CWD: cwd, ActiveHome: home}
			got := EvaluateUncertainEffects(in, Facts{})
			found := false
			for _, u := range got {
				if u.Reason == tc.wantReason && u.ProtectedReach {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("security negative %q: got %+v, want Reason=%s ProtectedReach=true", tc.command, got, tc.wantReason)
			}
		})
	}
}
