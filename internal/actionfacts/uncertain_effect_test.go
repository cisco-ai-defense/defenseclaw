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

import "testing"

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
