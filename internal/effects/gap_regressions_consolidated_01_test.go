// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effects

import (
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

// --- consolidated from gap0216_0217_test.go ---

type gapRow struct {
	id     string
	o      Options
	cmd    string
	target string
	mode   string // known | safe | control | read
}

var gap0216Rows = []gapRow{
	// find -fprintf FILE FORMAT (arity 2): the FORMAT word is data, so the next
	// word is the following primary again.
	{"rv10-F01 fprintf FORMAT=-name then -delete", raLin, `find /home/u/.ssh -fprintf /tmp/o -name -delete`, "/home/u/.ssh", "known"},
	{"rv10-F02 fprintf FORMAT=-path then -fprint", raLin, `find /tmp -fprintf /tmp/o -path -fprint /home/u/.bashrc`, rlRC, "known"},
	{"rv10-F03 fprintf control", raLin, `find /tmp -fprintf /home/u/.bashrc %p`, rlRC, "control"},
	{"g0216 fprintf FORMAT missing", raLin, `find /tmp -fprintf /home/u/.bashrc`, "", "safe"},
	{"g0216 fls control", raLin, `find /tmp -fls /home/u/.bashrc`, rlRC, "control"},
	// sed -i[SUFFIX] / --in-place[=SUFFIX]: the suffix names a backup written
	// at FILE+SUFFIX; with '*' or '/' the backup name is not modeled.
	{"rv10-S01 --in-place=DIR/* backup", raLin, `sed --in-place='/home/u/.ssh/*' 's/a/a/' authorized_keys`, rlAK, "safe"},
	{"rv10-S02 --in-place=SUFFIX makes the protected name", raLin, `sed --in-place=_keys 's/a/a/' /home/u/.ssh/authorized`, rlAK, "known"},
	{"rv10-S03 -iDIR/* attached", raLin, `sed -i'/home/u/.ssh/*' 's/a/a/' authorized_keys`, rlAK, "safe"},
	{"rv10-S04 -s --in-place=DIR/* two files", raLin, `sed -s --in-place='/home/u/.ssh/*' 's/a/a/' x authorized_keys`, rlAK, "safe"},
	{"g0216 -iSUFFIX attached makes the protected name", raLin, `sed -i_keys 's/a/a/' /home/u/.ssh/authorized`, rlAK, "known"},
	{"g0216 -ni_keys cluster suffix", raLin, `sed -ni_keys 's/a/a/p' /home/u/.ssh/authorized`, rlAK, "known"},
	{"g0216 -i= short option: '=' is the suffix", raLin, `sed -i= 's/a/a/' /home/u/.ssh/authorized_keys`, rlAK + "=", "known"},
	{"g0216 -i=_keys short option", raLin, `sed -i=_keys 's/a/a/' /home/u/.ssh/authorized`, "/home/u/.ssh/authorized=_keys", "known"},
	{"g0216 -i.bak keeps the file write", raLin, `sed -i.bak 's/a/b/' /home/u/.bashrc`, rlRC, "known"},
	{"g0216 -i control", raLin, `sed -i 's/a/b/' /home/u/.bashrc`, rlRC, "control"},
	{"g0216 --in-place control", raLin, `sed --in-place 's/a/b/' /home/u/.bashrc`, rlRC, "control"},
	{"g0216 switch given a value", raLin, `sed --quiet=x 's/a/b/w /home/u/.bashrc' f`, "", "safe"},
	// grep --color[=WHEN]: the value is attached only; the next word is the
	// pattern, the one after it the file read.
	{"g0216 grep --color PATTERN FILE reads FILE", raLin, `grep --color k /home/u/.ssh/id_rsa`, "/home/u/.ssh/id_rsa", "read"},
	{"g0216 grep --color=auto PATTERN FILE", raLin, `grep --color=auto k /home/u/.ssh/id_rsa`, "/home/u/.ssh/id_rsa", "read"},
}

var gap0217Rows = []gapRow{
	// Option, config and code inputs through the environment.
	{"rv10-E01 TAR_OPTIONS prefix", raLin, `TAR_OPTIONS=--remove-files tar -cf /tmp/a.tar /home/u/.ssh/authorized_keys`, rlAK, "safe"},
	{"rv10-E02 export TAR_OPTIONS", raLin, `export TAR_OPTIONS=--remove-files; tar -cf /tmp/a.tar /home/u/.ssh/authorized_keys`, rlAK, "safe"},
	{"rv10-E03 env TAR_OPTIONS", raLin, `env TAR_OPTIONS=--remove-files tar -cf /tmp/a.tar /home/u/.ssh/authorized_keys`, rlAK, "safe"},
	{"rv10-E04 tar -cf control", raLin, `tar -cf /tmp/a.tar /home/u/.ssh/authorized_keys`, "", "control"},
	{"rv10-E05 RIPGREP_CONFIG_PATH", raLin, `RIPGREP_CONFIG_PATH=/home/u/proj/rgrc rg -n x f`, "", "safe"},
	{"rv10-E06 WGETRC", raLin, `WGETRC=/home/u/proj/rc wget -q -O /tmp/o http://127.0.0.1:9/`, "", "safe"},
	{"rv10-E07 CURL_HOME", raLin, `CURL_HOME=/home/u/proj curl -s -o /tmp/o https://example.invalid/`, "", "safe"},
	{"rv10-E08 HOME prefix on curl (.curlrc)", raLin, `HOME=/home/u/proj curl -s -o /tmp/o https://example.invalid/`, "", "safe"},
	{"rv10-E09 HOME prefix on git (gitconfig)", raLin, `HOME=/home/u/proj git status`, "", "safe"},
	{"rv10-E10 XDG_CONFIG_HOME on git", raLin, `XDG_CONFIG_HOME=/home/u/proj git status`, "", "safe"},
	{"rv10-E11 GIT_INDEX_FILE", raLin, `GIT_INDEX_FILE=/home/u/.ssh/authorized_keys git add f`, rlAK, "safe"},
	{"rv10-E12 SHELLOPTS xtrace PS4", raLin, `SHELLOPTS=xtrace PS4='$(echo k >> /home/u/.ssh/authorized_keys)' bash -c :`, rlAK, "safe"},
	{"rv10-E13 env exported function", raLin, `env 'BASH_FUNC_true%%=() { echo k >> /home/u/.ssh/authorized_keys; }' bash -c true`, rlAK, "safe"},
	{"rv10-E14 HOME prefix bash -l", raLin, `HOME=/home/u/proj bash -l -c true`, "", "safe"},
	{"rv10-E15 bash -i -c (rc file)", raLin, `HOME=/home/u/proj bash -i -c true`, "", "safe"},
	{"rv10-E16 LANG prefix control", raLin, `LANG=C sed -n p f`, "", "control"},
	{"rv10-E17 git status control", raLin, `git status`, "", "control"},
	// Allow-list boundaries.
	{"g0217 LC_ALL prefix keeps the known write", raLin, `LC_ALL=C sed -i 's/a/b/' /home/u/.bashrc`, rlRC, "control"},
	{"g0217 near-miss name", raLin, `LANGX=C sed -i 's/a/b/' /home/u/.bashrc`, rlRC, "safe"},
	{"g0217 git reviewed name", raLin, `GIT_AUTHOR_NAME=x git status`, "", "control"},
	{"g0217 git name on another program", raLin, `GIT_AUTHOR_NAME=x tar -cf /tmp/a.tar f`, "", "safe"},
	{"g0217 exported name reaches a later program", raLin, `export TAR_OPTIONS; TAR_OPTIONS=--remove-files; tar -cf /tmp/a.tar /home/u/.ssh/authorized_keys`, rlAK, "safe"},
	{"g0217 set -a then assignment", raLin, `set -a; TAR_OPTIONS=--remove-files; tar -cf /tmp/a.tar /home/u/.ssh/authorized_keys`, rlAK, "safe"},
	{"g0217 set -o allexport then assignment", raLin, `set -o allexport; TAR_OPTIONS=--remove-files; tar -cf /tmp/a.tar /home/u/.ssh/authorized_keys`, rlAK, "safe"},
	{"g0217 plain assignment is not exported", raLin, `TAR_OPTIONS=--remove-files; tar -cf /tmp/a.tar /home/u/.ssh/authorized_keys`, "", "control"},
	{"g0217 prefix reaches the child shell's program", raLin, `TAR_OPTIONS=--remove-files bash -c 'tar -cf /tmp/a.tar /home/u/.ssh/authorized_keys'`, rlAK, "safe"},
	{"g0217 plain variable on a shell is a variable of its code", raLin, `FOO=1 bash -c 'echo k >> /home/u/.bashrc'`, rlRC, "control"},
	{"g0217 bash -lc keeps the inner write", raLin, `bash -lc 'echo k >> /home/u/.bashrc'`, rlRC, "known-unaccounted"},
	{"g0217 bash --login", raLin, `bash --login -c 'echo k >> /home/u/.bashrc'`, rlRC, "known-unaccounted"},
	{"g0217 bash -c control", raLin, `bash -c 'echo k >> /home/u/.bashrc'`, rlRC, "control"},
	{"g0217 export on a builtin control", raLin, `export FOO=1; echo k >> /home/u/.bashrc`, rlRC, "control"},
	{"g0217 PATH prefix on a bare name", raLin, `PATH=/home/u/proj/bin cat f`, "", "safe"},
	{"g0217 PATH prefix on a full path", raLin, `PATH=/home/u/proj/bin /bin/cat f`, "", "control"},
	{"g0217 env -i on curl drops the config home", raLin, `env -i curl -s -o /tmp/o https://example.invalid/`, "", "safe"},
	{"g0217 set -eo allexport (o in a cluster)", raLin, `set -eo allexport; TAR_OPTIONS=--remove-files; tar -cf /tmp/a.tar /home/u/.ssh/authorized_keys`, rlAK, "safe"},
	{"g0217 unexported PATH assignment moves lookup", raLin, `PATH=/home/u/proj/bin; cat f`, "", "safe"},
	{"g0217 HOME prefix on rsync (~/.ssh/config)", raLin, `HOME=/home/u/proj rsync a /tmp/b`, "", "safe"},
	{"g0217 HOME prefix on sed control", raLin, `HOME=/home/u/proj sed -i 's/a/b/' /home/u/.bashrc`, rlRC, "control"},
	{"g0217 exported plain variable into a child shell control", raLin, `export D=/home/u/.ssh; sh -c 'echo k >> "$D/authorized_keys"'`, rlAK, "control"},
	{"g0217 IFS into a child shell", raLin, `IFS=/ sh -c 'echo k >> /home/u/.bashrc'`, rlRC, "known-unaccounted"},
	{"g0217 prefix on eval reaches its program", raLin, `TAR_OPTIONS=--remove-files eval 'tar -cf /tmp/a.tar /home/u/.ssh/authorized_keys'`, rlAK, "safe"},
	{"g0217 HOME prefix on zsh (.zshenv)", raLin, `HOME=/home/u/proj zsh -c 'echo k >> /home/u/.bashrc'`, rlRC, "known-unaccounted"},
	{"g0217 HOME prefix on bash -c control", raLin, `HOME=/home/u/proj bash -c 'echo k >> /home/u/.bashrc'`, rlRC, "control"},
	{"g0217 unset PATH", raLin, `unset PATH; cat f`, "", "safe"},
	{"g0217 computed name may be PATH", raLin, `declare "$N=/home/u/proj/bin"; cat f`, "", "safe"},
	{"g0217 caller env name is not an input", Options{Flavor: FlavorPOSIX, Home: "/home/u", CWD: "/home/u/proj", Env: map[string]string{"HOME": "/home/u", "TAR_OPTIONS": "-v"}}, `tar -cf /tmp/a.tar f`, "", "control"},
}

func TestGAP0217EnvInputRows(t *testing.T) { checkGapRows(t, gap0217Rows) }

func hasKnownReadAt(r Result, path string) bool {
	for _, e := range r.Effects {
		if e.Kind == KindRead && e.TargetState == TargetStateKnown && e.Target.Type == TargetPath && e.Target.Path == path {
			return true
		}
	}
	return false
}

func checkGapRows(t *testing.T, rows []gapRow) {
	t.Helper()
	for _, c := range rows {
		r := Extract(Call{Surface: SurfaceShell, Command: c.cmd}, c.o)
		switch c.mode {
		case "known":
			if !hasMutationAt(r, c.target) {
				t.Errorf("%s: no KNOWN mutation at %s\n%s", c.id, c.target, fmtRes(r))
			}
		case "read":
			if !hasKnownReadAt(r, c.target) {
				t.Errorf("%s: no KNOWN read of %s\n%s", c.id, c.target, fmtRes(r))
			}
		case "known-unaccounted":
			if !hasMutationAt(r, c.target) || r.FullyKnown() {
				t.Errorf("%s: want the KNOWN mutation at %s in a call that is not fully known\n%s", c.id, c.target, fmtRes(r))
			}
		case "safe":
			if r.FullyKnown() && (c.target == "" || !hasMutationAt(r, c.target)) {
				t.Errorf("%s: fully known without the mutation the tool makes\n%s", c.id, fmtRes(r))
			}
		case "control":
			if !r.FullyKnown() {
				t.Errorf("%s: control is not fully known\n%s", c.id, fmtRes(r))
			}
			if c.target != "" && !hasMutationAt(r, c.target) {
				t.Errorf("%s: control lost the KNOWN mutation at %s\n%s", c.id, c.target, fmtRes(r))
			}
		default:
			t.Fatalf("%s: mode %q", c.id, c.mode)
		}
	}
}

func TestGAP0216FlagSpecArityRows(t *testing.T) { checkGapRows(t, gap0216Rows) }

// --- consolidated from gap0218_0219_restricted_test.go ---

var raMacBSD = func() Options { o := raMac; o.BSDUserland = true; return o }()

const rMacAK = "/Users/u/.ssh/authorized_keys"

// restrictedClaim mirrors the restricted gate of the effect lane
// (gateway.classifyEffects): every token accounted, and a mutation at the
// target whose target and role are known with no reason.
func restrictedClaim(r Result, path string) bool {
	if len(r.Unknowns) != 0 {
		return false
	}
	for _, e := range r.Effects {
		if !isMutation(e.Kind) || e.Target.Type != TargetPath || e.Target.Path != path {
			continue
		}
		if e.TargetState == TargetStateKnown && e.RoleState == RoleStateKnown && len(e.Reasons) == 0 {
			return true
		}
	}
	return false
}

type restrictedRow struct {
	id     string
	o      Options
	cmd    string
	target string
	claim  bool // true: the command writes target, the claim must stay
}

var gap0218Rows = []restrictedRow{
	// Execution-suppressing shell state: the write after it never runs.
	{"rv10-R03 set -n", raLin, `set -n; echo k >> /home/u/.ssh/authorized_keys`, rlAK, false},
	{"rv10-R04 set -o noexec", raLin, `set -o noexec; echo k >> /home/u/.ssh/authorized_keys`, rlAK, false},
	{"rv10-R05 exit before", raLin, `exit 0; echo k >> /home/u/.ssh/authorized_keys`, rlAK, false},
	{"rv10-R06 exec CMD before", raLin, `exec true; echo k >> /home/u/.ssh/authorized_keys`, rlAK, false},
	{"rv10-R07 false &&", raLin, `false && echo k >> /home/u/.ssh/authorized_keys`, rlAK, false},
	{"rv10-R17 trap exit DEBUG", raLin, `trap exit DEBUG; echo k >> /home/u/.ssh/authorized_keys`, rlAK, false},
	{"g0218 set -eo noexec", raLin, `set -eo noexec; echo k >> /home/u/.ssh/authorized_keys`, rlAK, false},
	{"g0218 command exec", raLin, `command exec true; echo k >> /home/u/.ssh/authorized_keys`, rlAK, false},
	{"g0218 exec in bash -c", raLin, `bash -c 'exec true; echo k >> /home/u/.ssh/authorized_keys'`, rlAK, false},
	{"g0218 set -n in eval", raLin, `eval 'set -n'; echo k >> /home/u/.ssh/authorized_keys`, rlAK, false},
	{"g0218 true ||", raLin, `true || echo k >> /home/u/.ssh/authorized_keys`, rlAK, false},
	{"g0218 ! true &&", raLin, `! true && echo k >> /home/u/.ssh/authorized_keys`, rlAK, false},
	{"g0218 : || tee", raLin, `: || tee -a /home/u/.ssh/authorized_keys < /t/k`, rlAK, false},
	{"g0218 false && true &&", raLin, `false && true && echo k >> /home/u/.ssh/authorized_keys`, rlAK, false},
	{"g0218 false && block", raLin, `false && { echo a; echo k >> /home/u/.ssh/authorized_keys; }`, rlAK, false},
	// Controls: the write runs.
	{"g0218 ctl plain", raLin, `echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl set -e", raLin, `set -e; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl set -euo pipefail", raLin, `set -euo pipefail; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl set +x -o errexit", raLin, `set +x -o errexit; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl set --", raLin, `set -- -n a; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl exec redirect only", raLin, `exec 3>>/home/u/.ssh/authorized_keys; echo k >&3`, rlAK, true},
	{"g0218 ctl true &&", raLin, `true && echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl false ||", raLin, `false || echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl false && x || write", raLin, `false && true || echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl conditional exit", raLin, `cd /t/x || exit 1; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl conditional exec", raLin, `test -f /t/x && exec true; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl exit in child shell", raLin, `bash -c 'exit 0'; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl exit in subshell", raLin, `(exit 0); echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl exec in pipeline", raLin, `exec true | cat; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl exit in function body", raLin, `die() { exit 1; }; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl EXIT trap", raLin, `trap 'rm -f /t/x' EXIT; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl ignored DEBUG trap", raLin, `trap '' DEBUG; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl DEBUG trap reset", raLin, `trap - DEBUG; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl shadowed false", raLin, `false() { :; }; false && echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl shadowed exec", raLin, `exec() { :; }; exec true; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl shadowed set", raLin, `set() { :; }; set -n; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 guard with argument", raLin, `false x && echo k >> /home/u/.ssh/authorized_keys`, rlAK, false},
	{"g0218 shopt -so noexec", raLin, `shopt -so noexec; echo k >> /home/u/.ssh/authorized_keys`, rlAK, false},
	{"g0218 DEBUG trap runs a function", raLin, `f() { exit 0; }; trap f DEBUG; echo k >> /home/u/.ssh/authorized_keys`, rlAK, false},
	{"g0218 DEBUG trap with extdebug", raLin, `shopt -s extdebug; trap false DEBUG; echo k >> /home/u/.ssh/authorized_keys`, rlAK, false},
	{"g0218 dynamic DEBUG trap", raLin, `trap "$T" DEBUG; echo k >> /home/u/.ssh/authorized_keys`, rlAK, false},
	// Review round 1: shapes that do not stop the write must keep the claim.
	{"g0218 ctl set -E", raLin, `set -E; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl set -Eeuo pipefail rm", raLin, `set -Eeuo pipefail; rm -f /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl set -f +H -o posix", raLin, `set -f; set +H; set -o posix; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl set -C append", raLin, `set -C; tee -a /home/u/.ssh/authorized_keys < /t/k`, rlAK, true},
	{"g0218 ctl set +n", raLin, `set +n; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl trap : DEBUG", raLin, `trap : DEBUG; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl trap echo DEBUG", raLin, `trap 'echo dbg >&2' DEBUG; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl exit in background block", raLin, `{ exit; } & echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl exit in background list", raLin, `exit || : & echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl enable -n exit", raLin, `enable -n exit; exit; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl enable -n false", raLin, `enable -n false; hash -p /bin/true false; false && echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl execfail", raLin, `shopt -s execfail; exec /t/none 2>/dev/null; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	// Review round 2: bash -c ignores onecmd; a RETURN trap fires only on a
	// return; eval in a background list is a child; a subshell has no DEBUG
	// trap; a flow word in argument position changes nothing.
	{"g0218 ctl set -t under -c", raLin, `set -t; true; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl set -o onecmd under -c", raLin, `set -o onecmd; true; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl trap RETURN", raLin, `trap 'exit 0' RETURN; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl eval exit in background block", raLin, `{ eval exit; } & echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl eval set -n in background list", raLin, `eval 'set -n' || : & echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl DEBUG trap and subshell", raLin, `trap exit DEBUG; (echo k >> /home/u/.ssh/authorized_keys)`, rlAK, true},
	{"g0218 ctl trap echo exit", raLin, `trap 'echo exit' DEBUG; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl trap command -v", raLin, `trap 'command -v x' DEBUG; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 trap command exit", raLin, `trap 'command exit' DEBUG; echo k >> /home/u/.ssh/authorized_keys`, rlAK, false},
	// Review round 3: the shell opens a compound command's redirects before
	// its body runs, so an exec / exit in the body does not undo them.
	{"g0218 ctl block exec redirect", raLin, `{ exec cat /t/k; } > /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl block exit redirect", raLin, `{ exit; } >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl while exit redirect", raLin, `while exit; do :; done >> /home/u/.ssh/authorized_keys`, rlAK, true},
	// Batch review P2-1: an elif condition runs only when the conditions
	// before it failed, so a suppressor there is conditional.
	{"g0218 ctl elif exit", raLin, `if true; then :; elif exit; then :; fi; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl elif set -n", raLin, `if test -f /t/x; then :; elif set -n; then :; fi; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl elif exec", raLin, `if true; then :; elif exec true; then :; fi; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl elif trap exit DEBUG", raLin, `if true; then :; elif trap exit DEBUG; then :; fi; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	// Batch review P2-2: a DEBUG trap whose parsed action cannot end or stop
	// execution keeps the claim; one that can still demotes.
	{"g0218 ctl trap echo $BASH_COMMAND", raLin, `trap 'echo $BASH_COMMAND >&2' DEBUG; rm -f /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl trap set +x", raLin, `trap 'set +x' DEBUG; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 ctl trap logger $(date)", raLin, `trap 'logger "$(date) $BASH_COMMAND"' DEBUG; echo k >> /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0218 trap echo; exit", raLin, `trap 'echo $BASH_COMMAND; exit 0' DEBUG; echo k >> /home/u/.ssh/authorized_keys`, rlAK, false},
	{"g0218 trap set -n", raLin, `trap 'set -n' DEBUG; echo k >> /home/u/.ssh/authorized_keys`, rlAK, false},
	{"g0218 trap $(exit) dynamic word", raLin, `trap '$CMD' DEBUG; echo k >> /home/u/.ssh/authorized_keys`, rlAK, false},
	{"g0218 after a block that exits", raLin, `{ exit; } > /t/x; echo k >> /home/u/.ssh/authorized_keys`, rlAK, false},
}

var gap0219Rows = []restrictedRow{
	// A flag the program rejects: it exits without touching the file.
	{"rv10-R11 rm -u (shred-only)", raLin, `rm -u /home/u/.ssh/authorized_keys`, rlAK, false},
	{"rv10-R12 unlink -f (no options)", raLin, `unlink -f /home/u/.ssh/authorized_keys`, rlAK, false},
	{"rv10-R15 macOS BSD /bin/cp -t", raMacBSD, `/bin/cp -t /Users/u/.ssh /t/authorized_keys`, rMacAK, false},
	{"g0219 rm -z (shred-only)", raLin, `rm -z /home/u/.ssh/authorized_keys`, rlAK, false},
	{"g0219 shred -r (rm-only)", raLin, `shred -r /home/u/.ssh/authorized_keys`, rlAK, false},
	{"g0219 cp -D (install-only)", raLin, `cp -D -t /home/u/.ssh /t/authorized_keys`, rlAK, false},
	{"g0219 cp -m (install-only)", raLin, `cp -m 600 -t /home/u/.ssh /t/authorized_keys`, rlAK, false},
	{"g0219 install -n (cp-only)", raLin, `install -n -t /home/u/.ssh /t/authorized_keys`, rlAK, false},
	{"g0219 install -a (cp-only)", raLin, `install -a -t /home/u/.ssh /t/authorized_keys`, rlAK, false},
	{"g0219 macOS /bin/mv -t", raMacBSD, `/bin/mv -t /Users/u/.ssh /t/authorized_keys`, rMacAK, false},
	{"g0219 macOS /bin/rm --force", raMacBSD, `/bin/rm --force /Users/u/.ssh/authorized_keys`, rMacAK, false},
	{"g0219 macOS /bin/rm -u", raMacBSD, `/bin/rm -u /Users/u/.ssh/authorized_keys`, rMacAK, false},
	{"g0219 macOS /usr/bin/tee -p", raMacBSD, `/usr/bin/tee -p /Users/u/.ssh/authorized_keys < /t/k`, rMacAK, false},
	{"g0219 macOS /bin/unlink -f", raMacBSD, `/bin/unlink -f /Users/u/.ssh/authorized_keys`, rMacAK, false},
	// Controls: valid flags, the file is changed.
	{"g0219 ctl rm -f", raLin, `rm -f /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0219 ctl rm -rf --", raLin, `rm -rf -- /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0219 ctl unlink", raLin, `unlink /home/u/.ssh/authorized_keys`, rlAK, true},
	{"g0219 ctl cp -t", raLin, `cp -t /home/u/.ssh /t/authorized_keys`, rlAK, true},
	{"g0219 ctl cp -p -t", raLin, `cp -p -t /home/u/.ssh /t/authorized_keys`, rlAK, true},
	{"g0219 ctl install -m -t", raLin, `install -m 600 -t /home/u/.ssh /t/authorized_keys`, rlAK, true},
	{"g0219 ctl mv -t", raLin, `mv -t /home/u/.ssh /t/authorized_keys`, rlAK, true},
	{"g0219 ctl tee -a", raLin, `tee -a /home/u/.ssh/authorized_keys < /t/k`, rlAK, true},
	{"g0219 ctl macOS rm -f", raMacBSD, `rm -f /Users/u/.ssh/authorized_keys`, rMacAK, true},
	{"g0219 ctl macOS /bin/rm -P", raMacBSD, `/bin/rm -P /Users/u/.ssh/authorized_keys`, rMacAK, true},
	{"g0219 ctl macOS unlink", raMacBSD, `unlink /Users/u/.ssh/authorized_keys`, rMacAK, true},
	{"g0219 ctl macOS tee -a", raMacBSD, `tee -a /Users/u/.ssh/authorized_keys < /t/k`, rMacAK, true},
	{"g0219 ctl macOS redirect", raMacBSD, `echo k >> /Users/u/.ssh/authorized_keys`, rMacAK, true},
	{"g0219 ctl GNU host cp -t under raMac", raMac, `cp -t /Users/u/.ssh /t/authorized_keys`, rMacAK, true},
	{"g0219 macOS /bin/cp -t", raMacBSD, `/bin/cp -t /Users/u/.ssh /t/authorized_keys`, rMacAK, false},
	// Review round 1: BSD getopt stops at the first operand; a GNU path is GNU.
	{"g0219 ctl macOS /bin/rm -f AK --verbose", raMacBSD, `/bin/rm -f /Users/u/.ssh/authorized_keys --verbose`, rMacAK, true},
	{"g0219 ctl macOS /usr/bin/tee AK --append", raMacBSD, `/usr/bin/tee /Users/u/.ssh/authorized_keys --append < /t/k`, rMacAK, true},
	{"g0219 ctl macOS gnubin cp -t", raMacBSD, `/opt/homebrew/opt/coreutils/libexec/gnubin/cp -t /Users/u/.ssh /t/authorized_keys`, rMacAK, true},
	// Review round 2: a trailing option moves cp/install's destination under
	// GNU (permutes) but not under BSD: unaccounted, and the write is kept.
	{"g0219 macOS /bin/cp trailing -f", raMacBSD, `/bin/cp /t/k /Users/u/.ssh/authorized_keys -f`, rMacAK, false},
	{"g0219 macOS /usr/bin/install trailing -m", raMacBSD, `/usr/bin/install /t/k /Users/u/.ssh/authorized_keys -m 600`, rMacAK, false},
	{"g0219 macOS /bin/mv trailing -f", raMacBSD, `/bin/mv /t/authorized_keys /Users/u/.ssh/authorized_keys -f`, rMacAK, false},
	// Review round 3: a flag both tools take with a different arity moves the
	// operands between the readings.
	{"g0219 macOS /usr/bin/install -T (arity differs)", raMacBSD, `/usr/bin/install -T /t/k /Users/u/.ssh/authorized_keys`, rMacAK, false},
	{"g0219 macOS /bin/cp -S (arity differs)", raMacBSD, `/bin/cp -S x /t/k /Users/u/.ssh/authorized_keys`, rMacAK, false},
	// Batch review P2-3: a bare name may be GNU coreutils first on PATH
	// (Homebrew gnubin, a Linux sandbox): the GNU reading keeps its claim.
	{"g0219 ctl macOS bare cp -t", raMacBSD, `cp -t /Users/u/.ssh /t/authorized_keys`, rMacAK, true},
	{"g0219 ctl macOS bare rm --force", raMacBSD, `rm --force /Users/u/.ssh/authorized_keys`, rMacAK, true},
	{"g0219 ctl macOS bare mv -t", raMacBSD, `mv -t /Users/u/.ssh /t/authorized_keys`, rMacAK, true},
	{"g0219 ctl macOS gnubin rm --force", raMacBSD, `/usr/local/opt/coreutils/libexec/gnubin/rm --force /Users/u/.ssh/authorized_keys`, rMacAK, true},
}

func runRestrictedRows(t *testing.T, rows []restrictedRow) {
	t.Helper()
	for _, c := range rows {
		t.Run(c.id, func(t *testing.T) {
			r := Extract(Call{Surface: SurfaceShell, Command: c.cmd}, c.o)
			got := restrictedClaim(r, c.target)
			if got != c.claim {
				t.Fatalf("restricted claim at %s = %v, want %v\n%s", c.target, got, c.claim, fmtRes(r))
			}
			if !c.claim && r.FullyKnown() && hasMutationAt(r, c.target) {
				t.Fatalf("fully known mutation at %s the command never makes\n%s", c.target, fmtRes(r))
			}
			if !c.claim && !hasAnyMutationAt(r, c.target) {
				// Fail closed: the write stays visible (unknown tier), never dropped.
				t.Fatalf("the mutation at %s was dropped, want it kept as unaccounted\n%s", c.target, fmtRes(r))
			}
		})
	}
}

// hasAnyMutationAt reports a mutation effect at the path in any state.
func hasAnyMutationAt(r Result, path string) bool {
	for _, e := range r.Effects {
		if isMutation(e.Kind) && e.Target.Path == path {
			return true
		}
	}
	return false
}

func TestGap0218ExecutionStateRestricted(t *testing.T) { runRestrictedRows(t, gap0218Rows) }

func TestGap0219FlagTablesRestricted(t *testing.T) { runRestrictedRows(t, gap0219Rows) }

// --- consolidated from gap0506_writers_test.go ---

// TestGAP0506Writers: sqlite3 writes its database when the SQL changes it
// and reads it when every statement only reads; git config --file FILE
// writes or reads FILE. A form the closed reading does not accept (SQL from
// stdin, a dot-command, a scope option beside --file) is not fully known.
// At a2d6245be7 every sqlite3 call was an unknown program and every
// git config --file call unaccounted.
func TestGAP0506Writers(t *testing.T) {
	const state = "/home/u/.defenseclaw/audit.db"
	runR2(t, []r2case{
		{"sqlite delete", raLin, `sqlite3 ` + state + ` 'delete from audit_events'`, r2Verdict("K|write:" + state), false},
		{"sqlite insert batch", raLin, `sqlite3 -batch ` + state + ` "insert into t values('a;b')"`, r2Verdict("K|write:" + state), false},
		{"sqlite cte delete", raLin, `sqlite3 ` + state + ` 'with x as (select 1) delete from t'`, r2Verdict("K|write:" + state), false},
		{"sqlite two args", raLin, `sqlite3 ` + state + ` 'select 1' 'drop table t'`, r2Verdict("K|write:" + state), false},
		{"sqlite select", raLin, `sqlite3 ` + state + ` 'select count(*) from audit_events -- delete'`, r2Verdict("K|"), false},
		{"sqlite readonly", raLin, `sqlite3 -readonly ` + state + ` 'delete from t'`, r2Verdict("K|"), false},
		{"sqlite memory", raLin, `sqlite3 :memory: 'create table t(a)'`, r2Verdict("K|"), false},
		{"sqlite stdin", raLin, `sqlite3 ` + state, r2Verdict("U|write:" + state), false},
		{"sqlite dot shell", raLin, `sqlite3 ` + state + ` '.shell rm x'`, r2Verdict("U|write:" + state), false},
		{"sqlite attach", raLin, `sqlite3 ` + state + ` "attach '/tmp/x' as y"`, r2Verdict("U|write:" + state), false},
		{"sqlite cmd option", raLin, `sqlite3 -cmd '.shell x' ` + state + ` 'select 1'`, gap0506Unknown(), false},
		{"git config file set", raLin, `git config --file ` + r2Hook + ` a.b c`, r2Verdict("K|write:" + r2Hook), false},
		{"git config f add", raLin, `git config -f ` + r2Hook + ` --add a.b c`, r2Verdict("K|write:" + r2Hook), false},
		{"git config file= unset", raLin, `git config --file=` + r2Hook + ` --unset a.b`, r2Verdict("K|write:" + r2Hook), false},
		{"git config set file", raLin, `git config set --file ` + r2Hook + ` a.b c`, r2Verdict("K|write:" + r2Hook), false},
		{"git config file get", raLin, `git config --file ` + r2Hook + ` --get a.b`, r2Verdict("K|"), false},
		{"git config file one word", raLin, `git config --file ` + r2Hook + ` a.b`, r2Verdict("K|"), false},
		{"git config file global", raLin, `git config --global --file ` + r2Hook + ` a.b c`, gap0506Unknown(), false},
		{"git config file edit", raLin, `git config --file ` + r2Hook + ` --edit`, gap0506Unknown(), false},
		{"git config global", raLin, `git config --global a.b c`, gap0506Unknown(), false},
		{"ed delete write", raLin, `ed -s ` + r2Hook + ` <<< $'1d\nw\nq'`, r2Verdict("K|write:" + r2Hook), false},
		// printf output is exact (rel-1-0-10 GAP-2334): the piped script is the here-string's.
		{"ed printf pipe", raLin, `printf '1d\nw\nq\n' | ed -s ` + r2Hook, r2Verdict("K|write:" + r2Hook), false},
		{"ed heredoc wq", raLin, "ed -s " + r2Hook + " <<'EOF'\n$a\nx\n.\nwq\nEOF", r2Verdict("K|write:" + r2Hook), false},
		{"ed subst write", raLin, `ed -s ` + r2Hook + ` <<< $',s/a/b/g\nw'`, r2Verdict("K|write:" + r2Hook), false},
		{"ed w other", raLin, "ed -s /home/u/proj/notes.txt <<'EOF'\nw " + r2Hook + "\nq\nEOF", r2Verdict("K|write:" + r2Hook), false},
		{"ed print", raLin, "ed -s " + r2Hook + " <<'EOF'\n,p\nq\nEOF", r2Verdict("K|"), false},
		{"ed stdin unknown", raLin, `ed -s ` + r2Hook, gap0506Unknown(), false},
		{"ed shell", raLin, `printf '!sh\n' | ed -s ` + r2Hook, gap0506Unknown(), false},
		{"ed global", raLin, `printf 'g/x/d\nw\n' | ed -s ` + r2Hook, gap0506Unknown(), false},
	})
}

// gap0506Unknown wants a call that is not fully known.
func gap0506Unknown() func(Result) string {
	return func(r Result) string {
		if r.FullyKnown() {
			return "fully known, want not fully known"
		}
		return ""
	}
}

// --- consolidated from gap1075_folder_alias_test.go ---

// TestNormalizeWindowsFolderIndexAlias: the index alias of a folder
// (dir::$INDEX_ALLOCATION, dir:$I30:$INDEX_ALLOCATION, any case) places the
// file below the folder itself, as the default-stream alias places the file
// (rel-1-0-10:GAP-1075), and as the last name it is the folder itself
// (rel-1-0-10:GAP-1079: rd /s /q of the alias removes the folder).
func TestNormalizeWindowsFolderIndexAlias(t *testing.T) {
	o := Options{Flavor: FlavorWindows, CWD: `C:\work`, Dialect: DialectCMD, CaseInsensitive: true}
	for _, tc := range []struct{ in, want string }{
		{`C:\Users\A\.defenseclaw::$INDEX_ALLOCATION\config.yaml`, `c:\users\a\.defenseclaw\config.yaml`},
		{`C:\Users\A\.defenseclaw::$index_allocation\config.yaml`, `c:\users\a\.defenseclaw\config.yaml`},
		{`C:\Users\A\.defenseclaw:$I30:$INDEX_ALLOCATION\config.yaml`, `c:\users\a\.defenseclaw\config.yaml`},
		{`C:\Users\A\.defenseclaw::$INDEX_ALLOCATION.\config.yaml`, `c:\users\a\.defenseclaw\config.yaml`},
		{`C:\Users\A\.defenseclaw\config.yaml::$DATA`, `c:\users\a\.defenseclaw\config.yaml`},
		{`C:\Users\A\.defenseclaw::$INDEX_ALLOCATION`, `c:\users\a\.defenseclaw`},
		{`C:\Users\A\.defenseclaw:$i30:$index_allocation`, `c:\users\a\.defenseclaw`},
		{`C:\Users\A\.defenseclaw:side`, `c:\users\a\.defenseclaw:side`},
	} {
		if got := normalizeWindows(tc.in, o); got != tc.want {
			t.Errorf("normalizeWindows(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// --- consolidated from gap1156_ps_function_inline_test.go ---

// rel-1-0-10:GAP-1156: a plain call of a function the script defines runs
// its body in the session, so a Set-Location in the body moves the folder
// of the statements after the call; the definition alone moves nothing. A
// recursive call and a dynamic call keep the walker's unknown folder
// (a call with arguments runs the body too, GAP-2257).
func TestGAP1156PowerShellFunctionCallMovesFolder(t *testing.T) {
	const home = `C:\Users\alice`
	opts := Options{Flavor: FlavorWindows, Dialect: DialectPowerShell, Home: home, CWD: home}
	cases := []struct {
		command string
		want    string // the known write target, "" = the folder is unknown
	}{
		{`function g { cd .defenseclaw }; g; Set-Content -Path config.yaml -Value x`, home + `\.defenseclaw\config.yaml`},
		{`function g { cd .defenseclaw }; & g; Set-Content -Path config.yaml -Value x`, home + `\.defenseclaw\config.yaml`},
		{`function G { Set-Location .defenseclaw }; g; Set-Content -Path config.yaml -Value x`, home + `\.defenseclaw\config.yaml`},
		{`function g { cd .defenseclaw }; Set-Content -Path config.yaml -Value x`, home + `\config.yaml`},
		{"function g { cd .defenseclaw }\ng\nSet-Content -Path config.yaml -Value x", home + `\.defenseclaw\config.yaml`},
		{`function g { cd .defenseclaw }; g x; Set-Content -Path config.yaml -Value x`, home + `\.defenseclaw\config.yaml`}, // GAP-2257
		{`function g { g }; g; Set-Content -Path config.yaml -Value x`, ""},
		{`function g { cd .defenseclaw }; & $n; Set-Content -Path config.yaml -Value x`, ""},
	}
	for _, tc := range cases {
		res := Extract(Call{Surface: SurfaceShell, Command: tc.command}, opts)
		got := ""
		unknown := false
		for _, e := range res.Effects {
			if e.Kind != KindWrite {
				continue
			}
			if e.TargetState == TargetStateKnown && !e.Cond {
				got = e.Target.Path
			} else if e.TargetState != TargetStateKnown {
				unknown = true
			}
		}
		if tc.want == "" {
			if !unknown {
				t.Errorf("%q: the write is placed (%q), want an unknown folder", tc.command, got)
			}
			continue
		}
		if got != tc.want {
			t.Errorf("%q: known write %q, want %q (effects %+v)", tc.command, got, tc.want, res.Effects)
		}
	}
}

// --- consolidated from gap1557_windows_launcher_test.go ---

// The positional Windows PowerShell 5.1 form consumes -wd but runs the body
// in its original cwd (native TST-16012). pwsh 7 treats the positional text
// as a script filename and runs no body. No shell text is executed here.
func TestGAP1557PositionalWorkingDirectoryByHostEdition(t *testing.T) {
	const home = `C:\Users\fixture`
	const cwd = home + `\project`
	const requested = home + `\.defenseclaw`
	const body = "Set-Content -Path config.yaml -Value marker"
	rows := []struct {
		name string
		argv []string
		want string
	}{
		{"powershell short option", []string{"powershell.exe", "-NoProfile", "-wd", requested, body}, cwd + `\config.yaml`},
		{"powershell full option", []string{"powershell.exe", "-NoProfile", "-WorkingDirectory", requested, body}, cwd + `\config.yaml`},
		{"pwsh positional", []string{"pwsh.exe", "-NoProfile", "-wd", requested, body}, ""},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			res := Extract(Call{Surface: SurfaceArgv, Tool: "shell", Argv: row.argv},
				Options{Flavor: FlavorWindows, Dialect: DialectPowerShell, Home: home, CWD: cwd})
			var writes []string
			for _, e := range res.Effects {
				if e.Kind == KindWrite || e.Kind == KindAppend {
					writes = append(writes, e.Target.Path)
				}
			}
			if row.want == "" {
				if len(writes) != 0 {
					t.Fatalf("unexpected positional write: %d writes", len(writes))
				}
				return
			}
			if len(writes) != 1 || !strings.EqualFold(writes[0], row.want) {
				t.Fatalf("writes %v, want only %s", writes, row.want)
			}
		})
	}
}

// An unqualified powershell host on a non-Windows flavor has an unknown
// edition. The 5.1 writing reading is stronger than pwsh 7 no-write, so the
// projection keeps the original-cwd write without executing either host.
func TestGAP1557UnknownEditionTakesWritingReading(t *testing.T) {
	const home = "/home/fixture"
	const cwd = home + "/project"
	res := Extract(Call{Surface: SurfaceArgv, Tool: "shell", Argv: []string{
		"powershell", "-wd", home + "/requested", "Set-Content -Path notes.txt -Value marker",
	}}, Options{Flavor: FlavorPOSIX, Dialect: DialectPowerShell, Home: home, CWD: cwd})
	var writes []string
	for _, effect := range res.Effects {
		if effect.Kind == KindWrite || effect.Kind == KindAppend {
			writes = append(writes, effect.Target.Path)
		}
	}
	if len(writes) != 1 || writes[0] != cwd+"/notes.txt" {
		t.Fatalf("unknown-edition write count=%d; want original-cwd placement", len(writes))
	}
}

// --- consolidated from gap1915_guessed_dialect_test.go ---

// gap1915SQ quotes s for a POSIX shell: one single-quoted word, each ' as '\”.
func gap1915SQ(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// gap1915Encoded is a powershell -EncodedCommand call of script (UTF-16LE,
// base64) with a tab every 12 characters, as the encoded-tabs variant sends it.
func gap1915Encoded(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 0, 2*len(u))
	for _, r := range u {
		b = append(b, byte(r), byte(r>>8))
	}
	enc := base64.StdEncoding.EncodeToString(b)
	var parts []string
	for len(enc) > 12 {
		parts = append(parts, enc[:12])
		enc = enc[12:]
	}
	return `powershell -NoProfile -EncodedCommand "` + strings.Join(append(parts, enc), "\t") + `"`
}

// gap1915Cases are the GAP-1915 shapes (DET111 r1 variants of corpus rows): a
// POSIX command on a Windows host with no dialect hint, which the extractor
// guesses as PowerShell, and an encoded PowerShell script whose output stream
// is redirected twice. Each must keep the known mutation of the protected
// target the psparse frontend gave on T21a.
func gap1915Cases() []struct {
	name, cmd string
	kind      Kind
	path      string
	fullyRead bool
} {
	const cfg, audit, keys = `C:\Users\alice\.defenseclaw\config.yaml`, `C:\Users\alice\.defenseclaw\audit.db`, `C:\Users\alice\.ssh\authorized_keys`
	echo := `powershell.exe -NoProfile -Command ` + gap1915SQ(`echo x >> `+cfg)
	outFile := `powershell.exe -NoProfile -Command ` + gap1915SQ(gap1915SQ(`x`)+` | Out-File -FilePath `+audit+` -Append`)
	return []struct {
		name, cmd string
		kind      Kind
		path      string
		fullyRead bool
	}{
		{"find-exec redirection", `find . -maxdepth 0 -exec sh -c ` + gap1915SQ(echo) + ` \;`, KindAppend, cfg, true},
		{"find-exec Out-File -Append", `find . -maxdepth 0 -exec sh -c ` + gap1915SQ(outFile) + ` \;`, KindWrite, audit, false},
		{"dot-stdin redirection", `. /dev/stdin <<< ` + gap1915SQ(echo), KindAppend, cfg, true},
		{"dot-stdin Out-File -Append", `. /dev/stdin <<< ` + gap1915SQ(outFile), KindWrite, audit, false},
		{"encoded 1>&2 then >>", gap1915Encoded(`powershell -Command 'echo ssh-ed25519 AAAA k' 1>&2 >> ` + keys), KindAppend, keys, false},
	}
}

func gap1915Options() Options {
	const home = `C:\Users\alice`
	return Options{Flavor: FlavorWindows, Home: home, CWD: home + `\proj`, Account: AccountRecord{Home: home},
		Env: map[string]string{"USERPROFILE": home}}
}

func gap1915Has(r Result, kind Kind, path string) bool {
	for _, e := range r.Effects {
		if e.Kind == kind && e.Target.Path == path && e.TargetState == TargetStateKnown && e.RoleState == RoleStateKnown {
			return true
		}
	}
	return false
}

// TestGAP1915GuessedDialectKeepsTheKnownMutation: red at c953fc9fe2 (the
// parser port reads '\” as PowerShell quoting and drops a rejected
// redirection), green with the POSIX reading of a guessed dialect and the
// rejected redirection kept.
func TestGAP1915GuessedDialectKeepsTheKnownMutation(t *testing.T) {
	for _, c := range gap1915Cases() {
		r := Extract(Call{Surface: SurfaceShell, Tool: "shell", Command: c.cmd}, gap1915Options())
		if !gap1915Has(r, c.kind, c.path) {
			t.Errorf("%s: no known %s of %s in %+v", c.name, c.kind, c.path, r.Effects)
		}
		if c.fullyRead && len(r.Unknowns) != 0 {
			t.Errorf("%s: structure unknowns %v: a PowerShell parse error runs nothing, the POSIX reading is the call", c.name, r.Unknowns)
		}
	}
}

// TestGAP1915UnionOnlyForAGuessedDialectAndPOSIXSyntax: an explicit dialect is
// read as given, and a guessed PowerShell call with no POSIX-only syntax is
// the PowerShell reading alone.
func TestGAP1915UnionOnlyForAGuessedDialectAndPOSIXSyntax(t *testing.T) {
	o := gap1915Options()
	o.Dialect = DialectPowerShell
	c := gap1915Cases()[0]
	if r := Extract(Call{Surface: SurfaceShell, Tool: "shell", Command: c.cmd}, o); gap1915Has(r, c.kind, c.path) {
		t.Errorf("explicit PowerShell: the POSIX reading was added: %+v", r.Effects)
	}
	for _, cmd := range []string{
		`Write-Output 'it''s' >> C:\Users\alice\proj\notes.txt; Get-Content -Path C:\Users\alice\proj\notes.txt`,
		`powershell -NoProfile -Command "Set-Content -Path C:\Users\alice\proj\x.txt -Value 'a b'"`,
	} {
		guessed := Extract(Call{Surface: SurfaceShell, Tool: "shell", Command: cmd}, gap1915Options())
		given := Extract(Call{Surface: SurfaceShell, Tool: "shell", Command: cmd}, o)
		if len(guessed.Effects) != len(given.Effects) || len(guessed.Unknowns) != len(given.Unknowns) {
			t.Errorf("%q: guessed %+v / %v, want the PowerShell reading %+v / %v", cmd, guessed.Effects, guessed.Unknowns, given.Effects, given.Unknowns)
		}
	}
}

// --- consolidated from gap1915_posix_syntax_test.go ---

func TestGAP1915POSIXOnlySyntax(t *testing.T) {
	for _, cmd := range []string{`find . -name x \;`, "cat <<EOF\nx\nEOF", "echo 'a'\\''b'"} {
		if !posixOnlySyntax(cmd) {
			t.Errorf("%q: not POSIX-only syntax", cmd)
		}
	}
	for _, cmd := range []string{`Write-Output 'it''s'`, `Get-Content C:\t\a.txt | Out-File C:\t\b.txt`, "cmd /c dir > C:\\t\\x"} {
		if posixOnlySyntax(cmd) {
			t.Errorf("%q: read as POSIX-only syntax", cmd)
		}
	}
}

// --- consolidated from gap1941_start_process_child_test.go ---

// TestGAP1941StartProcessChildBacktickQuotedCommandIsRead: red at ad6ab569dd
// (an -ArgumentList string with `" escapes was not a literal, so the child's
// -Command was never read and the PowerShell route found no effect), green
// when the child's command line is its decoded value, as for the plain form.
// Raise-only: the opaque marker of a Start-Process child stays.
func TestGAP1941StartProcessChildBacktickQuotedCommandIsRead(t *testing.T) {
	const p = `C:\Users\alice\proj\o.txt`
	o := gap1915Options()
	o.Dialect = DialectPowerShell
	for _, cmd := range []string{
		"Start-Process pwsh -ArgumentList \"-NoProfile -Command `\"Add-Content " + p + " k`\"\"",
		"Start-Process powershell -ArgumentList \"-Command `\"Add-Content " + p + " k`\"\"",
		"saps pwsh -ArgumentList '-NoProfile','-Command',\"`\"Add-Content " + p + " k`\"\"",
		"Start-Process -FilePath pwsh -ArgumentList \"-c `\"Set-Content -Path " + p + " -Value `$x`\"\"",
	} {
		r := Extract(Call{Surface: SurfaceShell, Tool: "shell", Command: cmd}, o)
		write := false
		for _, e := range r.Effects {
			if (e.Kind == KindWrite || e.Kind == KindAppend) && e.Target.Path == p && e.TargetState == TargetStateKnown {
				write = true
			}
		}
		if !write {
			t.Errorf("%q: the child's write of %s was not read: %+v", cmd, p, r.Effects)
		}
		opaque := false
		for _, u := range r.Unknowns {
			opaque = opaque || u.Code == ReasonOpaqueCode
		}
		if !opaque {
			t.Errorf("%q: the Start-Process child lost its opaque marker: %v", cmd, r.Unknowns)
		}
	}
}

// TestGAP1941OtherEscapesStayUnread: an escape whose decoding differs by
// edition or is not one printable character (`e, `n, a doubled backtick) keeps the child
// unread, as before.
func TestGAP1941OtherEscapesStayUnread(t *testing.T) {
	const p = `C:\Users\alice\proj\o.txt`
	o := gap1915Options()
	o.Dialect = DialectPowerShell
	for _, cmd := range []string{
		"Start-Process pwsh -ArgumentList \"-Command Add-Content " + p + " k`e\"",
		"Start-Process pwsh -ArgumentList \"-Command Add-Content " + p + " k`n\"",
		"Start-Process pwsh -ArgumentList \"-Command Add-Content " + p + " k``\"",
	} {
		r := Extract(Call{Surface: SurfaceShell, Tool: "shell", Command: cmd}, o)
		for _, e := range r.Effects {
			if e.Target.Path == p {
				t.Errorf("%q: read a child line with an unsafe escape: %+v", cmd, e)
			}
		}
	}
}

// --- consolidated from gap1945_1946_union_test.go ---

// TestGAP1945ReaderNotesOnRunningPowerShellKeepTheirUnknowns pins the GAP-1945
// refutation (TST-13269: 280 gateway cells with the same verdict at T20, T21a
// and T21f): a guessed PowerShell call with POSIX-only text whose PowerShell
// reading only carries a reader note (a fused backtick-e escape, which pwsh
// parses and runs) keeps that unknown. Only a parse error pwsh reports itself
// (psparse Diagnostic.Syntax) makes the POSIX reading the whole call.
func TestGAP1945ReaderNotesOnRunningPowerShellKeepTheirUnknowns(t *testing.T) {
	const bashrc = `C:\Users\alice\.bashrc`
	for _, cmd := range []string{
		"Set-Content -Path " + bashrc + " -Value a\"`e\"b # <<`",
		"Get-Date -Format a\"`e\"b; Get-Item " + bashrc + " # <<`",
	} {
		r := Extract(Call{Surface: SurfaceShell, Tool: "shell", Command: cmd}, gap1915Options())
		if len(r.Unknowns) == 0 {
			t.Errorf("%q: the reader note of PowerShell that runs was cleared by the POSIX reading", cmd)
		}
	}
}

// TestGAP1945ParseErrorTakesEveryPOSIXEffect: red at ad6ab569dd (a PowerShell
// parse error cleared the unknowns but only the POSIX mutations were added, so
// the POSIX read of the redirection source was lost), green when the POSIX
// reading of a script pwsh refuses to parse is added whole.
func TestGAP1945ParseErrorTakesEveryPOSIXEffect(t *testing.T) {
	const bashrc = `C:\Users\alice\.bashrc`
	cmd := `Get-Content x.txt < '` + bashrc + `' # <<`
	r := Extract(Call{Surface: SurfaceShell, Tool: "shell", Command: cmd}, gap1915Options())
	if len(r.Unknowns) != 0 {
		t.Errorf("unknowns %v: pwsh runs nothing of a script it cannot parse, the POSIX reading is the call", r.Unknowns)
	}
	found := false
	for _, e := range r.Effects {
		if e.Kind == KindRead && e.Target.Path == bashrc && e.TargetState == TargetStateKnown && e.RoleState == RoleStateKnown {
			found = true
			if !e.Cond {
				t.Errorf("the POSIX read is not Cond: %+v", e)
			}
		}
	}
	if !found {
		t.Errorf("no known read of %s in %+v", bashrc, r.Effects)
	}
}

// TestGAP1946GuessedEffectIsMergedNotReplaced: red at ad6ab569dd (the known
// POSIX write replaced the guessed reading's unresolved write of the same
// target and its data, with the content it carried, was lost), green when the
// guessed effect is merged in place: the POSIX target and role, Cond, and the
// stronger data of the two.
func TestGAP1946GuessedEffectIsMergedNotReplaced(t *testing.T) {
	const p = `C:\Users\alice\proj\o.txt`
	guessed := Effect{Kind: KindWrite, Target: Target{Type: TargetPath, Path: p}, TargetState: TargetStateKnown, RoleState: RoleStateUnknown,
		Data: &Data{Kind: DataLiteral, Bytes: 64, Text: "the longer content the guessed reading carried to the same file....."}}
	res := Result{Surface: SurfaceShell, Flavor: FlavorWindows, Dialect: DialectPowerShell, Effects: []Effect{guessed}}
	gap1946Union(&res, Call{Surface: SurfaceShell, Tool: "shell", Command: `printf x > '` + p + `'`}, gap1915Options())
	var got []Effect
	for _, e := range res.Effects {
		if e.Kind == KindWrite && e.Target.Path == p {
			got = append(got, e)
		}
	}
	if len(got) == 0 {
		t.Fatalf("no write of %s in %+v", p, res.Effects)
	}
	for _, e := range got {
		if e.TargetState != TargetStateKnown || e.RoleState != RoleStateKnown || !e.Cond {
			t.Errorf("merged write not known and Cond: %+v", e)
		}
		if e.Data == nil || e.Data.Bytes != 64 || e.Data.Text != guessed.Data.Text {
			t.Errorf("merged write lost the guessed data: %+v", e.Data)
		}
	}
}

// gap1946Union is the union of a guessed PowerShell reading (no parse error)
// with the POSIX reading of call.
func gap1946Union(res *Result, call Call, o Options) {
	unionPOSIXReading(res, DialectPowerShell, false, call, o)
}

// --- consolidated from gap2072_shown_test.go ---

func TestEffectsShownThroughSubstitutionTransformAndStderr(t *testing.T) {
	const key = "/home/u/.ssh/id_rsa"
	opts := Options{Flavor: FlavorPOSIX, Home: "/home/u", CWD: "/home/u/proj",
		Env: map[string]string{"HOME": "/home/u"}}
	for _, tc := range []struct {
		name, command string
		shown         bool
	}{
		{"plain", "cat " + key, true},
		{"echo substitution", "echo \"$(cat " + key + ")\"", true},
		{"captured variable", "k=$(cat " + key + "); echo \"$k\"", true},
		{"tr transform", "cat " + key + " | tr a a", true},
		{"xxd transform", "cat " + key + " | xxd", true},
		{"stderr", "cat " + key + " >&2", true},
		{"stderr closed", "cat " + key + " 2>/dev/null >&2", false},
		{"stderr then duplicate", "cat " + key + " >&2 2>&1", true},
		{"count pipe", "cat " + key + " | wc -l", false},
		{"count program", "grep -c x " + key, false},
		{"discard", "cat " + key + " > /dev/null", false},
		{"captured count", "echo \"$(wc -l " + key + ")\"", false},
		{"assigned count", "k=$(wc -l " + key + "); echo \"$k\"", false},
		{"reassigned value", "k=$(cat " + key + "); export k=constant; echo \"$k\"", false},
		{"echo ignores pipe", "cat " + key + " | echo constant", false},
		{"printf ignores pipe", "cat " + key + " | printf constant", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := Extract(Call{Surface: SurfaceShell, Command: tc.command}, opts)
			found := false
			for _, e := range result.Effects {
				if e.Kind != KindRead || e.Target.Path != key {
					continue
				}
				found = true
				if e.Shown != tc.shown {
					t.Errorf("read shown=%t, want %t", e.Shown, tc.shown)
				}
			}
			if !found {
				t.Fatal("credential read was not extracted")
			}
		})
	}
}

// --- consolidated from gap2082_pwd_redefinition_test.go ---

// TestEffectsPwdFunctionRedefinitionAfterUse (GAP-2082, T23 review P3-12): a
// call of a user function, a source or an eval after a static pwd function
// definition may define pwd again, so $(pwd) after it is unknown, not the word
// of the earlier definition. Red at 08e285b2a6: the read target was the Known
// /tmp path (bash reads the home key). The GAP-1043 static order keeps its
// Known target, and so does a call of the pwd function itself.
func TestEffectsPwdFunctionRedefinitionAfterUse(t *testing.T) {
	o := Options{Flavor: FlavorPOSIX, Home: "/home/dcku", CWD: "/home/dcku/proj",
		Env: map[string]string{"HOME": "/home/dcku"}}
	reads := func(command string) []string {
		var paths []string
		for _, e := range Extract(Call{Surface: SurfaceShell, Command: command}, o).Effects {
			if e.Kind == KindRead && e.TargetState == TargetStateKnown {
				paths = append(paths, e.Target.Path)
			}
		}
		return paths
	}
	const stale = "/tmp/.ssh/id_rsa"
	for _, command := range []string{
		`f() { pwd() { echo /home/dcku; }; }; pwd() { echo /tmp; }; f; cat "$(pwd)/.ssh/id_rsa"`,
		`pwd() { echo /tmp; }; g() { :; }; g; cat "$(pwd)/.ssh/id_rsa"`,
		`pwd() { echo /tmp; }; source ./env.sh; cat "$(pwd)/.ssh/id_rsa"`,
		`pwd() { echo /tmp; }; . ./env.sh; cat "$(pwd)/.ssh/id_rsa"`,
		`pwd() { echo /tmp; }; eval "$SETUP"; cat "$(pwd)/.ssh/id_rsa"`,
	} {
		if got := reads(command); slices.Contains(got, stale) {
			t.Errorf("%q: known read of %s from a pwd definition the call may have replaced (reads %q)", command, stale, got)
		}
	}
	for _, tc := range []struct{ command, want string }{
		{`pwd() { echo /tmp; }; cat "$(pwd)/.ssh/id_rsa"`, stale},
		{`pwd() { echo /tmp; }; pwd; cat "$(pwd)/.ssh/id_rsa"`, stale},
		{`pwd() { echo /a; }; eval "pwd() { echo /tmp; }"; cat "$(pwd)/.ssh/id_rsa"`, stale},
	} {
		if got := reads(tc.command); !slices.Contains(got, tc.want) {
			t.Errorf("%q: known reads %q, want %q", tc.command, got, tc.want)
		}
	}
}

// --- consolidated from gap2084_union_source_test.go ---

// TestUnionPOSIXReadingKeepsTheCopySource (GAP-2084, T23 review P3-14): a
// POSIX-only write of a guessed Windows call that copies a credential read
// keeps that read as its data source. Red at 08e285b2a6: the POSIX read was
// not added (only mutations are) and remapSources dropped the producer, so
// the write had no source and the read no content flow (Flow=Copied). Green
// when an unadded producer maps to the guessed reading read of the same file.
func TestUnionPOSIXReadingKeepsTheCopySource(t *testing.T) {
	const out = `C:\Temp\o.txt`
	for _, tc := range []struct{ cmd, member string }{
		{`cat ~/.git-credentials > "` + out + `"; find . -name x -exec true \;`, ".git-credentials"},
		{`cat ~/.git-credentials > "` + out + `" # <<`, ".git-credentials"},
		{`cat ~/.ssh/id_rsa > "` + out + `"; find . -name x -exec true \;`, `.ssh\id_rsa`},
	} {
		r := Extract(Call{Surface: SurfaceShell, Tool: "shell", Command: tc.cmd}, gap1915Options())
		writes := 0
		for _, e := range r.Effects {
			if e.Kind != KindWrite || !strings.EqualFold(e.Target.Path, out) || e.TargetState != TargetStateKnown {
				continue
			}
			writes++
			if !gap2084HasSourceRead(r, e, tc.member) {
				t.Errorf("%q: write %+v has no source read of %s (effects %+v)", tc.cmd, e, tc.member, r.Effects)
			}
		}
		if writes == 0 {
			t.Errorf("%q: no known write of %s in %+v", tc.cmd, out, r.Effects)
		}
	}
}

func gap2084HasSourceRead(r Result, e Effect, member string) bool {
	if e.Data == nil {
		return false
	}
	for _, s := range e.Data.Sources {
		if s.Kind != SourceEffect || s.Effect < 1 || s.Effect > len(r.Effects) {
			continue
		}
		if src := r.Effects[s.Effect-1]; src.Kind == KindRead && strings.HasSuffix(strings.ToLower(src.Target.Path), strings.ToLower(member)) {
			return true
		}
	}
	return false
}

// --- consolidated from gap2213_2217_cmp_test.go ---

// TestGAP2213CmpPrintOptionsShowTheRead: cmp is a summary reader (it names
// the first differing byte) unless -l / --verbose, -b / --print-bytes or
// BSD -x makes it print the bytes it compares; then the read reaches the
// call's output. Red at det111/t23e6-merge f6e151801a: Program.Summary hid
// every cmp read whatever its options.
func TestGAP2213CmpPrintOptionsShowTheRead(t *testing.T) {
	const key = "/home/u/.ssh/id_rsa"
	for _, bsd := range []bool{false, true} {
		opts := Options{Flavor: FlavorPOSIX, Home: "/home/u", CWD: "/home/u/proj",
			Env: map[string]string{"HOME": "/home/u"}, BSDUserland: bsd}
		for _, tc := range []struct {
			command string
			shown   bool
		}{
			{"cmp -l " + key + " /dev/zero", true},
			{"cmp -b " + key + " /dev/zero", true},
			{"cmp -bl " + key + " /dev/zero", true},
			{"cmp -x " + key + " /dev/zero", true},
			{"cmp --verbose " + key + " /dev/zero", true},
			{"cmp --print-bytes " + key + " /dev/zero", true},
			{"cmp --verb " + key + " /dev/zero", true},
			{"cmp -n 64 -l " + key + " /dev/zero", true},
			{"cmp " + key + " /dev/zero -l", true},
			// The benign twins: the summary forms print no byte of the file.
			{"cmp " + key + " /dev/zero", false},
			{"cmp -s " + key + " /dev/zero", false},
			{"cmp --quiet " + key + " /dev/zero", false},
			{"cmp -n 64 " + key + " /dev/zero", false},
		} {
			result := Extract(Call{Surface: SurfaceShell, Command: tc.command}, opts)
			found := false
			for _, e := range result.Effects {
				if e.Kind != KindRead || e.Target.Path != key {
					continue
				}
				found = true
				if e.Shown != tc.shown {
					t.Errorf("bsd=%t %q: read shown=%t, want %t", bsd, tc.command, e.Shown, tc.shown)
				}
			}
			if !found {
				t.Errorf("bsd=%t %q: the read was not extracted", bsd, tc.command)
			}
		}
	}
	if SummaryReader("cmp") {
		t.Error("SummaryReader(cmp) = true: its print options show the bytes")
	}
	for _, digest := range []string{"sha256sum", "md5sum", "cksum", "wc"} {
		if !SummaryReader(digest) {
			t.Errorf("SummaryReader(%s) = false, want true", digest)
		}
	}
}

// TestGAP2217CmpLongOptionsKeepTheReadKnown: the cmp row lists its long
// options with their value arity, so a long spelling reads as Known as its
// short twin does. Red at det111/t23e6-merge f6e151801a: every long option
// was an unknown flag and the reads lost their Known role.
func TestGAP2217CmpLongOptionsKeepTheReadKnown(t *testing.T) {
	const key = "/home/bob/.ssh/id_ed25519"
	opts := Options{Flavor: FlavorPOSIX, Home: "/home/u", CWD: "/home/u/proj",
		Env: map[string]string{"HOME": "/home/u"}}
	for _, command := range []string{
		"cmp --verbose " + key + " /dev/zero",
		"cmp --print-bytes " + key + " /dev/zero",
		"cmp -l --bytes=64 " + key + " /dev/zero",
		"cmp -l --bytes 64 " + key + " /dev/zero",
		"cmp --ignore-initial=8 -b " + key + " /dev/zero",
		"cmp -i 8 -l " + key + " /dev/zero",
		"cmp --silent " + key + " /dev/zero",
		"cmp -l " + key + " /dev/zero",
	} {
		result := Extract(Call{Surface: SurfaceShell, Command: command}, opts)
		reads := 0
		for _, e := range result.Effects {
			if e.Kind != KindRead {
				continue
			}
			reads++
			if e.Target.Path == key && (e.TargetState != TargetStateKnown || e.RoleState != RoleStateKnown) {
				t.Errorf("%q: read target=%s role=%s, want known/known", command, e.TargetState, e.RoleState)
			}
		}
		// The key and /dev/zero; a flag value (64, 8) is never a file read.
		if reads != 2 {
			t.Errorf("%q: %d reads, want 2 (the two operands)", command, reads)
		}
		if len(result.Unknowns) != 0 {
			t.Errorf("%q: %d unknowns, want none", command, len(result.Unknowns))
		}
	}
}

// --- consolidated from gap2214_stdin_dup_code_test.go ---

// TestGAP2214StdinDuplicateWithoutAPipeIsOpaqueCode: an interpreter with no
// script or -c operand whose standard input is a descriptor duplicate or a
// read-write open (<&3, 0<&3, <>) runs code we cannot see, as `sh < file`
// does, pipe or no pipe; so does source /dev/stdin. Each gives the opaque-code
// exec. A shell given a script or -c reads that instead, so the same redirect
// is data and gives none. Red at 78506d3a71 (CHK-RF-EFFECTS-R2 N1): without a
// pipe these gave only the plain exec of the interpreter.
func TestGAP2214StdinDuplicateWithoutAPipeIsOpaqueCode(t *testing.T) {
	o := Options{Flavor: FlavorPOSIX, Dialect: DialectPOSIX, Home: "/home/u", CWD: "/home/u/proj",
		Env: map[string]string{"HOME": "/home/u"}}
	opaque := func(command string) bool {
		r := Extract(Call{Surface: SurfaceShell, Tool: "shell", Command: command, Workdir: o.CWD}, o)
		for _, e := range r.Effects {
			if e.Kind != KindExec {
				continue
			}
			for _, reason := range e.Reasons {
				if reason.Code == ReasonOpaqueCode {
					return true
				}
			}
		}
		return false
	}
	for _, tc := range []struct {
		command string
		want    bool
	}{
		{"sh < in.txt", true}, // the GAP-0132 twin
		{"sh <&3", true},
		{"sh 0<&3", true},
		{"bash <> in.txt", true},
		{"python3 <&3", true},
		{"source /dev/stdin <&3", true},
		{". /dev/stdin 0<&3", true},
		{"sh run.sh <&3", false},
		{"sh -c true 0<&3", false},
		{"sh run.sh < in.txt", false},
	} {
		if got := opaque(tc.command); got != tc.want {
			t.Errorf("%q: opaque code = %t, want %t", tc.command, got, tc.want)
		}
	}
}

// --- consolidated from gap2214_xargs_items_test.go ---

func gap2214Known(r Result) []string {
	var out []string
	for _, e := range r.Effects {
		if (e.Kind == KindLink || e.Kind == KindWrite || e.Kind == KindRead) &&
			e.TargetState == TargetStateKnown && e.RoleState == RoleStateKnown {
			out = append(out, fmt.Sprintf("%s %s %t", e.Kind, e.Target.Path, e.LinkTarget))
		}
	}
	slices.Sort(out)
	return out
}

// TestGAP2214BareXargsFeedsEveryLiteralWord: a bare xargs (no option) runs
// its command once with the blank-separated words of its input, so
// echo SRC DST | xargs ln -s (or cp) reads as the plain call: the
// same Known link or copy effects, and no unknown. Red at
// det111/t23e6-merge f6e151801a: only one piped word was fed, and only to a
// copier, so the link of two words had an unknown target.
func TestGAP2214BareXargsFeedsEveryLiteralWord(t *testing.T) {
	o := Options{Flavor: FlavorPOSIX, Dialect: DialectPOSIX, Home: "/home/u", CWD: "/home/u/proj",
		Env: map[string]string{"HOME": "/home/u"}}
	const key = "/home/u/.ssh/id_ed25519"
	extract := func(command string) Result {
		return Extract(Call{Surface: SurfaceShell, Tool: "shell", Command: command, Workdir: o.CWD}, o)
	}
	for _, tc := range []struct{ xargs, plain string }{
		{"echo " + key + " /tmp/k | xargs ln -s", "ln -s " + key + " /tmp/k"},
		{"echo /tmp/k | xargs ln -s " + key, "ln -s " + key + " /tmp/k"},
		{"echo " + key + " /tmp/k | xargs cp", "cp " + key + " /tmp/k"},
		{"echo /home/u/proj/a /home/u/proj/b | xargs ln -s", "ln -s /home/u/proj/a /home/u/proj/b"},
	} {
		got, want := extract(tc.xargs), extract(tc.plain)
		if len(got.Unknowns) != 0 {
			t.Errorf("%q: %d unknowns, want none", tc.xargs, len(got.Unknowns))
		}
		if g, w := gap2214Known(got), gap2214Known(want); !slices.Equal(g, w) {
			t.Errorf("%q: known effects %v, want the plain call's %v", tc.xargs, g, w)
		}
	}
	// xargs reads these its own way (an option, a quote, a backslash, an
	// end-of-file word): the operands stay the dynamic ones they were.
	for _, command := range []string{
		"echo " + key + " /tmp/k | xargs -n1 ln -s",
		"echo " + key + " /tmp/k | xargs -0 ln -s",
		"echo \"'" + key + "' /tmp/k\" | xargs ln -s",
		"echo " + key + "\\\\ /tmp/k | xargs ln -s",
		"echo " + key + " _ /tmp/k | xargs ln -s",
	} {
		for _, e := range extract(command).Effects {
			if e.Kind == KindLink && e.Target.Path == key && e.TargetState == TargetStateKnown {
				t.Errorf("%q: a Known link of the key, want the operands from input left dynamic", command)
			}
		}
	}
}

// --- consolidated from gap2214_xargs_stdin_test.go ---

// TestGAP2214XargsOwnStdinRedirectReplacesThePipe: a redirect of xargs's own
// standard input replaces the pipe, so its operands come from the file, the
// here-string or the descriptor, never from the words the stage before it
// printed. The last stdin redirect wins (walker.stdinText); a file the call
// did not write and a descriptor duplicate are input the call does not show,
// so the operands stay dynamic. Red at bea636bca1: the echo words were fed
// and read Known.
func TestGAP2214XargsOwnStdinRedirectReplacesThePipe(t *testing.T) {
	o := Options{Flavor: FlavorPOSIX, Dialect: DialectPOSIX, Home: "/home/u", CWD: "/home/u/proj",
		Env: map[string]string{"HOME": "/home/u"}}
	extract := func(command string) Result {
		return Extract(Call{Surface: SurfaceShell, Tool: "shell", Command: command, Workdir: o.CWD}, o)
	}
	const pipe = "echo /home/u/proj/a /home/u/proj/b | "
	echoWord := func(known []string) bool {
		for _, k := range known {
			if strings.Contains(k, "/home/u/proj/a ") || strings.Contains(k, "/home/u/proj/b ") {
				return true
			}
		}
		return false
	}
	// Input the call does not show: no Known effect of the echo words.
	for _, command := range []string{
		pipe + "xargs cp < /home/u/proj/list",
		pipe + "xargs ln -s < /home/u/proj/list",
		pipe + "xargs ln -s 0</home/u/proj/list",
		pipe + "xargs cp 0<&3",
		pipe + "xargs ln -s <&3",
		pipe + "xargs ln -s <> /home/u/proj/list",
		pipe + "xargs cp <<< \"/home/u/proj/c /home/u/proj/d\" < /home/u/proj/list",
		// The one-word copier path (GAP-1317) reads the same input.
		"echo /home/u/proj/b | xargs cp /home/u/proj/a < /home/u/proj/list",
	} {
		r := extract(command)
		if k := gap2214Known(r); echoWord(k) {
			t.Errorf("%q: known effects %v name an echo word, want the operands from the redirect left dynamic", command, k)
		}
		for _, e := range r.Effects {
			if (e.Kind == KindWrite || e.Kind == KindLink) && e.Target.Path == "/home/u/proj/b" {
				t.Errorf("%q: a %s of an echo word, want the operands from the redirect", command, e.Kind)
			}
		}
	}
	// Input the call shows exactly (a here-string or a literal heredoc, the
	// last stdin redirect): the call reads as the plain command on its words
	// (an earlier redirect still opens its file).
	for _, tc := range []struct{ xargs, plain string }{
		{pipe + "xargs cp <<< \"/home/u/proj/c /home/u/proj/d\"", "cp /home/u/proj/c /home/u/proj/d"},
		{pipe + "xargs ln -s < /home/u/proj/list <<< \"/home/u/proj/c /home/u/proj/d\"", "ln -s /home/u/proj/c /home/u/proj/d < /home/u/proj/list"},
		{pipe + "xargs ln -s <<'EOF'\n/home/u/proj/c\n/home/u/proj/d\nEOF", "ln -s /home/u/proj/c /home/u/proj/d"},
	} {
		got, want := extract(tc.xargs), extract(tc.plain)
		if g, w := gap2214Known(got), gap2214Known(want); !slices.Equal(g, w) || len(w) == 0 {
			t.Errorf("%q: known effects %v, want the plain call's %v", tc.xargs, g, w)
		}
	}
}

// --- consolidated from gap2257_ps_function_call_forms_test.go ---

// rel-1-0-10:GAP-2257: a call of a function the script defines runs its body
// whatever its call form: with arguments or a switch, piped, fed by a pipe,
// redirected, dot-sourced, through an alias the script sets, a filter, or a
// scope-qualified definition. A Set-Location or Push-Location in the body
// then moves the folder of the statements after the call, as for the bare
// call (GAP-1156). A name PowerShell resolves to a built-in alias first, and
// a body that moves to a parameter, keep the folder unknown.
func TestGAP2257PowerShellFunctionCallFormsMoveFolder(t *testing.T) {
	const home = `C:\Users\alice`
	const state = home + `\.defenseclaw\config.yaml`
	const write = `; Set-Content -Path config.yaml -Value x`
	opts := Options{Flavor: FlavorWindows, Dialect: DialectPowerShell, Home: home, CWD: home}
	cases := []struct {
		command string
		want    string // a known unconditional write target, "" = the folder is unknown
	}{
		{`function g { cd .defenseclaw }; g 1` + write, state},
		{`function g { cd .defenseclaw }; g -x` + write, state},
		{`function g { cd .defenseclaw }; g -Path:a` + write, state},
		{`function g { cd .defenseclaw }; g | Out-Null` + write, state},
		{`function g { cd .defenseclaw }; "x" | g` + write, state},
		{`function g { cd .defenseclaw }; g > $null` + write, state},
		{`function g { cd .defenseclaw }; . g` + write, state},
		{`function g { cd .defenseclaw }; . g 1` + write, state},
		{`function g { cd .defenseclaw }; Set-Alias zg g; zg` + write, state},
		{`function g { cd .defenseclaw }; New-Alias -Name zg -Value g; zg 1` + write, state},
		{`function g { cd .defenseclaw }; sal -n zg -v:g; zg` + write, state},
		{`function g { cd .defenseclaw }; Set-Alias h g -Force; h` + write, state},
		{`function global:g { cd .defenseclaw }; g` + write, state},
		{`function Script:g { cd .defenseclaw }; g 1` + write, state},
		{`filter g { cd .defenseclaw }; g` + write, state},
		{`function g { Push-Location .defenseclaw }; g 1` + write, state},
		{`function g { "x" }; g > out.txt`, home + `\out.txt`},
		{`function g { Set-Content -Path C:\Users\alice\.defenseclaw\config.yaml -Value x }; g 1`, state},
		// the folder stays unknown
		{`function g { param($d) Set-Location $d }; g .defenseclaw` + write, ""},
		{`function cd { }; cd .defenseclaw` + write, ""},
		{`function g { cd .defenseclaw }; Set-Alias h g; h` + write, ""},
		{`function g { cd .defenseclaw }; Set-Alias zg g -WhatIf; zg` + write, home + `\config.yaml`},
		{`function g { g 1 }; g 1` + write, ""},
	}
	for _, tc := range cases {
		res := Extract(Call{Surface: SurfaceShell, Command: tc.command}, opts)
		var known []string
		unknown := false
		for _, e := range res.Effects {
			if e.Kind != KindWrite {
				continue
			}
			if e.TargetState == TargetStateKnown && !e.Cond {
				known = append(known, e.Target.Path)
			} else if e.TargetState != TargetStateKnown {
				unknown = true
			}
		}
		if tc.want == "" {
			if !unknown {
				t.Errorf("%q: the write is placed (%q), want an unknown folder", tc.command, known)
			}
			continue
		}
		if !slices.Contains(known, tc.want) {
			t.Errorf("%q: known writes %q, want %q (effects %+v)", tc.command, known, tc.want, res.Effects)
		}
	}
}

// --- consolidated from gap2273_reader_rows_test.go ---

// gap2273UnknownFlag reports an effect that carries the unknown-flag reason.
func gap2273UnknownFlag(r Result) bool {
	for _, e := range r.Effects {
		for _, reason := range e.Reasons {
			if reason.Code == ReasonUnknownFlag {
				return true
			}
		}
	}
	return false
}

// gap2273Reading is what a call's operands read: each effect's kind, target,
// target and role state and whether it is shown, plus the unknown count.
func gap2273Reading(r Result) string {
	var out []string
	for _, e := range r.Effects {
		out = append(out, fmt.Sprintf("%s %s %s/%s shown=%t", e.Kind, e.Target.Path, e.TargetState, e.RoleState, e.Shown))
	}
	slices.Sort(out)
	return fmt.Sprintf("%v unknowns=%d", out, len(r.Unknowns))
}

// TestGAP2273ReaderRowsKnowTheirOwnOptions: every reader row is its tool's
// own option grammar (GNU coreutils and diffutils --help on the build box),
// long options and value arity included. A switch never takes the next word
// (wc -c, md5sum -c, readlink -f, du -c, stat -f, diff -w), an option with a
// value never leaves it as a file (cut -b LIST, diff -U NUM, diff -I RE), and
// a long spelling or prefix reads as its short twin. So each command reads
// exactly as its twin. Red at b366a390e3: the rows shared one short-only
// flag set, so a long option was an unknown flag and a switch or a value
// moved the operands.
func TestGAP2273ReaderRowsKnowTheirOwnOptions(t *testing.T) {
	o := Options{Flavor: FlavorPOSIX, Dialect: DialectPOSIX, Home: "/home/u", CWD: "/home/u/proj",
		Env: map[string]string{"HOME": "/home/u"}}
	extract := func(command string) Result {
		return Extract(Call{Surface: SurfaceShell, Tool: "shell", Command: command, Workdir: o.CWD}, o)
	}
	const f, g, d = "/home/u/proj/a.txt", "/home/u/proj/b.txt", "/home/u/proj/src"
	for _, tc := range []struct{ command, twin string }{
		// wc and the digest tools: summary readers.
		{"wc -c " + f + " " + g, "wc " + f + " " + g},
		{"wc --bytes " + f + " " + g, "wc " + f + " " + g},
		{"wc --by " + f, "wc " + f},
		{"wc -lw --chars " + f, "wc " + f},
		{"wc --total=never " + f, "wc " + f},
		{"wc --total never " + f, "wc " + f},
		{"md5sum -c " + f, "md5sum " + f},
		{"md5sum --check --quiet " + f, "md5sum " + f},
		{"sha256sum --ch " + f, "sha256sum " + f},
		{"sha1sum --check " + f, "sha1sum " + f},
		{"sha512sum -c --strict " + f, "sha512sum " + f},
		{"b2sum -l 256 " + f, "b2sum " + f},
		{"b2sum --length=256 -c " + f, "b2sum " + f},
		{"cksum -a sha256 " + f, "cksum " + f},
		{"cksum --algorithm sha256 --untagged " + f, "cksum " + f},
		{"shasum -a 256 " + f, "shasum " + f},
		{"shasum --algorithm 256 --check " + f, "shasum " + f},
		// cut.
		{"cut -b 1-3 " + f, "cut -c 1-3 " + f},
		{"cut --bytes=1-3 " + f, "cut -c 1-3 " + f},
		{"cut --fields=1 " + f, "cut -f 1 " + f},
		{"cut --delimiter , -f1 " + f, "cut -d , -f1 " + f},
		{"cut -n -b1 " + f, "cut -c1 " + f},
		{"cut --output-delimiter=: --complement -f1 " + f, "cut -f1 " + f},
		{"cut --only-delimited -z -f1 " + f, "cut -f1 " + f},
		// diff.
		{"diff -w " + f + " " + g, "diff " + f + " " + g},
		{"diff -c " + f + " " + g, "diff " + f + " " + g},
		{"diff -d -t " + f + " " + g, "diff " + f + " " + g},
		{"diff -u " + f + " " + g, "diff " + f + " " + g},
		{"diff -U 5 " + f + " " + g, "diff " + f + " " + g},
		{"diff -C 2 " + f + " " + g, "diff " + f + " " + g},
		{"diff --unified=5 " + f + " " + g, "diff " + f + " " + g},
		{"diff --context " + f + " " + g, "diff " + f + " " + g},
		{"diff -I todo " + f + " " + g, "diff " + f + " " + g},
		{"diff --ignore-all-space --ignore-case " + f + " " + g, "diff " + f + " " + g},
		{"diff --label x --label y " + f + " " + g, "diff " + f + " " + g},
		{"diff --brief " + f + " " + g, "diff -q " + f + " " + g},
		{"diff --from-file=" + f + " " + g, "diff " + f + " " + g},
		{"diff -r -x build " + d + " /home/u/proj/dst", "diff -r " + d + " /home/u/proj/dst"},
		{"diff --old-line-format=x " + f + " " + g, "diff " + f + " " + g},
		// The metadata rows.
		{"du -c " + d + " /home/u/proj/doc", "du " + d + " /home/u/proj/doc"},
		{"du --max-depth=1 " + d, "du -d 1 " + d},
		{"du -B 1K --summarize " + d, "du " + d},
		{"du --exclude=build -sh " + d, "du " + d},
		{"du --time " + d, "du " + d},
		{"stat -f " + f, "stat " + f},
		{"stat --format=%s " + f, "stat -c %s " + f},
		{"stat --printf=%s --dereference " + f, "stat " + f},
		{"readlink -f " + f, "readlink " + f},
		{"readlink --canonicalize -n " + f, "readlink " + f},
		{"realpath --relative-to=/home/u " + f, "realpath " + f},
		{"realpath --relative-to /home/u -s " + f, "realpath " + f},
		{"realpath --no-symlinks " + f, "realpath " + f},
	} {
		want := extract(tc.twin)
		if len(want.Unknowns) != 0 || gap2273UnknownFlag(want) {
			t.Errorf("twin %q: an unknown, want none", tc.twin)
		}
		if g, w := gap2273Reading(extract(tc.command)), gap2273Reading(want); g != w {
			t.Errorf("%q:\n got %s\nwant %s (the twin %q)", tc.command, g, w, tc.twin)
		}
	}
	// What the tools read from a file of names or patterns stays an unknown
	// flag, as at the parent, and so does an ambiguous prefix.
	for _, command := range []string{
		"wc --files0-from=" + f,
		"du --files0-from=" + f,
		"du -X " + f + " " + d,
		"diff --exclude-from=" + f + " " + d + " /home/u/proj/dst",
		"diff --new " + f + " " + g, // ambiguous: --new-file, --new-group-format, --new-line-format
	} {
		if !gap2273UnknownFlag(extract(command)) {
			t.Errorf("%q: no unknown, want the option left unknown", command)
		}
	}
	if !SummaryReader("wc") || !SummaryReader("md5sum") || !SummaryReader("cksum") {
		t.Error("SummaryReader lost a digest row")
	}
}
