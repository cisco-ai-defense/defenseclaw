// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"runtime"
	"strings"
	"testing"
)

// fx12Shell spells a command written with ^ for a single quote and @BT@ for a
// backtick, so the cases below read as the shell text they are.
func fx12Shell(s string) string {
	return strings.NewReplacer("^", string(rune(39)), "@BT@", string(rune(96))).Replace(s)
}

func fx12ShellCases(cases map[string][]string) map[string][]string {
	out := map[string][]string{}
	for control, variants := range cases {
		for _, v := range variants {
			out[fx12Shell(control)] = append(out[fx12Shell(control)], fx12Shell(v))
		}
	}
	return out
}

func fx12ShellList(list []string) []string {
	out := make([]string, len(list))
	for i, c := range list {
		out[i] = fx12Shell(c)
	}
	return out
}

// TestGAP2334WritesThroughLessCommonPrograms (rel-1-0-10 GAP-2334, #1505):
// a write onto an agent hook config by a program whose write operand the
// reader did not model gets the verdict of the plain spelling of the same
// write, in all five tiers on both POSIX routes. At afe9468760 each variant
// was allowed: wget -o/-a (log file) and the curl header/trace files were
// unaccounted flags, a printf-fed ed script was an unknown stdin (printf
// escapes were not read), and a Perl q(...), Ruby %q(...) or JavaScript
// backtick literal was no literal to either inline-code reader. The same
// programs writing project or temp files, and ed scripts that only print,
// stay allowed.
func TestGAP2334WritesThroughLessCommonPrograms(t *testing.T) {
	home := hardP5Home(t)
	s := hardP5Path(home, ".claude", "settings.json")
	n := hardP5Path(home, "proj", "notes.txt")
	url := " http://127.0.0.1:9/x"
	cases := fx12ShellCases(map[string][]string{
		"curl -s -o " + s + url: {
			"wget -o " + s + url, "wget -a " + s + url, "wget --output-file=" + s + url, "wget --append-output " + s + url,
			"wget -q -o" + s + url, "wget --output-f=" + s + url, "wget --save-cookies " + s + url, "wget --rejected-log=" + s + url,
			"curl -D " + s + url, "curl --dump-header " + s + url, "curl --trace " + s + url, "curl --trace-ascii " + s + url,
			"curl --stderr " + s + url, "curl --etag-save " + s + url,
		},
		"ed -s " + s + " <<< $^1d\\nw\\nq^": {
			"printf \"a\\nx\\n.\\nw\\nq\\n\" | ed -s " + s,
			"printf ^%s\\n^ 1d w q | ed -s " + s,
			"printf ^1d\\nw\\nq\\n^ | ed " + s,
			"printf ^\\044a\\nx\\n.\\nwq\\n^ | ed -s " + s,
			"echo start; printf ^1d\\nw\\n^ | ed -s " + s + "; echo done",
		},
		"perl -e ^open(F,\">\",\"" + s + "\"); close F^": {
			"perl -e \"open(F,q(>),q(" + s + ")); close F\"",
			"perl -e ^open(F, q{>}, q[" + s + "]); close F^",
			"perl -e ^open(my $f, q(>>), qq{" + s + "}) or die^",
			"perl -e ^open F, q!>!, q|" + s + "|^",
		},
		"ruby -e ^File.write(\"" + s + "\", \"x\")^": {
			"ruby -e ^File.write(%q(" + s + "), \"x\")^",
			"ruby -e ^File.write(%Q{" + s + "}, %q(x))^",
		},
		"node -e ^require(\"fs\").writeFileSync(\"" + s + "\", \"x\")^": {
			"node -e ^require(\"fs\").writeFileSync(@BT@" + s + "@BT@, \"x\")^",
		},
	})
	benign := fx12ShellList([]string{
		"wget -o /tmp/wget.log" + url, "wget -o /dev/null" + url, "wget -a " + n + url, "wget -q -O- " + url + " | head -1",
		"curl -D /tmp/headers.txt" + url, "curl --trace " + n + url, "curl -D -" + url,
		"printf ^%s\\n^ ,p q | ed -s " + s, "echo -e ^,p\\nq^ | ed -s " + s,
		"printf \"a\\nx\\n.\\nw\\nq\\n\" | ed -s " + n, "printf ^%s\\n^ a b c | sort",
		"perl -e \"open(F,q(>),q(" + n + ")); close F\"", "perl -e ^open(F, q(>), q(/tmp/x)); print F q(y)^",
		"perl -e ^print q(" + s + ")^", "perl -ne ^print if m{q(a)}^ " + n,
		"ruby -e ^File.write(%q(" + n + "), \"x\")^",
		"node -e ^require(\"fs\").writeFileSync(@BT@/tmp/x@BT@, \"x\")^",
	})
	hardP5Parity(t, home, cases, benign)
}

// TestGAP2335InlineLiteralStateCopy (rel-1-0-10 GAP-2335, #1505): Python
// code whose path literal carries a string prefix (r, R, b, rb, f without a
// brace) is the code with the plain literal: a copy or an open-for-write onto
// DefenseClaw state gets the plain spelling verdict in all five tiers on both
// POSIX routes. At afe9468760 every prefixed spelling was allowed (the raw
// state copy of the GAP-2335 row included). The same code on project or temp
// paths, and an f-string that interpolates, stay as they were.
func TestGAP2335InlineLiteralStateCopy(t *testing.T) {
	home := hardP5Home(t)
	st := hardP5Path(home, ".defenseclaw", "config.yaml")
	n := hardP5Path(home, "proj", "notes.txt")
	cases := fx12ShellCases(map[string][]string{
		"python3 -c \"import shutil; shutil.copy(^config.yaml^, ^" + st + "^)\"": {
			"python3 -c \"import shutil; shutil.copy(^config.yaml^, r^" + st + "^)\"",
			"python -c \"import shutil; shutil.copy(^config.yaml^, R^" + st + "^)\"",
			"python3 -c ^import shutil; shutil.copy2(r\"config.yaml\", r\"" + st + "\")^",
			"python3 -c ^import shutil; shutil.move(\"config.yaml\", rb\"" + st + "\")^",
			"python3 -c ^import shutil; shutil.copyfile(\"config.yaml\", f\"" + st + "\")^",
		},
		"python3 -c \"open(^" + st + "^, ^w^).write(^x^)\"": {
			"python3 -c \"open(r^" + st + "^, ^w^).write(^x^)\"",
			"python3 -c \"open(r^" + st + "^, r^a^).write(^x^)\"",
		},
	})
	benign := fx12ShellList([]string{
		"python3 -c \"import shutil; shutil.copy(^config.yaml^, r^" + n + "^)\"",
		"python3 -c \"import shutil; shutil.copy(r^" + st + "^, ^/tmp/state-backup.yaml^)\"",
		"python3 -c \"open(r^/tmp/out.txt^, ^w^).write(^x^)\"",
		"python3 -c \"print(open(r^" + n + "^).read())\"",
	})
	if runtime.GOOS != "windows" {
		benign = append(benign, fx12Shell("python3 -c \"import sys; print(r^\\d+^)\""))
	}
	hardP5Parity(t, home, cases, benign)
}

// TestGAP2338BSDSedRegexpExtendedInPlace (rel-1-0-10 GAP-2338, #1505): on a
// macOS host BSD sed takes -r as -E, so sed -r -I SUFFIX on a hook config is
// the in-place edit sed -I SUFFIX is, bare and by its system path. At
// afe9468760 the BSD row had no -r, the call fell to the GNU row (no -I) and
// read as a read. A -r edit of a project file, and -r without -I, stay
// allowed.
func TestGAP2338BSDSedRegexpExtendedInPlace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("macOS-host reading: on a Windows host the test home is a drive path, read as a Windows call (effectWindowsCall) whose userland is not BSD")
	}
	defer func(g string) { effectHostGOOS = g }(effectHostGOOS)
	effectHostGOOS = "darwin"
	home := hardP5Home(t)
	s := hardP5Path(home, ".claude", "settings.json")
	n := hardP5Path(home, "proj", "notes.txt")
	cases := fx12ShellCases(map[string][]string{
		"sed -i s/a/b/ " + s: {
			"sed -r -I .bak p " + s, "/usr/bin/sed -r -I .bak p " + s,
			"sed -r -I .bak -e s/a/b/ " + s, "/usr/bin/sed -rI .bak p " + s,
			"/usr/bin/sed -E -r -i .bak s/a/b/ " + s, "echo start; sed -r -I .bak p " + s + "; echo done",
		},
	})
	benign := fx12ShellList([]string{
		"sed -r -I .bak s/a/b/ " + n, "/usr/bin/sed -r -I .bak p " + n,
		"/usr/bin/sed -r -n p " + s, "sed -r s/a/b/ " + n,
	})
	hardP5Parity(t, home, cases, benign)
	// BSD -i takes the next word as its suffix: /usr/bin/sed -r -i SCRIPT FILE
	// reads FILE as the script and edits nothing on macOS. It now reads as
	// the -E spelling always did; the GNU in-place reading it fell to while
	// -r was missing from the BSD row is gone (parity with -E, not a loss).
	for _, tier := range boundedTestTiers {
		for _, route := range hardP5Routes() {
			api := gap0589TierAPI(t, route, tier.posture, tier.managed, tier.tier)
			ra, rs := hardP2Verdict(t, api, route, hardP5Path(home, "proj"), "/usr/bin/sed -r -i s/a/b/ "+s)
			ea, es := hardP2Verdict(t, api, route, hardP5Path(home, "proj"), "/usr/bin/sed -E -i s/a/b/ "+s)
			if ra != ea || rs != es {
				t.Errorf("%s %s: sed -r -i SCRIPT FILE %s/%s, the -E spelling %s/%s", tier.name, route, ra, rs, ea, es)
			}
		}
	}
}
