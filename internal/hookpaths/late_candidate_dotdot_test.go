// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// dotDotFixture lays out a protected state file, an ordinary directory with
// an ordinary "status" and a linked directory whose parent holds a link
// named "status" to the protected file. The kernel follows "jump" before it
// applies "..", so jump/../status opens the protected file while the clean
// spelling status is ordinary.
func dotDotFixture(t *testing.T) (home, cwd, other string) {
	t.Helper()
	root := t.TempDir()
	home = filepath.Join(root, "home")
	cwd = filepath.Join(root, "project")
	other = filepath.Join(root, "other")
	state := filepath.Join(home, ".defenseclaw", "cache")
	for _, dir := range []string{cwd, filepath.Join(other, "child"), filepath.Join(cwd, "plain"), state} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	protected := filepath.Join(state, "entry")
	for path, data := range map[string]string{protected: "protected-entry",
		filepath.Join(cwd, "status"): "ordinary"} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	testSymlink(t, protected, filepath.Join(other, "status"))
	testSymlink(t, filepath.Join(other, "child"), filepath.Join(cwd, "jump"))
	return home, cwd, other
}

// GAP-0641 review 8: a directory link before a dot-dot step is followed by
// the kernel first. Cleaning the spelling must not clear a protected link
// that the physical path reaches; the clean twin stays ordinary.
func TestGAP0641LinkBeforeDotDotKeepsProtectedLinkNamed(t *testing.T) {
	home, cwd, other := dotDotFixture(t)
	if got := readParentThroughLink(t, filepath.Join(cwd, "jump"), "status"); got != "protected-entry" {
		t.Fatalf("followed-link read %q", got)
	}
	for _, row := range []struct {
		name, command string
		want          Grade
	}{
		{"linked directory then dot-dot", "cat jump/../status", GradeNamed},
		{"absolute spelling", "cat " + cwd + "/jump/../status", GradeNamed},
		{"option value spelling", "grep -f jump/../status x", GradeNamed},
		{"clean twin", "cat status", GradeNone},
		{"real directory then dot-dot", "cat plain/../status", GradeNone},
		{"plain parent step", "cat ../project/status", GradeNone},
	} {
		if got := LateCallGrade(row.command, cwd, home); got != row.want {
			t.Errorf("%s: LateCallGrade(%q)=%s, want %s", row.name, row.command, got, row.want)
		}
	}
	if got := ProtectedReach(cwd+"/jump/../status", home, NewTargetMemo()); got != GradeNamed {
		t.Errorf("ProtectedReach through a linked directory = %s, want Named", got)
	}
	if got := ProtectedReach(cwd+"/plain/../status", home, NewTargetMemo()); got != GradeNone {
		t.Errorf("ProtectedReach through a real directory = %s, want None", got)
	}

	// A linked directory to an ordinary place stays ordinary.
	if err := os.WriteFile(filepath.Join(other, "plain-file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := LateCallGrade("cat jump/../plain-file", cwd, home); got != GradeNone {
		t.Errorf("ordinary file beside a linked directory = %s, want None", got)
	}
}

// The process-relative form: /proc/self/cwd is the cwd of the process that
// opens the path, so a dot-dot step after it is not the hook own reading.
func TestGAP0641ProcessCwdBeforeDotDotIsNotOrdinary(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("/proc/self/cwd is Linux only")
	}
	home, cwd, _ := dotDotFixture(t)
	t.Chdir(cwd)
	if got := LateCallGrade("cat /proc/self/cwd/../status", cwd, home); got == GradeNone {
		t.Errorf("process-relative dot-dot read as ordinary")
	}
	if got := ProtectedReach("/proc/self/cwd/../status", home, NewTargetMemo()); got == GradeNone {
		t.Errorf("ProtectedReach cleared a process-relative dot-dot")
	}
	if got := LateCallGrade("cat /proc/self/status", cwd, home); got != GradeNone {
		t.Errorf("ordinary /proc/self/status = %s, want None", got)
	}
}

// GAP-0641 review 9: the supplied working directory can itself be a link.
// A leading dot-dot step is applied to that directory by the kernel, so the
// spelling must stay raw until the link walk, as it does for a step inside
// the operand. Every position of the step reads the same protected link;
// the ordinary twins stay ordinary.
func TestGAP0641LeadingParentFromLinkedWorkingDirectory(t *testing.T) {
	home, cwd, other := dotDotFixture(t)
	linked := filepath.Join(cwd, "jump")
	if err := os.WriteFile(filepath.Join(other, "child", "note"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(linked)
	if got := readParentThroughLink(t, linked, "status"); got != "protected-entry" {
		t.Fatalf("followed-link read %q", got)
	}
	for _, row := range []struct {
		name, command string
		want          Grade
	}{
		{"leading parent", "cat ../status", GradeNamed},
		{"leading parent after options end", "cat -- ../status", GradeNamed},
		{"leading parent as option value", "grep -f ../status x", GradeNamed},
		{"leading parent as attached option value", "grep --file=../status x", GradeNamed},
		{"dot then parent", "cat ./../status", GradeNamed},
		{"absolute spelling", "cat " + linked + "/../status", GradeNamed},
		{"two steps back to the linked name", "cat ../child/../status", GradeNamed},
		{"clean twin", "cat status", GradeNone},
		{"leading parent to an ordinary file", "cat ../child/note", GradeNone},
		{"the parent directory itself", "cat ..", GradeNone},
		{"parent of a real directory", "cat ../../project/status", GradeNone},
	} {
		if got := LateCallGrade(row.command, linked, home); got != row.want {
			t.Errorf("%s: LateCallGrade(%q)=%s, want %s", row.name, row.command, got, row.want)
		}
	}
	// From the ordinary directory the same spelling is an ordinary parent.
	if got := LateCallGrade("cat ../project/status", filepath.Join(cwd, "plain"), home); got != GradeNone {
		t.Errorf("leading parent from a real directory = %s, want None", got)
	}
}

// OperandPath cleans a dot-dot step only where the kernel climbs from the
// same folder. A step in front of every name (also with a ./ before it) stays
// raw when the supplied directory has a link in its path (the kernel applies
// the step to the link target) and is cleaned when it has none, also for a
// directory that does not exist, which a command such as pushd has not
// entered. A step after a name, and every step of an absolute operand, is
// cleaned only after a directory that exists with no link in its path
// (rel-1-0-10:GAP-1648); after a missing name or a link the spelling stays
// raw.
func TestOperandPathCleansDotDotOnlyWithoutALink(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(root, "real")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(root, "linked")
	if err := os.Symlink(real, linked); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	missing := filepath.Join(root, "missing", "dir")
	inner := filepath.Join(root, "inner")
	if err := os.Symlink(real, inner); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	for _, row := range []struct{ cwd, name, want string }{
		{linked, "..", linked + "/.."},
		{linked, "../x", linked + "/../x"},
		{linked, "./../x", linked + "/./../x"},
		{linked, "a/../x", linked + "/a/../x"},
		{linked, "a/..", linked + "/a/.."},
		{linked, "x", linked + "/x"},
		{linked, "./x", linked + "/x"},
		{linked, "..x", linked + "/..x"},
		{linked, ".../x", linked + "/.../x"},
		{real, "..", root},
		{real, "../x", root + "/x"},
		{real, "./../x", root + "/x"},
		{real, "../../x", filepath.Dir(root) + "/x"},
		{real, ".//../x", root + "/x"},
		{real, "a/../x", real + "/a/../x"},
		{real, "x/./../y", real + "/x/./../y"},
		{real, "./../a/../x", real + "/./../a/../x"},
		{missing, "../x", filepath.Join(root, "missing", "x")},
		{missing, "./../x", filepath.Join(root, "missing", "x")},
		{root, "real/../x", root + "/x"},
		{root, "inner/../x", root + "/inner/../x"},
		{inner, "./../x", inner + "/./../x"},
		{real, "../real/../x", root + "/x"},
		{"/unused", real + "/../x", root + "/x"},
		{"/unused", real + "/./../../x", filepath.Dir(root) + "/x"},
		{"/unused", root + "/../" + filepath.Base(root) + "/real/x", real + "/x"},
		{"/unused", linked + "/../x", linked + "/../x"},
		{"/unused", inner + "/../x", inner + "/../x"},
		{"/unused", real + "/a/../x", real + "/a/../x"},
		{"/unused", missing + "/../x", missing + "/../x"},
		{"/unused", real + "/" + strings.Repeat("../", 17) + "x", real + "/" + strings.Repeat("../", 17) + "x"},
	} {
		if got := filepath.ToSlash(OperandPath(row.name, row.cwd)); got != filepath.ToSlash(row.want) {
			t.Errorf("OperandPath(%q, %q)=%q, want %q", row.name, row.cwd, got, row.want)
		}
	}
	if runtime.GOOS == "windows" {
		// The root rows on a drive: a dot-dot at the root of a drive stays
		// there, and a rooted name with no drive is placed on the drive of
		// the folder (windowsRootedOnVolume), as Windows opens it
		// (rel-1-0-10:GAP-2311).
		volume := filepath.VolumeName(real)
		below := strings.TrimPrefix(real, volume+`\`)
		for _, row := range []struct{ name, want string }{
			{volume + `\..`, volume + `\`},
			{volume + `\..\` + below, real},
			{`\..`, volume + `\`},
			{`\..\` + below, real},
			{"/../" + filepath.ToSlash(below), real},
		} {
			if got := filepath.ToSlash(OperandPath(row.name, root)); got != filepath.ToSlash(row.want) {
				t.Errorf("OperandPath(%q, %q)=%q, want %q", row.name, root, got, row.want)
			}
		}
		return
	}
	for _, name := range []string{"/..", "/../" + strings.TrimPrefix(real, "/")} {
		want := "/"
		if name != "/.." {
			want = real
		}
		if got := filepath.ToSlash(OperandPath(name, "/unused")); got != filepath.ToSlash(want) {
			t.Errorf("OperandPath(%q, %q)=%q, want %q", name, "/unused", got, want)
		}
	}
}
