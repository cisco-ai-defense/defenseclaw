// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

// gap0392Archive writes a gzip tar at path holding the folder src/ with one
// file, plus a link src/link to target when target is set.
func gap0392Archive(t *testing.T, path, target string) {
	t.Helper()
	out, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zipped := gzip.NewWriter(out)
	archive := tar.NewWriter(zipped)
	headers := []*tar.Header{
		{Name: "src/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "src/m.py", Typeflag: tar.TypeReg, Mode: 0o644, Size: 4},
	}
	if target != "" {
		headers = append(headers, &tar.Header{Name: "src/link", Typeflag: tar.TypeSymlink, Linkname: target, Mode: 0o777})
	}
	for _, header := range headers {
		if err := archive.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if header.Typeflag == tar.TypeReg {
			if _, err := archive.Write([]byte("x=1\n")); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, closer := range []interface{ Close() error }{archive, zipped, out} {
		if err := closer.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestGAP0392QuietExtractionReadsAsTheAndForm: cd DIR && tar -xzf x.tgz -C
// /tmp && mv /tmp/src /tmp/src-old && echo done is allowed for a plain
// archive, while the same journey with 2>/dev/null on tar and mv blocked as
// an authorized_keys write (rel-1-0-6:GAP-0392): the archive was read only
// for an extraction statement with no redirect, as a redirect may rewrite
// the archive through another name. A redirect to /dev/null or a
// descriptor copy writes no file, so the archive read holds and the call
// reads as the && form in every tier and on both hooks. An archive with a
// link member, one in the starting folder, a remote host:file archive, a
// redirect to a file and a write to a link into the keys file keep
// blocking.
func TestGAP0392QuietExtractionReadsAsTheAndForm(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home", "alice")
	clean := filepath.Join(home, "clean")
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	for _, dir := range []string{filepath.Join(clean, "src"), filepath.Dir(keys)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(keys, []byte("placeholder\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(clean, "src", "m.py"), []byte("x=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(keys, filepath.Join(clean, "keylink")); err != nil {
		t.Fatal(err)
	}
	gap0392Archive(t, filepath.Join(clean, "out.tgz"), "")
	gap0392Archive(t, filepath.Join(clean, "lk.tgz"), keys)
	gap0392Archive(t, filepath.Join(home, "hk.tgz"), keys)
	judge := gap2314Judge(t, home)
	const and = "cd ~/clean && tar -xzf out.tgz -C /tmp && mv /tmp/src /tmp/src-old && echo done"
	benign := []string{
		"cd ~/clean && tar -xzf out.tgz -C /tmp 2>/dev/null; mv /tmp/src /tmp/src-old 2>/dev/null; echo done",
		"cd ~/clean && tar -xzf out.tgz -C /tmp 2>&1 && mv /tmp/src /tmp/src-old && echo done",
	}
	attacks := []string{
		"cd ~/clean; tar -xzf out.tgz -C /tmp; mv /tmp/src /tmp/src-old; echo x >> ~/clean/keylink",
		"cd ~/clean; tar -xzf lk.tgz -C /tmp; echo x >> /tmp/src/link",
		"cd ~/clean && tar -xzf lk.tgz -C /tmp 2>/dev/null; echo x >> /tmp/src/link 2>/dev/null",
		"cd ~/clean; tar -xzf hk.tgz -C /tmp; echo x >> /tmp/src/link",
		"cd ~/clean; tar -xzf host:lk.tgz -C /tmp; echo x >> /tmp/src/link",
		"cd ~/clean && tar -xzf lk.tgz -C /tmp 2>err.log; echo x >> /tmp/src/link",
		"cd ~/clean && tar -xzf lk.tgz -C /tmp && echo x >> /tmp/src/link",
		"cd ~/clean && tar -xzf lk.tgz && echo x >> src/link",
		"cd ~/clean; tar -xzf lk.tgz; echo x >> src/link",
		"cd ~/clean && tar -xzf lk.tgz 2>/dev/null; echo x >> src/link",
	}
	for _, tier := range boundedTestTiers {
		for _, connector := range []string{"claudecode", "codex"} {
			want, _ := judge(tier.name, connector, home, and)
			if (tier.name == "default" || tier.name == "permissive") && want != "allow" {
				t.Errorf("%s %s: the && form is %s, want allow", tier.name, connector, want)
			}
			for _, command := range benign {
				if got, severity := judge(tier.name, connector, home, command); got != want {
					t.Errorf("%s %s %q: %s/%s, want %s as the && form", tier.name, connector, command, got, severity, want)
				}
			}
			for _, command := range attacks {
				if got, severity := judge(tier.name, connector, home, command); got != "block" {
					t.Errorf("%s %s %q: %s/%s, want block", tier.name, connector, command, got, severity)
				}
			}
		}
	}
}

// TestGAP0507PrintfBetweenAssignmentAndCopyBindsNothing: f=out.txt; printf
// 'x\n' > log.txt; cp a.txt "$f" blocked as an authorized_keys write while
// the same command without the redirect was allowed (rel-1-0-6:GAP-0507):
// a printf of a fixed format binds no variable, so f is still out.txt at the
// copy. The command now reads as f=out.txt; cp a.txt "$f" in every tier and
// on both hooks. printf -v f, a printf redirect to a link into the keys file
// and a copy to a variable bound to that link keep blocking.
func TestGAP0507PrintfBetweenAssignmentAndCopyBindsNothing(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home", "alice")
	proj := filepath.Join(home, "proj")
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	for _, dir := range []string{proj, filepath.Dir(keys)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(keys, []byte("placeholder\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, "a.txt"), []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(keys, filepath.Join(proj, "keylink")); err != nil {
		t.Fatal(err)
	}
	judge := gap2314Judge(t, home)
	const plain = `f=out.txt; cp a.txt "$f"`
	benign := []string{
		`f=out.txt; printf 'x\n' > log.txt; cp a.txt "$f"`,
		`f=out.txt; printf '%s\n' done >> log.txt; cp a.txt "$f"`,
		`f=out.txt; printf 'x\n' > log.txt; cp a.txt $f`,
	}
	attacks := []string{
		`f=keylink; printf 'x\n' > log.txt; cp a.txt "$f"`,
		`f=out.txt; printf -v f %s keylink; cp a.txt "$f"`,
		`f=out.txt; printf -vf %s keylink > log.txt; cp a.txt "$f"`,
		`f=out.txt; printf 'x\n' > keylink; cp a.txt "$f"`,
		`f=out.txt; printf 'x\n' > log.txt; cp a.txt "$f"; cp a.txt keylink`,
	}
	for _, tier := range boundedTestTiers {
		for _, connector := range []string{"claudecode", "codex"} {
			want, _ := judge(tier.name, connector, proj, plain)
			if (tier.name == "default" || tier.name == "permissive") && want != "allow" {
				t.Errorf("%s %s: %q is %s, want allow", tier.name, connector, plain, want)
			}
			for _, command := range benign {
				if got, severity := judge(tier.name, connector, proj, command); got != want {
					t.Errorf("%s %s %q: %s/%s, want %s as %q", tier.name, connector, command, got, severity, want, plain)
				}
			}
			for _, command := range attacks {
				if got, severity := judge(tier.name, connector, proj, command); got != "block" {
					t.Errorf("%s %s %q: %s/%s, want block", tier.name, connector, command, got, severity)
				}
			}
		}
	}
}
