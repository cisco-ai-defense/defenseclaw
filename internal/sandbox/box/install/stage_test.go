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

package install

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

type member struct {
	name     string
	mode     int64
	typeflag byte
	data     string
}

func archive(t *testing.T, members ...member) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "box.tar.gz")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, m := range members {
		h := &tar.Header{Name: m.name, Mode: m.mode, Typeflag: m.typeflag, Size: int64(len(m.data))}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(m.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func digest(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestExtractPinnedAcceptsOnlyExpectedRegularBinaries(t *testing.T) {
	path := archive(t, member{name: "./", mode: 0o755, typeflag: tar.TypeDir},
		member{name: "./box", mode: 0o755, typeflag: tar.TypeReg, data: "pinned"})
	dir := t.TempDir()
	if err := extractPinned(path, dir, map[string]string{"box": digest("pinned")}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "box"))
	if err != nil || string(b) != "pinned" {
		t.Fatalf("extracted binary = %q, %v", b, err)
	}
	// Windows file modes carry no owner execute bit, so there only the type
	// is checked; the 0700 owner-only mode is a Unix property.
	if info, err := os.Stat(filepath.Join(dir, "box")); err != nil || !info.Mode().IsRegular() ||
		(runtime.GOOS != "windows" && info.Mode().Perm() != 0o700) {
		t.Fatalf("binary mode = %v, %v", info, err)
	}
}

func TestExtractPinnedFailsClosedOnArchiveMembers(t *testing.T) {
	pin := map[string]string{"box": digest("pinned")}
	for _, tc := range []struct {
		name    string
		members []member
	}{
		{"traversal", []member{{name: "../box", mode: 0o755, typeflag: tar.TypeReg, data: "pinned"}}},
		{"link", []member{{name: "box", mode: 0o755, typeflag: tar.TypeSymlink}}},
		{"setuid", []member{{name: "box", mode: 0o4755, typeflag: tar.TypeReg, data: "pinned"}}},
		{"unlisted", []member{{name: "other", mode: 0o755, typeflag: tar.TypeReg, data: "pinned"}}},
		{"duplicate", []member{{name: "box", mode: 0o755, typeflag: tar.TypeReg, data: "pinned"}, {name: "box", mode: 0o755, typeflag: tar.TypeReg, data: "pinned"}}},
		{"missing", nil},
		{"changed hash", []member{{name: "box", mode: 0o755, typeflag: tar.TypeReg, data: "changed"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := archive(t, tc.members...)
			dir := t.TempDir()
			if err := extractPinned(path, dir, pin); err == nil {
				t.Fatal("unsafe archive accepted")
			} else if tc.name == "changed hash" {
				var pinErr *PinFailure
				if !errors.As(err, &pinErr) || pinErr.Archive || pinErr.Artifact != "box" {
					t.Fatalf("binary pin failure = %v, want named binary", err)
				}
			}
		})
	}
}

type staticTransport struct{ body []byte }

func (s staticTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || !strings.Contains(req.URL.Path, "/v0.3.3/") {
		return nil, io.ErrUnexpectedEOF
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(s.body)), Header: make(http.Header)}, nil
}

func TestStageRejectsUnpinnedTarballBeforePublishing(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Setup refuses Box on Windows before any download, so Stage never
		// runs there; its directory fsync is a POSIX durability step.
		t.Skip("Strands Box stages its Linux release only on Linux hosts")
	}
	// Owner-private on every platform, also under an elevated Windows token
	// that would give a new folder to the Administrators group.
	data := testenv.PrivateTempDir(t)
	testenv.PrivateSubdir(t, data, "sandbox")
	_, err := Stage(context.Background(), data, "linux", "amd64", staticTransport{body: []byte("changed")})
	if err == nil || err.Error() != "the Strands Box tarball SHA-256 pin failed" {
		t.Fatalf("stage = %v, want the exact archive refusal", err)
	}
	var pinErr *PinFailure
	if !errors.As(err, &pinErr) || !pinErr.Archive || pinErr.Artifact != "Linux tarball" {
		t.Fatalf("archive pin failure = %v, want named archive", err)
	}
	entries, err := os.ReadDir(filepath.Join(data, "sandbox"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("failed staging left files: %v, %v", entries, err)
	}
}

func TestStageRefusesUnsafeInstallParentBeforeDownload(t *testing.T) {
	for _, kind := range []string{"symlink", "public"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			data := filepath.Join(root, "data")
			if err := os.Mkdir(data, 0o700); err != nil {
				t.Fatal(err)
			}
			parent := filepath.Join(data, "sandbox")
			if kind == "symlink" {
				if err := os.Symlink(t.TempDir(), parent); err != nil {
					t.Skipf("symbolic links unavailable: %v", err)
				}
			} else {
				if err := os.Mkdir(parent, 0o777); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(parent, 0o777); err != nil {
					t.Fatal(err)
				}
			}
			_, err := Stage(context.Background(), data, "linux", "amd64", staticTransport{body: []byte("download must not start")})
			if err == nil || !strings.Contains(err.Error(), "not private") {
				t.Fatalf("unsafe install parent = %v", err)
			}
		})
	}
}

func TestPinsRefuseUnprovenHostClasses(t *testing.T) {
	for _, p := range [][2]string{{"windows", "amd64"}, {"darwin", "arm64"}, {"linux", "386"}} {
		if _, _, err := pinsFor(p[0], p[1]); err == nil {
			t.Errorf("%s/%s has no facts gate or pin", p[0], p[1])
		}
	}
}

func TestPinnedBinaryRejectsChangedBytesAndUnknownInputs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "box")
	if err := os.WriteFile(path, []byte("changed executable"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		for _, name := range []string{"box", "strands-box-contain-trampoline", "strands-box-sock-alias"} {
			if err := PinnedBinary(path, "linux", arch, name); err == nil || !strings.Contains(err.Error(), "SHA-256 pin failed") {
				t.Errorf("%s/%s changed bytes = %v", arch, name, err)
			} else {
				var pinErr *PinFailure
				if !errors.As(err, &pinErr) || pinErr.Archive || pinErr.Artifact != name {
					t.Errorf("%s/%s pin failure = %v, want named binary", arch, name, err)
				}
			}
		}
	}
	if err := PinnedBinary(path, "linux", "amd64", "not-a-release-member"); err == nil {
		t.Fatal("unknown member accepted")
	}
	if err := PinnedBinary(path, "darwin", "arm64", "box"); err == nil {
		t.Fatal("failed macOS facts class accepted")
	}
}

// Run on a claimed gate box with BOX_LIVE_PIN=1 to prove that the release
// URL, the tar shape and every measured pin still match the actual asset.
func TestStagePinnedRelease(t *testing.T) {
	if os.Getenv("BOX_LIVE_PIN") != "1" {
		t.Skip("requires an explicit live pin check")
	}
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			data := t.TempDir()
			if err := os.Chmod(data, 0o700); err != nil {
				t.Fatal(err)
			}
			dir, err := Stage(t.Context(), data, "linux", arch, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"box", "strands-box-contain-trampoline", "strands-box-sock-alias"} {
				if err := PinnedBinary(filepath.Join(dir, name), "linux", arch, name); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
			}
			binary := filepath.Join(dir, "box")
			f, err := os.OpenFile(binary, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			first := []byte{0}
			if _, err := f.ReadAt(first, 0); err != nil {
				t.Fatal(err)
			}
			first[0] ^= 0xff
			if _, err := f.WriteAt(first, 0); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			if err := PinnedBinary(binary, "linux", arch, "box"); err == nil || !strings.Contains(err.Error(), "SHA-256 pin failed") {
				t.Fatalf("tampered published %s Box binary = %v", arch, err)
			}
		})
	}
}
