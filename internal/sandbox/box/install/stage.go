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

// Package install stages a pinned Strands Box release. It never publishes
// the staged files: setup does that only after the config migration commits.
package install

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

const (
	// Version is the only upstream Box release this DefenseClaw build pins.
	Version         = "v0.3.3"
	maxArchiveBytes = 128 << 20
	// The pinned x86_64 and arm64 Box executables are about 69 and 65 MiB.
	maxBinaryBytes = 96 << 20
)

// Pins are measured from the release tarballs, including every executable.
// macOS remains unavailable until its facts gate passes.
type Pins struct {
	Archive string
	Files   map[string]string
}

// PinFailure identifies the release artifact whose measured hash changed.
// Setup uses this identity to render a stable refusal before publishing any
// binary or changing config; callers must not parse the human error string.
type PinFailure struct {
	Artifact string
	Archive  bool
}

func (e *PinFailure) Error() string {
	if e.Archive {
		return "the Strands Box tarball SHA-256 pin failed"
	}
	return fmt.Sprintf("the Strands Box %s SHA-256 pin failed", e.Artifact)
}

func pinsFor(goos, goarch string) (string, Pins, error) {
	if goos != "linux" {
		return "", Pins{}, fmt.Errorf("this Strands Box (preview) build for %s is not available yet", goos)
	}
	switch goarch {
	case "amd64":
		return "box-v0.3.3-linux-x86_64.tar.gz", Pins{
			Archive: "ad8ded47cfd1239f622ec4e9d66ecef64ec9a9317bd85c6a89c1b012e9c6c4b0",
			Files: map[string]string{
				"box":                            "aa42701f30225f856cdec172e2977315adab5b84f3548f6e590381d70c5bcdf3",
				"strands-box-contain-trampoline": "1360d73dd4de035765cbc719867a20a474d4d328d9300425e627bd5abbc7c159",
				"strands-box-sock-alias":         "768298a2d285413dec6181efe965c28c84f79ad887cfe59e721a81c17e5c0465",
			},
		}, nil
	case "arm64":
		return "box-v0.3.3-linux-arm64.tar.gz", Pins{
			Archive: "a36fd2509929d4732ca0f8f91676b8b342517e9fe8c54e018dd6af0d2c437bd0",
			Files: map[string]string{
				"box":                            "1f8093dc66e89c1c5dbb972429ae57c2b2a219d5a62c3cb721fe136d23a8d6c6",
				"strands-box-contain-trampoline": "f9fdcb0f0388ce19d2fccba2fa142004c684afc5e2bdae998baf84eaa3f7a7be",
				"strands-box-sock-alias":         "a5c41441fb5d79e7c84e0b1e71bb6c7fe4b70ead6e4ec1574c20d37e14904fe6",
			},
		}, nil
	default:
		return "", Pins{}, fmt.Errorf("no pinned Strands Box Linux %s build is available", goarch)
	}
}

// PinnedFiles returns a copy of the release member hashes for a supported
// host class. The setup transaction compares its stage against these again
// immediately before it journals and publishes that stage.
func PinnedFiles(goos, goarch string) (map[string]string, error) {
	_, pins, err := pinsFor(goos, goarch)
	if err != nil {
		return nil, err
	}
	files := make(map[string]string, len(pins.Files))
	for name, hash := range pins.Files {
		files[name] = hash
	}
	return files, nil
}

// Stage downloads the exact release over HTTPS, verifies the archive hash,
// extracts only the three pinned regular executables and returns a private
// directory under dataDir/sandbox. The caller owns its removal or publish.
// transport is nil in production; an injected transport keeps tests offline.
func Stage(ctx context.Context, dataDir, goos, goarch string, transport http.RoundTripper) (string, error) {
	archiveName, pins, err := pinsFor(goos, goarch)
	if err != nil {
		return "", err
	}
	return stagePinned(ctx, dataDir, archiveName, pins, transport, (*os.File).Sync, syncStageDirectory)
}

// stagePinned keeps the durability operations injectable for fault tests.
// Stage always supplies the real file and directory sync operations.
func stagePinned(ctx context.Context, dataDir, archiveName string, pins Pins, transport http.RoundTripper,
	syncFile func(*os.File) error, syncDir func(string) error) (string, error) {
	urlText := "https://github.com/strands-agents/box/releases/download/" + Version + "/" + archiveName
	parent, err := privateStageParentWithSync(dataDir, syncDir)
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(parent, ".box-stage-")
	if err != nil {
		return "", err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(dir)
		}
	}()
	client := &http.Client{Timeout: 2 * time.Minute, Transport: transport,
		CheckRedirect: func(req *http.Request, _ []*http.Request) error {
			if req.URL.Scheme != "https" {
				return errors.New("the Strands Box download redirected away from HTTPS")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlText, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the Strands Box download returned HTTP %d", resp.StatusCode)
	}
	archivePath := filepath.Join(dir, "archive.tar.gz")
	f, err := os.OpenFile(archivePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxArchiveBytes+1))
	closeErr := f.Close()
	if copyErr != nil {
		return "", copyErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	if n > maxArchiveBytes {
		return "", errors.New("the Strands Box download exceeds the size limit")
	}
	if hex.EncodeToString(h.Sum(nil)) != pins.Archive {
		return "", &PinFailure{Artifact: "Linux tarball", Archive: true}
	}
	if err := extractPinnedWithSync(archivePath, dir, pins.Files, syncFile); err != nil {
		return "", err
	}
	if err := os.Remove(archivePath); err != nil {
		return "", err
	}
	// The transaction journals the stage and later renames it into place.
	// Persist both its member directory entries and the stage entry before
	// that journal can be removed after a successful setup.
	if err := syncDir(dir); err != nil {
		return "", err
	}
	if err := syncDir(parent); err != nil {
		return "", err
	}
	ok = true
	return dir, nil
}

func syncStageDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	syncErr := dir.Sync()
	return errors.Join(syncErr, dir.Close())
}

func privateStageParent(dataDir string) (string, error) {
	return privateStageParentWithSync(dataDir, syncStageDirectory)
}

func privateStageParentWithSync(dataDir string, syncDir func(string) error) (string, error) {
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return "", err
	}
	for cur := abs; ; cur = filepath.Dir(cur) {
		info, err := os.Lstat(cur)
		if err != nil {
			return "", fmt.Errorf("box install path %s: %w", cur, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("box install path %s contains a symbolic link", abs)
		}
		if parent := filepath.Dir(cur); parent == cur {
			break
		}
	}
	if err := safefile.ValidatePrivateDirectory(abs); err != nil {
		return "", fmt.Errorf("box data directory is not private: %w", err)
	}
	parent := filepath.Join(abs, "sandbox")
	if err := os.Mkdir(parent, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", err
	}
	if err := safefile.ValidatePrivateDirectory(parent); err != nil {
		return "", fmt.Errorf("box install directory is not private: %w", err)
	}
	if err := syncDir(abs); err != nil {
		return "", err
	}
	return parent, nil
}

func extractPinned(archivePath, dir string, hashes map[string]string) error {
	return extractPinnedWithSync(archivePath, dir, hashes, (*os.File).Sync)
}

func extractPinnedWithSync(archivePath, dir string, hashes map[string]string, syncFile func(*os.File) error) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	seen := make(map[string]bool, len(hashes))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(hdr.Name, "./")
		if name == "" && hdr.Typeflag == tar.TypeDir {
			continue
		}
		pin, allowed := hashes[name]
		if !allowed || name != filepath.Base(name) || strings.Contains(name, "\\") || seen[name] || hdr.Typeflag != tar.TypeReg || hdr.Mode&0o6000 != 0 || hdr.Size < 0 || hdr.Size > maxBinaryBytes {
			return fmt.Errorf("the Strands Box archive has an unexpected member %q", hdr.Name)
		}
		seen[name] = true
		out, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
		if err != nil {
			return err
		}
		h := sha256.New()
		_, copyErr := io.CopyN(io.MultiWriter(out, h), tr, hdr.Size)
		var syncErr error
		if copyErr == nil {
			syncErr = syncFile(out)
		}
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		if syncErr != nil {
			return syncErr
		}
		if closeErr != nil {
			return closeErr
		}
		if hex.EncodeToString(h.Sum(nil)) != pin {
			return &PinFailure{Artifact: name}
		}
	}
	if len(seen) != len(hashes) {
		return errors.New("the Strands Box archive is missing a pinned binary")
	}
	return nil
}

// PinnedBinary reports whether a configured or installed executable matches
// the current release pin. The launch path calls this on every run.
func PinnedBinary(path, goos, goarch, name string) error {
	_, pins, err := pinsFor(goos, goarch)
	if err != nil {
		return err
	}
	want, ok := pins.Files[name]
	if !ok {
		return fmt.Errorf("the Strands Box has no pin for %q", name)
	}
	// Hold the configured parent directory, which may itself be reached
	// through a system-managed link such as /bin. Open the member relative to
	// that handle without following a member link, then stat and hash that
	// same inode. The installed set's own parent is checked private by its
	// caller before launch.
	// Resolved directory opening still allows system-managed linked parents,
	// while O_DIRECTORY makes a FIFO or device at the parent path fail at once.
	parent, _, err := safefile.OpenDirectoryResolved(filepath.Dir(path), func(*os.File, string) bool { return true })
	if err != nil {
		return fmt.Errorf("the Strands Box %s directory is unavailable: %w", name, err)
	}
	defer parent.Close()
	f, err := safefile.OpenRegularChildNoFollow(parent, filepath.Base(path))
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBinaryBytes {
		return fmt.Errorf("the Strands Box %s is not a bounded regular binary", name)
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxBinaryBytes+1)); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		return &PinFailure{Artifact: name}
	}
	return nil
}

// VerifyPinnedSet checks the complete installed release, including both
// helper executables Box can launch. The verifier argument is nil in
// production and may be replaced by an explicit test seam.
func VerifyPinnedSet(dir, goos, goarch string, verifier func(string, string, string, string) error) error {
	_, pins, err := pinsFor(goos, goarch)
	if err != nil {
		return err
	}
	// The installed release is launched only from a link-free private tree.
	// Report the same path refusal in setup and doctor before claiming a pin.
	heldDir, err := safefile.OpenDirectoryNoFollow(dir)
	if err != nil {
		return fmt.Errorf("the Strands Box install directory is unavailable: %w", err)
	}
	defer heldDir.Close()
	// Launch checks the whole private install chain, not only box-bin. A
	// pinned digest must not be reported as launch-ready after these modes
	// drifted.
	for _, path := range []string{filepath.Dir(filepath.Dir(dir)), filepath.Dir(dir), dir} {
		if err := safefile.ValidatePrivateDirectory(path); err != nil {
			return fmt.Errorf("the Strands Box install directory is not private: %w", err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(entries) != len(pins.Files) {
		return errors.New("the Strands Box installation is incomplete")
	}
	if verifier == nil {
		verifier = PinnedBinary
	}
	for _, entry := range entries {
		name := entry.Name()
		if _, ok := pins.Files[name]; !ok || !entry.Type().IsRegular() {
			return errors.New("the Strands Box installation has an unexpected member")
		}
		if err := launchableInstalledMember(filepath.Join(dir, name)); err != nil {
			return err
		}
		if err := verifier(filepath.Join(dir, name), goos, goarch, name); err != nil {
			return err
		}
	}
	return nil
}
