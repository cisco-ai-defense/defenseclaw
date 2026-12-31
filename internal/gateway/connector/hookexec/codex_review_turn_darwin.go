// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"golang.org/x/sys/unix"
)

const codexReviewTurnsDirectory = "codex-review-turns"

// The name is both an exclusive reservation for the live hook and a fence
// after explicit stop or abrupt process exit. Its mere presence denies a
// sibling hook, independently of the gateway verdict or the review window.
type codexReviewTurn struct {
	home, directory, reservation *os.File
	name                         string
	stopped                      bool
}

func acquireCodexReviewTurn(home string, request CodexNativeReviewRequest) (*codexReviewTurn, error) {
	if !filepath.IsAbs(home) || filepath.Clean(home) != home || home == "/" {
		return nil, errors.New("an absolute per-user data directory is required for Codex review")
	}
	if !validCodexReviewTurnID(request.SessionID) || !validCodexReviewTurnID(request.TurnID) {
		return nil, errors.New("valid session and turn identifiers are required for Codex review")
	}
	homeDir, err := safefile.OpenDirectoryNoFollow(home)
	if err != nil {
		return nil, fmt.Errorf("open Codex review data directory: %w", err)
	}
	turn := &codexReviewTurn{home: homeDir}
	if err := verifyCodexReviewDirectory(homeDir, 0o022); err != nil {
		turn.close()
		return nil, err
	}
	if err := unix.Mkdirat(int(homeDir.Fd()), codexReviewTurnsDirectory, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		turn.close()
		return nil, fmt.Errorf("create Codex review turn directory: %w", err)
	}
	turn.directory, err = safefile.OpenDirectoryChildNoFollow(homeDir, codexReviewTurnsDirectory)
	if err != nil {
		turn.close()
		return nil, fmt.Errorf("open Codex review turn directory: %w", err)
	}
	if err := verifyCodexReviewDirectory(turn.directory, 0o077); err != nil {
		turn.close()
		return nil, err
	}
	turn.name = fmt.Sprintf("%x", sha256.Sum256([]byte(request.SessionID+"\x00"+request.TurnID)))
	fd, err := unix.Openat(int(turn.directory.Fd()), turn.name,
		unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		turn.close()
		if errors.Is(err, os.ErrExist) {
			return &codexReviewTurn{stopped: true}, nil
		}
		return nil, fmt.Errorf("reserve Codex review turn: %w", err)
	}
	turn.reservation = os.NewFile(uintptr(fd), turn.name)
	if !turn.hasReservation() {
		turn.stopped = true
		turn.close()
		return nil, errors.New("the Codex review turn reservation changed")
	}
	return turn, nil
}

func validCodexReviewTurnID(id string) bool {
	return id != "" && len(id) <= 512 && strings.TrimSpace(id) == id && !strings.ContainsRune(id, '\x00') && utf8.ValidString(id)
}

func verifyCodexReviewDirectory(dir *os.File, forbidden uint16) error {
	var stat unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &stat); err != nil {
		return fmt.Errorf("inspect Codex review directory: %w", err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != uint32(os.Geteuid()) || stat.Mode&forbidden != 0 {
		return errors.New("the Codex review directory must be protected and owned by the current account")
	}
	return nil
}

func (turn *codexReviewTurn) hasReservation() bool {
	if turn.reservation == nil {
		return false
	}
	var directory, namedDirectory unix.Stat_t
	if unix.Fstat(int(turn.directory.Fd()), &directory) != nil ||
		unix.Fstatat(int(turn.home.Fd()), codexReviewTurnsDirectory, &namedDirectory, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		directory.Dev != namedDirectory.Dev || directory.Ino != namedDirectory.Ino {
		return false
	}
	var held, named unix.Stat_t
	if unix.Fstat(int(turn.reservation.Fd()), &held) != nil || held.Mode&unix.S_IFMT != unix.S_IFREG ||
		held.Uid != uint32(os.Geteuid()) || held.Nlink != 1 || held.Mode&0o077 != 0 {
		return false
	}
	return unix.Fstatat(int(turn.directory.Fd()), turn.name, &named, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		held.Dev == named.Dev && held.Ino == named.Ino
}

func (turn *codexReviewTurn) stop() error {
	turn.stopped = true
	if !turn.hasReservation() {
		return errors.New("the Codex review turn reservation is unavailable")
	}
	for _, file := range []*os.File{turn.reservation, turn.directory, turn.home} {
		if err := file.Sync(); err != nil {
			return fmt.Errorf("persist the Codex review turn reservation: %w", err)
		}
	}
	return nil
}

func (turn *codexReviewTurn) close() {
	if turn == nil {
		return
	}
	if !turn.stopped && turn.hasReservation() {
		_ = unix.Unlinkat(int(turn.directory.Fd()), turn.name, 0)
	}
	for _, file := range []*os.File{turn.reservation, turn.directory, turn.home} {
		if file != nil {
			_ = file.Close()
		}
	}
	turn.reservation, turn.directory, turn.home = nil, nil, nil
}
