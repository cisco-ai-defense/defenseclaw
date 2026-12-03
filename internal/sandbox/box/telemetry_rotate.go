// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package box

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// telemetryFile keeps the held file operations together. A test wrapper can
// fail either sync without changing the copy and truncate sequence.
type telemetryFile interface {
	Name() string
	Stat() (os.FileInfo, error)
	Seek(int64, int) (int64, error)
	ReadAt([]byte, int64) (int, error)
	Write([]byte) (int, error)
	Sync() error
	Truncate(int64) error
}

// rotateTo copies a drained sink into an empty private archive, durably
// saves the copy, then truncates the same held sink inode. pauseWriter must
// stop the exact Box run process that owns this sink's collector and return
// a resume function. The caller owns both no-follow file opens and keeps
// the archive for crash recovery until its decisions are durably consumed.
func (c *telemetryCursor) rotateTo(sink, archive telemetryFile, pauseWriter func() (func() error, error)) (err error) {
	if sink == nil || archive == nil || pauseWriter == nil {
		return errors.New("box telemetry: rotation needs held sink, archive and writer pause")
	}
	if !filepath.IsAbs(sink.Name()) || filepath.Clean(sink.Name()) != sink.Name() ||
		!filepath.IsAbs(archive.Name()) || filepath.Clean(archive.Name()) != archive.Name() ||
		filepath.Dir(sink.Name()) != filepath.Dir(archive.Name()) {
		return errors.New("box telemetry: rotation needs clean sibling sink and archive paths")
	}
	sinkInfo, err := sink.Stat()
	if err != nil {
		return err
	}
	archiveInfo, err := archive.Stat()
	if err != nil {
		return err
	}
	if !sinkInfo.Mode().IsRegular() || sinkInfo.Mode().Perm()&0o077 != 0 ||
		!archiveInfo.Mode().IsRegular() || archiveInfo.Mode().Perm()&0o077 != 0 ||
		os.SameFile(sinkInfo, archiveInfo) || archiveInfo.Size() != 0 {
		return errors.New("box telemetry: rotation needs distinct private regular files and an empty archive")
	}
	if sinkInfo.Size() < maxTelemetryFileBytes || c.offset != sinkInfo.Size() || len(c.pending) != 0 || c.discarding {
		return errors.New("box telemetry: sink has unread or incomplete decisions")
	}
	resume, err := pauseWriter()
	if err != nil {
		return fmt.Errorf("pause Box telemetry writer: %w", err)
	}
	if resume == nil {
		return errors.New("box telemetry: writer pause returned no resume")
	}
	defer func() {
		if resumeErr := resume(); resumeErr != nil {
			err = errors.Join(err, fmt.Errorf("resume Box telemetry writer: %w", resumeErr))
		}
	}()
	// An append that won the race before the pause is still on the held
	// inode. Refuse and let the reader catch up before a later rotation.
	pausedInfo, err := sink.Stat()
	if err != nil {
		return err
	}
	if pausedInfo.Size() != sinkInfo.Size() || !os.SameFile(pausedInfo, sinkInfo) {
		return errors.New("box telemetry: sink changed before writer pause")
	}
	if _, err := archive.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("rewind Box telemetry archive: %w", err)
	}
	if _, err := io.CopyN(archive, io.NewSectionReader(sink, 0, pausedInfo.Size()), pausedInfo.Size()); err != nil {
		return fmt.Errorf("copy Box telemetry before truncate: %w", err)
	}
	if err := archive.Sync(); err != nil {
		return fmt.Errorf("sync Box telemetry archive before truncate: %w", err)
	}
	if err := syncTelemetryArchiveDirectory(archive); err != nil {
		return fmt.Errorf("sync Box telemetry archive directory before truncate: %w", err)
	}
	if err := sink.Truncate(0); err != nil {
		return fmt.Errorf("truncate Box telemetry sink: %w", err)
	}
	c.resetAfterTruncate()
	if err := sink.Sync(); err != nil {
		return fmt.Errorf("sync Box telemetry sink after truncate: %w", err)
	}
	return nil
}
