// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package box

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func cappedTelemetryFixture(t *testing.T) *os.File {
	t.Helper()
	f := telemetryFixture(t)
	if err := f.Truncate(maxTelemetryFileBytes); err != nil {
		t.Fatal(err)
	}
	return f
}

func telemetryArchiveFixture(t *testing.T, sink *os.File) *os.File {
	t.Helper()
	archive, err := os.OpenFile(filepath.Join(filepath.Dir(sink.Name()), "records.archive.jsonl"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = archive.Close() })
	return archive
}

type telemetrySyncFailure struct {
	*os.File
	failure error
	calls   *int
}

func (f telemetrySyncFailure) Sync() error {
	*f.calls++
	return f.failure
}

func TestBoxTelemetryRotationCopiesThenTruncatesHeldInode(t *testing.T) {
	sink := cappedTelemetryFixture(t)
	archive := telemetryArchiveFixture(t, sink)
	if _, err := sink.WriteAt([]byte("head"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := sink.WriteAt([]byte("tail"), maxTelemetryFileBytes-4); err != nil {
		t.Fatal(err)
	}
	if _, err := archive.Seek(13, 0); err != nil {
		t.Fatal(err)
	}
	before, err := sink.Stat()
	if err != nil {
		t.Fatal(err)
	}
	c := telemetryCursor{offset: maxTelemetryFileBytes}
	var paused, resumed bool
	if err := c.rotateTo(sink, archive, func() (func() error, error) {
		paused = true
		return func() error { resumed = true; return nil }, nil
	}); err != nil {
		pathInfo, pathErr := os.Stat(filepath.Dir(archive.Name()))
		if pathErr != nil {
			t.Fatalf("rotation %v, archive parent stat %v", err, pathErr)
		}
		t.Fatalf("rotation %v, archive parent mode %04o", err, pathInfo.Mode().Perm())
	}
	after, err := sink.Stat()
	if err != nil {
		t.Fatal(err)
	}
	archived, err := archive.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if !paused || !resumed || !os.SameFile(before, after) || after.Size() != 0 || archived.Size() != maxTelemetryFileBytes || c.offset != 0 {
		t.Fatalf("rotation paused=%v resumed=%v same=%v sink=%d archive=%d cursor=%d", paused, resumed,
			os.SameFile(before, after), after.Size(), archived.Size(), c.offset)
	}
	var first, last [4]byte
	if _, err := archive.ReadAt(first[:], 0); err != nil {
		t.Fatal(err)
	}
	if _, err := archive.ReadAt(last[:], maxTelemetryFileBytes-4); err != nil {
		t.Fatal(err)
	}
	if string(first[:]) != "head" || string(last[:]) != "tail" {
		t.Fatalf("archive markers %q %q", first, last)
	}
	if _, err := sink.WriteAt([]byte(`{"resourceLogs":[]}`+"\n"), 0); err != nil {
		t.Fatal(err)
	}
	got, err := c.readNew(sink, func(json.RawMessage) error { return nil })
	if err != nil || got.Records != 1 {
		t.Fatalf("append to original inode: %+v %v", got, err)
	}
}

func TestBoxTelemetryRotationRefusesAnAppendBeforePause(t *testing.T) {
	sink := cappedTelemetryFixture(t)
	archive := telemetryArchiveFixture(t, sink)
	c := telemetryCursor{offset: maxTelemetryFileBytes}
	var resumed bool
	err := c.rotateTo(sink, archive, func() (func() error, error) {
		if _, err := sink.WriteAt([]byte("x"), maxTelemetryFileBytes); err != nil {
			return nil, err
		}
		return func() error { resumed = true; return nil }, nil
	})
	sinkInfo, statErr := sink.Stat()
	if statErr != nil {
		t.Fatal(statErr)
	}
	archiveInfo, statErr := archive.Stat()
	if statErr != nil {
		t.Fatal(statErr)
	}
	if err == nil || !strings.Contains(err.Error(), "changed before writer pause") || !resumed ||
		sinkInfo.Size() != maxTelemetryFileBytes+1 || archiveInfo.Size() != 0 || c.offset != maxTelemetryFileBytes {
		t.Fatalf("append refusal err=%v resumed=%v sink=%d archive=%d cursor=%d", err, resumed,
			sinkInfo.Size(), archiveInfo.Size(), c.offset)
	}
}

func TestBoxTelemetryRotationReportsWriterResumeFailure(t *testing.T) {
	sink := cappedTelemetryFixture(t)
	archive := telemetryArchiveFixture(t, sink)
	c := telemetryCursor{offset: maxTelemetryFileBytes}
	resumeFailure := errors.New("writer did not resume")
	var resumed int
	err := c.rotateTo(sink, archive, func() (func() error, error) {
		return func() error {
			resumed++
			return resumeFailure
		}, nil
	})
	sinkInfo, statErr := sink.Stat()
	if statErr != nil {
		t.Fatal(statErr)
	}
	archiveInfo, statErr := archive.Stat()
	if statErr != nil {
		t.Fatal(statErr)
	}
	if !errors.Is(err, resumeFailure) || resumed != 1 || sinkInfo.Size() != 0 ||
		archiveInfo.Size() != maxTelemetryFileBytes || c.offset != 0 {
		t.Fatalf("resume failure err=%v calls=%d sink=%d archive=%d cursor=%d", err, resumed,
			sinkInfo.Size(), archiveInfo.Size(), c.offset)
	}
}

func TestBoxTelemetryRotationArchiveSyncFailureKeepsSink(t *testing.T) {
	sink := cappedTelemetryFixture(t)
	archive := telemetryArchiveFixture(t, sink)
	c := telemetryCursor{offset: maxTelemetryFileBytes}
	syncFailure := errors.New("archive sync failed")
	var calls, resumed int
	err := c.rotateTo(sink, telemetrySyncFailure{archive, syncFailure, &calls}, func() (func() error, error) {
		return func() error { resumed++; return nil }, nil
	})
	sinkInfo, statErr := sink.Stat()
	if statErr != nil {
		t.Fatal(statErr)
	}
	archiveInfo, statErr := archive.Stat()
	if statErr != nil {
		t.Fatal(statErr)
	}
	if !errors.Is(err, syncFailure) || calls != 1 || resumed != 1 ||
		sinkInfo.Size() != maxTelemetryFileBytes || archiveInfo.Size() != maxTelemetryFileBytes ||
		c.offset != maxTelemetryFileBytes {
		t.Fatalf("archive sync err=%v calls=%d resumed=%d sink=%d archive=%d cursor=%d",
			err, calls, resumed, sinkInfo.Size(), archiveInfo.Size(), c.offset)
	}
}

func TestBoxTelemetryRotationSinkSyncFailureIsReported(t *testing.T) {
	sink := cappedTelemetryFixture(t)
	archive := telemetryArchiveFixture(t, sink)
	c := telemetryCursor{offset: maxTelemetryFileBytes}
	syncFailure := errors.New("sink sync failed")
	var calls, resumed int
	err := c.rotateTo(telemetrySyncFailure{sink, syncFailure, &calls}, archive, func() (func() error, error) {
		return func() error { resumed++; return nil }, nil
	})
	sinkInfo, statErr := sink.Stat()
	if statErr != nil {
		t.Fatal(statErr)
	}
	archiveInfo, statErr := archive.Stat()
	if statErr != nil {
		t.Fatal(statErr)
	}
	if !errors.Is(err, syncFailure) || calls != 1 || resumed != 1 ||
		sinkInfo.Size() != 0 || archiveInfo.Size() != maxTelemetryFileBytes || c.offset != 0 {
		t.Fatalf("sink sync err=%v calls=%d resumed=%d sink=%d archive=%d cursor=%d",
			err, calls, resumed, sinkInfo.Size(), archiveInfo.Size(), c.offset)
	}
}

func TestBoxTelemetryRotationRefusesPartialDecisionBeforePause(t *testing.T) {
	sink := cappedTelemetryFixture(t)
	archive := telemetryArchiveFixture(t, sink)
	c := telemetryCursor{offset: maxTelemetryFileBytes, pending: []byte("partial")}
	var paused bool
	if err := c.rotateTo(sink, archive, func() (func() error, error) {
		paused = true
		return func() error { return nil }, nil
	}); err == nil || paused {
		t.Fatalf("partial decision rotation err=%v paused=%v", err, paused)
	}
}

func TestBoxTelemetryRotationResumesAfterArchiveFailure(t *testing.T) {
	sink := cappedTelemetryFixture(t)
	archive := telemetryArchiveFixture(t, sink)
	c := telemetryCursor{offset: maxTelemetryFileBytes}
	var resumed bool
	err := c.rotateTo(sink, archive, func() (func() error, error) {
		if err := archive.Close(); err != nil {
			return nil, err
		}
		return func() error { resumed = true; return nil }, nil
	})
	info, statErr := sink.Stat()
	if statErr != nil {
		t.Fatal(statErr)
	}
	if err == nil || !resumed || info.Size() != maxTelemetryFileBytes || c.offset != maxTelemetryFileBytes {
		t.Fatalf("failed archive err=%v resumed=%v sink=%d cursor=%d", err, resumed, info.Size(), c.offset)
	}
}

func TestBoxTelemetryRotationRefusesArchiveEntryLostBeforeSync(t *testing.T) {
	sink := cappedTelemetryFixture(t)
	archive := telemetryArchiveFixture(t, sink)
	c := telemetryCursor{offset: maxTelemetryFileBytes}
	var resumed bool
	err := c.rotateTo(sink, archive, func() (func() error, error) {
		if err := os.Remove(archive.Name()); err != nil {
			return nil, err
		}
		return func() error { resumed = true; return nil }, nil
	})
	info, statErr := sink.Stat()
	if statErr != nil {
		t.Fatal(statErr)
	}
	if err == nil || !resumed || info.Size() != maxTelemetryFileBytes || c.offset != maxTelemetryFileBytes {
		t.Fatalf("unlinked archive err=%v resumed=%v sink=%d cursor=%d", err, resumed, info.Size(), c.offset)
	}
}

func TestBoxTelemetryRotationRefusesArchiveEntryReplacement(t *testing.T) {
	sink := cappedTelemetryFixture(t)
	archive := telemetryArchiveFixture(t, sink)
	c := telemetryCursor{offset: maxTelemetryFileBytes}
	var resumed bool
	err := c.rotateTo(sink, archive, func() (func() error, error) {
		if err := os.Remove(archive.Name()); err != nil {
			return nil, err
		}
		replacement, err := os.OpenFile(archive.Name(), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() { _ = replacement.Close() })
		return func() error { resumed = true; return nil }, nil
	})
	info, statErr := sink.Stat()
	if statErr != nil {
		t.Fatal(statErr)
	}
	if err == nil || !resumed || info.Size() != maxTelemetryFileBytes || c.offset != maxTelemetryFileBytes {
		t.Fatalf("replaced archive err=%v resumed=%v sink=%d cursor=%d", err, resumed, info.Size(), c.offset)
	}
}

func TestBoxTelemetryRotationResumesWhenTruncateFails(t *testing.T) {
	writable := cappedTelemetryFixture(t)
	archive := telemetryArchiveFixture(t, writable)
	sink, err := os.Open(writable.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	c := telemetryCursor{offset: maxTelemetryFileBytes}
	var resumed bool
	err = c.rotateTo(sink, archive, func() (func() error, error) {
		return func() error { resumed = true; return nil }, nil
	})
	info, statErr := writable.Stat()
	if statErr != nil {
		t.Fatal(statErr)
	}
	archived, statErr := archive.Stat()
	if statErr != nil {
		t.Fatal(statErr)
	}
	if err == nil || !resumed || info.Size() != maxTelemetryFileBytes || archived.Size() != maxTelemetryFileBytes || c.offset != maxTelemetryFileBytes {
		t.Fatalf("truncate failure err=%v resumed=%v sink=%d archive=%d cursor=%d", err, resumed,
			info.Size(), archived.Size(), c.offset)
	}
}

func TestBoxTelemetryRotationRejectsArchiveOutsideSinkDirectory(t *testing.T) {
	sink, archive := cappedTelemetryFixture(t), telemetryFixture(t)
	c := telemetryCursor{offset: maxTelemetryFileBytes}
	var paused bool
	err := c.rotateTo(sink, archive, func() (func() error, error) {
		paused = true
		return func() error { return nil }, nil
	})
	if err == nil || paused {
		t.Fatalf("foreign archive err=%v paused=%v", err, paused)
	}
}
