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

func telemetryFixture(t *testing.T) *os.File {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(dir, "records.jsonl"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func appendTelemetry(t *testing.T, f *os.File, data string) {
	t.Helper()
	if _, err := f.WriteString(data); err != nil {
		t.Fatal(err)
	}
}

// Partial lines are held until complete. A large or malformed decision is
// counted and skipped, while a later valid line still reaches the consumer.
func TestBoxTelemetryReaderBoundsAndCompleteLines(t *testing.T) {
	f := telemetryFixture(t)
	var c telemetryCursor
	var delivered []json.RawMessage
	consume := func(raw json.RawMessage) error { delivered = append(delivered, raw); return nil }
	valid := `{"resourceLogs":[{"scopeLogs":[{"logRecords":[]}]}]}`
	valid2 := `{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"timeUnixNano":"2"}]}]}]}`
	appendTelemetry(t, f, valid[:20])
	if got, err := c.readNew(f, consume); err != nil || got != (telemetryRead{}) || len(delivered) != 0 {
		t.Fatalf("partial: %+v %v delivered=%d", got, err, len(delivered))
	}
	appendTelemetry(t, f, valid[20:]+"\n"+strings.Repeat("x", maxTelemetryLineBytes+100)+"\n"+
		`{"resourceLogs":null}`+"\n"+`{"resourceLogs":[],"resourceLogs":[]}`+"\n"+valid2+"\n")
	got, err := c.readNew(f, consume)
	if err != nil || got.Records != 2 || got.Overlong != 1 || got.Malformed != 2 || got.AtCap || len(delivered) != 2 {
		t.Fatalf("complete: %+v %v delivered=%d", got, err, len(delivered))
	}
	if string(delivered[0]) != valid || string(delivered[1]) != valid2 {
		t.Fatalf("delivered unexpected records: %q", delivered)
	}
	if got, err := c.readNew(f, consume); err != nil || got != (telemetryRead{}) {
		t.Fatalf("idle read: %+v %v", got, err)
	}
}

// The sink keeps its inode after copy-and-truncate. The reader resets its
// offset and partial bytes when the held file shrinks.
func TestBoxTelemetryReaderResetsAfterInPlaceTruncate(t *testing.T) {
	f := telemetryFixture(t)
	var c telemetryCursor
	var delivered []json.RawMessage
	consume := func(raw json.RawMessage) error { delivered = append(delivered, raw); return nil }
	appendTelemetry(t, f, strings.Repeat("a", 200)+"\n"+`{"resourceLogs":[1]}`)
	if got, err := c.readNew(f, consume); err != nil || got.Malformed != 1 || len(delivered) != 0 {
		t.Fatalf("before truncate: %+v %v", got, err)
	}
	if err := f.Truncate(0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	appendTelemetry(t, f, `{"resourceLogs":[]}`+"\n")
	if got, err := c.readNew(f, consume); err != nil || got.Records != 1 || len(delivered) != 1 || string(delivered[0]) != `{"resourceLogs":[]}` {
		t.Fatalf("after truncate: %+v %v delivered=%q", got, err, delivered)
	}
}

func TestBoxTelemetryReaderOwnedTruncateResetsAtEqualOrGreaterSize(t *testing.T) {
	for _, suffix := range []string{"", "  "} {
		t.Run(strings.Repeat("long", len(suffix)+1), func(t *testing.T) {
			f := telemetryFixture(t)
			var c telemetryCursor
			old := `{"resourceLogs":[]}` + "\n"
			appendTelemetry(t, f, old)
			if got, err := c.readNew(f, func(json.RawMessage) error { return nil }); err != nil || got.Records != 1 {
				t.Fatalf("old line: %+v %v", got, err)
			}
			if err := f.Truncate(0); err != nil {
				t.Fatal(err)
			}
			c.resetAfterTruncate()
			if _, err := f.Seek(0, 0); err != nil {
				t.Fatal(err)
			}
			appendTelemetry(t, f, `{"resourceLogs":[]}`+suffix+"\n")
			if got, err := c.readNew(f, func(json.RawMessage) error { return nil }); err != nil || got.Records != 1 {
				t.Fatalf("refill: %+v %v", got, err)
			}
		})
	}
}

func TestBoxTelemetryReaderRetriesConsumerFailure(t *testing.T) {
	f := telemetryFixture(t)
	appendTelemetry(t, f, `{"resourceLogs":[]}`+"\n")
	var c telemetryCursor
	failure := errors.New("consumer unavailable")
	if got, err := c.readNew(f, func(json.RawMessage) error { return failure }); !errors.Is(err, failure) || got.Records != 0 {
		t.Fatalf("failure: %+v %v", got, err)
	}
	if got, err := c.readNew(f, func(json.RawMessage) error { return nil }); err != nil || got.Records != 1 {
		t.Fatalf("retry: %+v %v", got, err)
	}
}

func TestBoxTelemetryReaderRequiresPrivateRegularFileAndFlagsCap(t *testing.T) {
	f := telemetryFixture(t)
	var c telemetryCursor
	if err := f.Chmod(0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := c.readNew(f, func(json.RawMessage) error { return nil }); err == nil {
		t.Fatal("public sink accepted")
	}
	if err := f.Chmod(0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxTelemetryFileBytes); err != nil {
		t.Fatal(err)
	}
	if got, err := c.readNew(f, func(json.RawMessage) error { return nil }); err != nil || !got.AtCap || !got.CapIncomplete || got.Overlong != 1 || got.Records != 0 {
		t.Fatalf("file cap: %+v %v", got, err)
	}
}

func TestBoxTelemetryReaderRejectsNonregularPrivateSink(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	defer write.Close()
	var c telemetryCursor
	if _, err := c.readNew(read, func(json.RawMessage) error {
		t.Fatal("pipe consumed as a telemetry sink")
		return nil
	}); err == nil {
		t.Fatal("a private pipe is not a regular telemetry file")
	}
}

func TestBoxTelemetryReaderAcceptsExactly64KiBLineOnly(t *testing.T) {
	f := telemetryFixture(t)
	base := `{"resourceLogs":[]}`
	atBound := base + strings.Repeat(" ", maxTelemetryLineBytes-1-len(base))
	overBound := base + strings.Repeat(" ", maxTelemetryLineBytes-len(base))
	appendTelemetry(t, f, atBound+"\n"+overBound+"\n"+base+"\n")
	var c telemetryCursor
	var delivered []json.RawMessage
	got, err := c.readNew(f, func(raw json.RawMessage) error {
		delivered = append(delivered, raw)
		return nil
	})
	if err != nil || got.Records != 2 || got.Overlong != 1 || got.Malformed != 0 ||
		len(delivered) != 2 || string(delivered[0]) != atBound || string(delivered[1]) != base {
		t.Fatalf("64 KiB boundary: %+v %v delivered=%d", got, err, len(delivered))
	}
}

func TestBoxTelemetryReaderRejectsEnvelopeWithoutResourceLogs(t *testing.T) {
	f := telemetryFixture(t)
	appendTelemetry(t, f, `{"resourceSpans":[]}`+"\n"+`{"resourceLogs":[]}`+"\n")
	var c telemetryCursor
	var delivered []json.RawMessage
	got, err := c.readNew(f, func(raw json.RawMessage) error {
		delivered = append(delivered, raw)
		return nil
	})
	if err != nil || got.Malformed != 1 || got.Records != 1 || len(delivered) != 1 || string(delivered[0]) != `{"resourceLogs":[]}` {
		t.Fatalf("missing resourceLogs: %+v %v delivered=%q", got, err, delivered)
	}
}

func TestBoxTelemetryReaderCompletesLineSplitAtFileCap(t *testing.T) {
	f := telemetryFixture(t)
	line := `{"resourceLogs":[]}` + "\n"
	if err := f.Truncate(maxTelemetryFileBytes - 8); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(maxTelemetryFileBytes-8, 0); err != nil {
		t.Fatal(err)
	}
	appendTelemetry(t, f, line[:8])
	c := telemetryCursor{offset: maxTelemetryFileBytes - 8}
	var delivered []json.RawMessage
	consume := func(raw json.RawMessage) error { delivered = append(delivered, raw); return nil }
	if got, err := c.readNew(f, consume); err != nil || !got.AtCap || !got.CapIncomplete || got.Records != 0 {
		t.Fatalf("partial at cap: %+v %v", got, err)
	}
	if !strings.HasPrefix(line, string(c.pending)) || len(c.pending) != 8 {
		t.Fatalf("partial cap line = %q", c.pending)
	}
	appendTelemetry(t, f, line[8:])
	if got, err := c.readNew(f, consume); err != nil || !got.AtCap || got.CapIncomplete || got.Records != 1 ||
		len(delivered) != 1 || string(delivered[0]) != strings.TrimSuffix(line, "\n") {
		t.Fatalf("completed across cap: %+v %v delivered=%q", got, err, delivered)
	}
	// The rotation owner may now copy and truncate the held inode.
	if err := f.Truncate(0); err != nil {
		t.Fatal(err)
	}
	c.resetAfterTruncate()
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	appendTelemetry(t, f, line)
	if got, err := c.readNew(f, consume); err != nil || got.Records != 1 {
		t.Fatalf("post cap reset: %+v %v", got, err)
	}
}

func TestBoxTelemetryReaderAdvancesPastAnOversizedCapBurst(t *testing.T) {
	f := telemetryFixture(t)
	if err := f.Truncate(maxTelemetryFileBytes + maxTelemetryLineBytes + 1); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(maxTelemetryFileBytes+maxTelemetryLineBytes+1, 0); err != nil {
		t.Fatal(err)
	}
	appendTelemetry(t, f, "\n"+`{"resourceLogs":[]}`+"\n")
	var c telemetryCursor
	var delivered []json.RawMessage
	consume := func(raw json.RawMessage) error { delivered = append(delivered, raw); return nil }
	first, err := c.readNew(f, consume)
	if err != nil || !first.AtCap || !first.CapIncomplete || first.Overlong != 1 || first.Records != 0 || c.offset != maxTelemetryFileBytes {
		t.Fatalf("first bounded poll: %+v %v offset=%d", first, err, c.offset)
	}
	second, err := c.readNew(f, consume)
	if err != nil || !second.AtCap || second.CapIncomplete || second.Records != 1 ||
		len(delivered) != 1 || string(delivered[0]) != `{"resourceLogs":[]}` {
		t.Fatalf("second bounded poll: %+v %v delivered=%q", second, err, delivered)
	}
}
