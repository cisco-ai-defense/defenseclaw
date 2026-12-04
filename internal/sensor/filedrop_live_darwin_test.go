// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sensor

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sensor/acquire"
)

// This is an opt-in smoke test for a separately launched foreground helper.
// The supplied directory must contain only the disposable test socket and
// fixtures. Create its private, non-root-owned drop directory before helper
// startup and supply that directory to --file-drop-roots.
func TestManagedMacOSFileDropLive(t *testing.T) {
	root := os.Getenv("DC_TEST_FILE_DROP_DIR")
	if root == "" {
		t.Skip("requires an isolated managed macOS sensor helper and Endpoint Security")
	}
	if os.Geteuid() == 0 || !filepath.IsAbs(root) {
		t.Fatal("run the gateway side of the smoke as a non-root user with an absolute scratch path")
	}
	socket := filepath.Join(root, "ipc", "s")
	if info, err := os.Lstat(socket); err != nil || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("the test helper socket is missing: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	for _, name := range []string{"written-note.txt", "unwritten-note.txt"} {
		if err := os.WriteFile(filepath.Join(root, "drop", name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	executable := filepath.Join(root, "codex")
	copyFileDropSmokeExecutable(t, executable)
	// The helper starts eslogger only when the gateway subscribes. This
	// actor opens its descriptor before that subscription and retains it.
	writer := startMacFileDropActor(t, ctx, executable, "preopen-write", "written-note.txt")
	service, err := New(Options{
		Config: config.AIRuntimeConfig{
			Enabled: true, Planes: []string{"c"}, EnableHostPlane: true, EnableFileDropDetection: true,
		},
		ManagedHooks: true,
		Acquirer:     acquire.NewHelper(socket),
	})
	if err != nil {
		t.Fatal(err)
	}
	service.startHostPlane(ctx)
	defer service.hostPlane.close()
	if _, _, running, coverage := service.hostPlane.stats(); !running || !coverage.FileDropAccess {
		t.Fatalf("managed file access is unavailable: %v %v", service.hostPlaneStartErr, coverage.Limitations)
	}

	opener := startMacFileDropActor(t, ctx, executable, "open-only", "unwritten-note.txt")
	negative := startMacFileDropActor(t, ctx, executable, "read", "unwritten-note.txt")
	reader := startMacFileDropActor(t, ctx, executable, "read", "written-note.txt")
	var writerSession, openerSession uint64
	waitForMacFileDrop(t, ctx, "four distinct owned actor sessions", func() bool {
		service.Poll(ctx)
		sessions := make(map[uint64]bool)
		for _, pid := range []int{writer.pid, opener.pid, negative.pid, reader.pid} {
			lineage, ok := service.hostPlane.tracker.Lineage(pid, "")
			if !ok || lineage.SessionInstance == 0 || lineage.SessionRoot.UID == nil ||
				*lineage.SessionRoot.UID != os.Geteuid() || sessions[lineage.SessionInstance] {
				return false
			}
			sessions[lineage.SessionInstance] = true
			switch pid {
			case writer.pid:
				writerSession = lineage.SessionInstance
			case opener.pid:
				openerSession = lineage.SessionInstance
			}
		}
		return true
	})

	opener.perform(t)
	negative.perform(t)
	writer.perform(t)
	waitForMacFileDrop(t, ctx, "actual write on the descriptor opened before capture", func() bool {
		service.hostPlane.mu.Lock()
		defer service.hostPlane.mu.Unlock()
		found := false
		for _, write := range service.hostPlane.fileDrops {
			if write.session.instance == openerSession {
				t.Fatal("a writable open without a write was recorded")
			}
			found = found || write.session.instance == writerSession
		}
		return found
	})
	reader.perform(t)
	waitForMacFileDrop(t, ctx, "reader-side file-drop finding", func() bool {
		found := false
		for _, finding := range service.Poll(ctx).Findings {
			if finding.PID != reader.pid && finding.PID != negative.pid {
				continue
			}
			for _, signal := range finding.Signals {
				if signal.ID != "agent_shared_channel_use_local" {
					continue
				}
				if finding.PID == negative.pid {
					t.Fatal("a writable open without a write produced a file-drop finding")
				}
				evidence, err := json.Marshal(signal)
				if err != nil || strings.Contains(string(evidence), "written-note.txt") ||
					strings.Contains(string(evidence), "isolated DefenseClaw test fixture") {
					t.Fatalf("unexpected file path in the signal: %v", err)
				}
				found = true
			}
		}
		return found
	})
	t.Log("Endpoint Security and the managed helper observed a real write before the reader open in a scoped drop directory")
}

func waitForMacFileDrop(t *testing.T, ctx context.Context, what string, check func() bool) {
	t.Helper()
	ticker := time.NewTicker(80 * time.Millisecond)
	defer ticker.Stop()
	for !check() {
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %s", what)
		case <-ticker.C:
		}
	}
}

type macFileDropActor struct {
	pid    int
	input  io.WriteCloser
	output *bufio.Scanner
}

func startMacFileDropActor(t *testing.T, ctx context.Context, executable, mode, name string) macFileDropActor {
	t.Helper()
	command := exec.CommandContext(ctx, executable, "-test.run=^TestManagedMacOSFileDropActor$")
	command.Env = append(os.Environ(), "DC_TEST_FILE_DROP_MODE="+mode, "DC_TEST_FILE_DROP_FILENAME="+name)
	command.Stderr = os.Stderr
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := command.StdoutPipe()
	if err != nil {
		_ = input.Close()
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		_ = input.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = input.Close()
		_ = command.Wait()
	})
	actor := macFileDropActor{pid: command.Process.Pid, input: input, output: bufio.NewScanner(output)}
	actor.await(t, "ready")
	return actor
}

func (actor macFileDropActor) await(t *testing.T, want string) {
	t.Helper()
	if !actor.output.Scan() || actor.output.Text() != want {
		t.Fatalf("actor %d did not report %q: got %q, %v", actor.pid, want, actor.output.Text(), actor.output.Err())
	}
}

func (actor macFileDropActor) perform(t *testing.T) {
	t.Helper()
	if _, err := io.WriteString(actor.input, "g"); err != nil {
		t.Fatal(err)
	}
	actor.await(t, "complete")
}

func copyFileDropSmokeExecutable(t *testing.T, target string) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	input, err := os.Open(executable)
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	_, copyErr := io.Copy(output, input)
	closeErr := output.Close()
	if copyErr != nil || closeErr != nil {
		t.Fatalf("prepare actor executable: %v %v", copyErr, closeErr)
	}
}

func TestManagedMacOSFileDropActor(t *testing.T) {
	mode, root := os.Getenv("DC_TEST_FILE_DROP_MODE"), os.Getenv("DC_TEST_FILE_DROP_DIR")
	if mode == "" || !filepath.IsAbs(root) {
		t.Skip("subprocess of the isolated file-drop smoke")
	}
	name := os.Getenv("DC_TEST_FILE_DROP_FILENAME")
	if name != "written-note.txt" && name != "unwritten-note.txt" {
		t.Fatal("use an isolated test fixture filename")
	}
	dir, err := os.OpenRoot(filepath.Join(root, "drop"))
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	var writer *os.File
	if mode == "preopen-write" {
		writer, err = dir.OpenFile(name, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer writer.Close()
	}
	fmt.Println("ready")
	var gate [1]byte
	if _, err := io.ReadFull(os.Stdin, gate[:]); err != nil {
		t.Fatal(err)
	}
	switch mode {
	case "preopen-write":
		_, writeErr := writer.WriteString("isolated DefenseClaw test fixture\n")
		closeErr := writer.Close()
		if writeErr != nil || closeErr != nil {
			t.Fatalf("write fixture: %v %v", writeErr, closeErr)
		}
	case "open-only":
		file, err := dir.OpenFile(name, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	case "read":
		if _, err := dir.ReadFile(name); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("unexpected actor mode")
	}
	fmt.Println("complete")
	// Keep the processes live until the detector has joined their activity.
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
}
