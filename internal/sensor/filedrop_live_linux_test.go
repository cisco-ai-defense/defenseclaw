// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sensor

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sensor/acquire"
	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
)

const linuxFileDropSmokeFilename = "synthetic-handoff.txt"
const linuxFileDropSmokePayload = "isolated DefenseClaw test fixture\n"

// Run the smoke as the non-root helper peer. Enable it with
// DC_TEST_FILE_DROP_DIR, a disposable directory on the guest filesystem.
// The foreground managed helper must watch its home directory and listen
// on its ipc/s socket. Create home/.docker before starting the helper.
// To also verify the opt-in temp scope, set DC_TEST_FILE_DROP_TEMP_DIR to
// a private /tmp directory configured in the helper's --file-drop-roots.
// DC_TEST_FILE_DROP_GIT_DIR can name the home/.aws credential root prepared
// as a Git worktree before the helper starts.
// DC_TEST_FILE_DROP_RUNTIME_DIR can name a private directory under /run/user.
func TestManagedLinuxFileDropLive(t *testing.T) {
	root := os.Getenv("DC_TEST_FILE_DROP_DIR")
	if root == "" {
		t.Skip("requires a managed Linux helper and fanotify")
	}
	if !filepath.IsAbs(root) || os.Geteuid() == 0 {
		t.Fatal("run the smoke as a non-root peer with an absolute scratch directory")
	}
	socket := filepath.Join(root, "ipc", "s")
	if info, err := os.Lstat(socket); err != nil || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("managed helper socket unavailable: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	helper := acquire.NewHelper(socket)
	options := Options{
		Config: config.AIRuntimeConfig{
			Enabled: true, Planes: []string{"c"}, EnableHostPlane: true, EnableFileDropDetection: true,
		},
		ManagedHooks: true,
		Acquirer:     helper,
	}
	tempDir, gitDir := os.Getenv("DC_TEST_FILE_DROP_TEMP_DIR"), os.Getenv("DC_TEST_FILE_DROP_GIT_DIR")
	if tempDir != "" && (filepath.Dir(tempDir) != "/tmp" || filepath.Clean(tempDir) != tempDir) {
		t.Fatal("the supplemental smoke root must be an immediate child of /tmp")
	}
	if gitDir != "" && gitDir != filepath.Join(root, "home", ".aws") {
		t.Fatal("the Git smoke requires a worktree at the watched home/.aws root")
	}
	runtimeDir := os.Getenv("DC_TEST_FILE_DROP_RUNTIME_DIR")
	userRuntime := filepath.Join("/run/user", strconv.Itoa(os.Geteuid()))
	if runtimeDir != "" && (filepath.Dir(runtimeDir) != userRuntime || filepath.Clean(runtimeDir) != runtimeDir) {
		t.Fatal("the runtime smoke root must be an immediate child of the peer's /run/user directory")
	}
	service, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	service.startHostPlane(ctx)
	defer service.hostPlane.close()
	_, _, running, coverage := service.hostPlane.stats()
	if !running || !coverage.FileDropAccess || coverage.FileDropPathOnly {
		t.Fatalf("managed fanotify file identity unavailable: %v %v", service.hostPlaneStartErr, coverage.Limitations)
	}
	if os.Getenv("DC_TEST_FILE_DROP_EXPECT_HIDDEN_TEMP") == "1" {
		want := "scoped file-drop fanotify is unavailable for configured private temp directories"
		if runtimeDir != "" {
			want = "scoped file-drop fanotify could not safely mark all configured private temp directories"
		}
		if !slices.Contains(coverage.Limitations, want) {
			t.Fatalf("coverage limitations = %v, want %q", coverage.Limitations, want)
		}
		t.Log("PrivateTmp-hidden host temp directory is reported as unavailable")
	}
	executable := copyLinuxFileDropActor(t, root, 0o700)
	t.Run("credential_root", func(t *testing.T) {
		runLinuxFileDropScenario(t, service, executable, filepath.Join(root, "home", ".docker"))
	})
	if gitDir != "" && !t.Run("git_worktree", func(t *testing.T) {
		verifyManagedLinuxGitFileDrop(t, helper, executable, gitDir)
	}) {
		return
	}
	// A subsequent handoff confirms the same broker still delivers file-drop
	// findings for an authorized directory outside a Git worktree.
	if tempDir != "" && !t.Run("private_temp_root", func(t *testing.T) {
		runLinuxFileDropScenario(t, service, executable, tempDir)
	}) {
		return
	}
	if runtimeDir != "" {
		t.Run("private_runtime_root", func(t *testing.T) {
			runLinuxFileDropScenario(t, service, executable, runtimeDir)
		})
	}
}

func verifyManagedLinuxGitFileDrop(t *testing.T, helper acquire.Acquirer, executable, root string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	source := helper.PlaneSource(nil)
	capture, ok := source.(plane.FileDropSource)
	if !ok {
		t.Fatal("the helper source cannot request file-drop evidence")
	}
	capture.EnableFileDropAccess()
	if err := source.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if !source.Coverage().FileDropAccess {
		t.Fatal("the Git fixture stream did not enable file-drop acquisition")
	}

	writerPID, writer := startLinuxFileDropActor(t, ctx, executable, root, "write")
	readerPID, reader := startLinuxFileDropActor(t, ctx, executable, root, "read")
	writer.access(t)
	reader.access(t)
	path := filepath.Join(root, linuxFileDropSmokeFilename)

	// Keep both actors alive. A later ordinary write from the same
	// fanotify group acknowledges that the helper drained the fixture
	// events, including the read that is suppressed from the wire.
	barrier, err := os.CreateTemp(root, "file-drop-barrier-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(barrier.Name())
	_, writeErr := io.WriteString(barrier, linuxFileDropSmokePayload)
	if err := errors.Join(writeErr, barrier.Close()); err != nil {
		t.Fatal(err)
	}
	var wrote, read bool
	for {
		select {
		case <-ctx.Done():
			t.Fatal("the helper did not acknowledge both worktree actors and the later write")
		case event, ok := <-source.Events():
			if !ok {
				t.Fatal("the helper stream ended before the worktree check")
			}
			if event.Source != "" && event.Source != plane.SourceFanotify {
				continue
			}
			if event.Path == path && (event.PID == writerPID || event.PID == readerPID) {
				if event.FileAccess != "" {
					t.Fatal("the helper returned file-drop evidence for the Git worktree")
				}
				wrote = wrote || event.PID == writerPID && event.Kind == plane.KindFileWrite
				read = read || event.PID == readerPID && event.Kind == plane.KindFileRead
			}
			if event.Path == barrier.Name() && event.PID == os.Getpid() && event.Kind == plane.KindFileWrite {
				if !wrote || !read {
					t.Fatal("the helper reached the later write without observing both worktree actors")
				}
				return
			}
		}
	}
}

func runLinuxFileDropScenario(t *testing.T, service *Service, executable, root string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	writerPID, writer := startLinuxFileDropActor(t, ctx, executable, root, "write")
	readerPID, reader := startLinuxFileDropActor(t, ctx, executable, root, "read")
	var writerSession fileDropSession
	if !awaitLinuxFileDrop(t, ctx, func() bool {
		service.Poll(ctx)
		w, writerKnown := service.hostPlane.fileDropLineage(writerPID, "")
		r, readerKnown := service.hostPlane.fileDropLineage(readerPID, "")
		if !writerKnown || !readerKnown || w.ActorInstance.Start.IsZero() || r.ActorInstance.Start.IsZero() ||
			w.SessionRoot.UID == nil || r.SessionRoot.UID == nil || *w.SessionRoot.UID != os.Geteuid() ||
			*r.SessionRoot.UID != os.Geteuid() || w.session == r.session {
			return false
		}
		writerSession = w.session
		return true
	}) {
		t.Fatal("managed process poll did not establish two distinct owned sessions")
	}
	writer.access(t)
	path := filepath.Join(root, linuxFileDropSmokeFilename)
	pathDigest := sha256.Sum256([]byte(path))
	if !awaitLinuxFileDrop(t, ctx, func() bool {
		service.hostPlane.mu.Lock()
		defer service.hostPlane.mu.Unlock()
		for key, write := range service.hostPlane.fileDrops {
			if key.evidence == plane.FileAccessEvidenceKernelIO && key.path == pathDigest && write.session == writerSession {
				return true
			}
		}
		return false
	}) {
		t.Fatal("managed helper did not correlate a live fanotify modification")
	}
	reader.access(t)
	if !awaitLinuxFileDrop(t, ctx, func() bool {
		for _, finding := range service.Poll(ctx).Findings {
			if finding.PID != readerPID {
				continue
			}
			for _, signal := range finding.Signals {
				if signal.ID != "agent_shared_channel_use_local" {
					continue
				}
				evidence, err := json.Marshal(signal)
				if err != nil || strings.Contains(string(evidence), linuxFileDropSmokeFilename) ||
					strings.Contains(string(evidence), strings.TrimSpace(linuxFileDropSmokePayload)) {
					t.Fatalf("unexpected fixture data in the finding signal: %v", err)
				}
				return true
			}
		}
		return false
	}) {
		t.Fatal("managed helper did not produce a reader-side file-drop finding")
	}
	t.Log("fanotify and the managed helper produced a redacted reader-side file-drop finding")
}

func awaitLinuxFileDrop(t *testing.T, ctx context.Context, observe func() bool) bool {
	t.Helper()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if observe() {
			return true
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
	return false
}

func copyLinuxFileDropActor(t *testing.T, root string, mode os.FileMode) string {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.Open(executable)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	target := filepath.Join(root, "codex")
	output, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	_, copyErr := io.Copy(output, source)
	modeErr := output.Chmod(mode)
	if err := errors.Join(copyErr, modeErr, output.Close()); err != nil {
		t.Fatalf("prepare Linux smoke actor: %v", err)
	}
	return target
}

type linuxFileDropActor struct {
	input  io.Writer
	output io.Reader
}

func (actor linuxFileDropActor) access(t *testing.T) {
	t.Helper()
	if _, err := io.WriteString(actor.input, "x"); err != nil {
		t.Fatal(err)
	}
	var completed [1]byte
	if _, err := io.ReadFull(actor.output, completed[:]); err != nil || completed[0] != 'x' {
		t.Fatalf("Linux smoke actor did not complete its file operation: %v", err)
	}
}

func startLinuxFileDropActor(t *testing.T, ctx context.Context, executable, root, mode string) (int, linuxFileDropActor) {
	t.Helper()
	command := exec.CommandContext(ctx, executable, "-test.run=^TestManagedLinuxFileDropActor$")
	command.Env = append(os.Environ(), "DC_TEST_FILE_DROP_MODE="+mode, "DC_TEST_FILE_DROP_ACTOR_DIR="+root)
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
		_ = output.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = input.Close()
		_ = command.Wait()
	})
	return command.Process.Pid, linuxFileDropActor{input: input, output: output}
}

func TestManagedLinuxFileDropActor(t *testing.T) {
	mode, root := os.Getenv("DC_TEST_FILE_DROP_MODE"), os.Getenv("DC_TEST_FILE_DROP_ACTOR_DIR")
	if mode == "" || !filepath.IsAbs(root) || filepath.Base(os.Args[0]) != "codex" {
		t.Skip("subprocess of the isolated Linux file-drop smoke")
	}
	var start [1]byte
	if _, err := io.ReadFull(os.Stdin, start[:]); err != nil {
		t.Fatal(err)
	}
	directory, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	switch mode {
	case "write":
		file, err := directory.OpenFile(linuxFileDropSmokeFilename, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := file.WriteString(linuxFileDropSmokePayload)
		closeErr := file.Close()
		if writeErr != nil || closeErr != nil {
			t.Fatalf("write fixture: %v %v", writeErr, closeErr)
		}
	case "read":
		if _, err := directory.ReadFile(linuxFileDropSmokeFilename); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("unexpected Linux smoke actor mode")
	}
	if _, err := io.WriteString(os.Stdout, "x"); err != nil {
		t.Fatal(err)
	}
	// Keep the actor live until the peer confirms that fanotify attributed
	// the operation to this process instance via its PID file descriptor.
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
}
