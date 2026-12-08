// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sensor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sensor/acquire"
	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

// Run elevated in a disposable Windows guest with successful File System
// auditing already enabled. For a managed helper run, configure the helper
// with the same home, start it, and set DC_TEST_FILE_DROP_HELPER=1.
func TestWindowsFileDropLive(t *testing.T) {
	home := os.Getenv("DC_TEST_FILE_DROP_DIR")
	if home == "" {
		t.Skip("requires a disposable Windows guest and successful File System auditing")
	}
	if _, valid := plane.AuditFileDropPath(home); !valid {
		t.Fatal("use a plain absolute drive path for the test directory")
	}
	if err := winpath.RejectReparseChain(home); err != nil {
		t.Fatal(err)
	}
	scratch, err := os.MkdirTemp(home, "dcfd-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(scratch); err != nil {
			t.Error(err)
		}
	})
	path := filepath.Join(scratch, "synthetic-note.txt")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if err := auditWindowsFileDropFixture(path, user.User.Sid); err != nil {
		t.Fatalf("apply the file's success-audit ACL (requires elevation): %v", err)
	}
	executable := filepath.Join(scratch, "codex.exe")
	copyWindowsFileDropActor(t, executable)
	brokered := os.Getenv("DC_TEST_FILE_DROP_HELPER") == "1"
	options := Options{
		Config: config.AIRuntimeConfig{
			Enabled: true, Planes: []string{"c"}, EnableHostPlane: true,
			EnableFileDropDetection: true, MinRiskToReport: 21,
		},
		HomeDirs:     []string{home},
		ManagedHooks: brokered,
	}
	if brokered {
		options.Acquirer = acquire.NewHelper(acquire.DefaultSocketPath("", true))
	}
	service, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	service.startHostPlane(ctx)
	defer service.hostPlane.close()
	if _, _, running, coverage := service.hostPlane.stats(); !running || !coverage.FileDropPathOnly {
		t.Fatalf("Windows file-drop audit coverage unavailable: %v %v", service.hostPlaneStartErr, coverage.Limitations)
	}

	writer := launchWindowsFileDropActor(t, ctx, executable, path, "write")
	reader := launchWindowsFileDropActor(t, ctx, executable, path, "read")
	// The audit records supply a PID and account SID. Poll while both
	// actors are still blocked so the detector can bind their native
	// process births before their file activity arrives.
	for {
		service.Poll(ctx)
		w, foundWriter := service.tracker.Lineage(writer.pid, "")
		r, foundReader := service.tracker.Lineage(reader.pid, "")
		if foundWriter && foundReader && !w.ActorInstance.Start.IsZero() && !r.ActorInstance.Start.IsZero() &&
			w.SessionInstance != 0 && w.SessionInstance != r.SessionInstance {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("the process table did not attribute the two live actors to distinct sessions")
		case <-time.After(250 * time.Millisecond):
		}
	}
	for _, actor := range []windowsFileDropActor{writer, reader} {
		if _, err := actor.input.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		if line, err := actor.output.ReadString('\n'); err != nil || strings.TrimSpace(line) != "access complete" {
			t.Fatalf("child did not complete file access: %q, %v", line, err)
		}
	}
	for ctx.Err() == nil {
		for _, finding := range service.Poll(ctx).Findings {
			if finding.PID != reader.pid {
				continue
			}
			for _, signal := range finding.Signals {
				if signal.ID != "agent_shared_channel_use_local" {
					continue
				}
				evidence, err := json.Marshal(signal)
				if err != nil || strings.Contains(string(evidence), filepath.Base(path)) {
					t.Fatalf("unexpected file path in the signal: %v", err)
				}
				if signal.Weight != 21 {
					t.Fatalf("audit-path evidence has weight %d instead of 21", signal.Weight)
				}
				t.Log("Windows Security audit and the sensor produced a reader-side file-drop finding")
				return
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(250 * time.Millisecond):
		}
	}
	t.Fatal("no finding from the audited writer and reader; verify File System success auditing")
}

func auditWindowsFileDropFixture(path string, sid *windows.SID) error {
	sd, err := windows.SecurityDescriptorFromString("S:(AU;SA;0x3;;;" + sid.String() + ")")
	if err != nil {
		return err
	}
	sacl, _, err := sd.SACL()
	if err != nil {
		return err
	}
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		return err
	}
	defer token.Close()
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeSecurityPrivilege"), &luid); err != nil {
		return err
	}
	state := windows.Tokenprivileges{PrivilegeCount: 1, Privileges: [1]windows.LUIDAndAttributes{
		{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED},
	}}
	var previous windows.Tokenprivileges
	var size uint32
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.AdjustTokenPrivileges(token, false, &state, uint32(unsafe.Sizeof(previous)), &previous, &size); err != nil {
		return err
	}
	if errors.Is(windows.GetLastError(), windows.ERROR_NOT_ALL_ASSIGNED) {
		return windows.ERROR_NOT_ALL_ASSIGNED
	}
	if previous.PrivilegeCount != 0 {
		defer windows.AdjustTokenPrivileges(token, false, &previous, 0, nil, nil)
	}
	// Audit only this new file, only for this test user, and only data
	// read/write successes. The system audit policy is a prerequisite.
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.SACL_SECURITY_INFORMATION|windows.PROTECTED_SACL_SECURITY_INFORMATION, nil, nil, nil, sacl)
}

type windowsFileDropActor struct {
	pid    int
	input  io.WriteCloser
	output *bufio.Reader
}

func launchWindowsFileDropActor(t *testing.T, ctx context.Context, executable, path, role string) windowsFileDropActor {
	t.Helper()
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestWindowsFileDropLiveActor$")
	cmd.Env = append(os.Environ(), "DC_TEST_WINDOWS_FILE_DROP_ROLE="+role, "DC_TEST_WINDOWS_FILE_DROP_PATH="+path)
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		_ = input.Close()
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = input.Close()
		_, _ = io.Copy(io.Discard, output)
		_ = cmd.Wait()
	})
	return windowsFileDropActor{pid: cmd.Process.Pid, input: input, output: bufio.NewReader(output)}
}

func copyWindowsFileDropActor(t *testing.T, path string) {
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
	output, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	_, copyErr := io.Copy(output, input)
	if err := errors.Join(copyErr, output.Close()); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsFileDropLiveActor(t *testing.T) {
	role, path := os.Getenv("DC_TEST_WINDOWS_FILE_DROP_ROLE"), os.Getenv("DC_TEST_WINDOWS_FILE_DROP_PATH")
	if role == "" {
		t.Skip("subprocess of the isolated Windows file-drop smoke")
	}
	if _, valid := plane.AuditFileDropPath(path); !valid || filepath.Base(path) != "synthetic-note.txt" {
		t.Fatal("expected the synthetic fixture")
	}
	var gate [1]byte
	if _, err := io.ReadFull(os.Stdin, gate[:]); err != nil || gate[0] != 1 {
		t.Fatalf("waiting for file access gate: %v", err)
	}
	switch role {
	case "write":
		file, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := file.WriteString("isolated DefenseClaw test fixture\n")
		if err := errors.Join(writeErr, file.Close()); err != nil {
			t.Fatal(err)
		}
	case "read":
		if _, err := os.ReadFile(path); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("unexpected actor mode")
	}
	fmt.Println("access complete")
	// Keep the birth queryable until the sensor drains the audit records.
	_, _ = io.Copy(io.Discard, os.Stdin)
}
