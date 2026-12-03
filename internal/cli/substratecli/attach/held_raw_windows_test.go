//go:build windows

package attach

import (
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// Checker probe (not committed): raw mode held from the first greeted
// connection keeps the keyboard reader's next read raw after a connection
// ends and a key is read during the outage.
func TestChkHeldModeKeepsReadsRawAcrossAConnectionEnd(t *testing.T) {
	if os.Getenv("DC_CHK_HELD_HELPER") != "" {
		os.Exit(chkHeldHelper())
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestChkHeldModeKeepsReadsRawAcrossAConnectionEnd$", "-test.count=1")
	cmd.Env = append(os.Environ(), "DC_CHK_HELD_HELPER=1")
	cmd.SysProcAttr = &windows.SysProcAttr{CreationFlags: windows.CREATE_NEW_CONSOLE}
	code := 0
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("start the copy: %v", err)
		}
		code = exit.ExitCode()
	}
	if code != 0 {
		t.Fatalf("the copy exited %d (3 no console, 4 setup, 5 outage key not read, 7 key after reconnect not read without Enter)", code)
	}
}

func chkHeldHelper() int {
	in, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return 3
	}
	out, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		return 3
	}
	h := windows.Handle(in.Fd())
	term, hub := openKeyboard(in, out)
	if term.startReading(hub) != nil {
		return 4
	}
	term.hold()
	time.Sleep(300 * time.Millisecond)
	term.restore() // connection 1 ends
	if typeKey(h, 'a') != nil {
		return 4
	}
	select {
	case <-hub.ch: // the outage reader takes it; the hub's next read starts now
	case <-time.After(3 * time.Second):
		return 5
	}
	time.Sleep(300 * time.Millisecond)
	if term.startReading(hub) != nil { // connection 2
		return 4
	}
	if typeKey(h, 'b') != nil {
		return 4
	}
	select {
	case b := <-hub.ch:
		if string(b) != "b" {
			return 7
		}
	case <-time.After(3 * time.Second):
		return 7
	}
	term.close()
	return 0
}
