// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package hookexec

import (
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

var managedTransportTestMu sync.Mutex

func TestManagedEnterpriseTransportRejectsForeignListenerBeforeHTTPBytes(t *testing.T) {
	managedTransportTestMu.Lock()
	defer managedTransportTestMu.Unlock()

	listener := listenManagedTransportTest(t)
	defer listener.Close()
	bytesRead := acceptManagedTransportBytes(t, listener)
	restoreManagedTransportSeams(t,
		func(string) (uint32, error) { return 101, nil },
		func(net.Conn) (uint32, error) { return 202, nil },
	)

	client, err := managedEnterpriseHTTPClient(time.Second, listener.Addr().String(), "DefenseClawGateway")
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Post(
		"http://"+listener.Addr().String()+"/api/v1/hook",
		"application/json",
		strings.NewReader(`{"secret":"must-not-leak"}`),
	)
	if err == nil || !strings.Contains(err.Error(), errManagedGatewayPeerUnverified.Error()) || !errors.Is(err, errManagedGatewayPortHeld) {
		t.Fatalf("foreign listener error = %v, want a peer failure that names the held port (GAP-1029)", err)
	}
	if got := <-bytesRead; len(got) != 0 {
		t.Fatalf("foreign listener received %d request bytes: %q", len(got), got)
	}
}

func TestManagedEnterpriseTransportRejectsServicePIDChangeBeforeHTTPBytes(t *testing.T) {
	managedTransportTestMu.Lock()
	defer managedTransportTestMu.Unlock()

	listener := listenManagedTransportTest(t)
	defer listener.Close()
	bytesRead := acceptManagedTransportBytes(t, listener)
	queries := 0
	restoreManagedTransportSeams(t,
		func(string) (uint32, error) {
			queries++
			if queries == 1 {
				return 303, nil
			}
			return 304, nil
		},
		func(net.Conn) (uint32, error) { return 303, nil },
	)

	client, err := managedEnterpriseHTTPClient(time.Second, listener.Addr().String(), "DefenseClawGateway")
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Post(
		"http://"+listener.Addr().String()+"/api/v1/hook",
		"application/json",
		strings.NewReader(`{"secret":"must-not-leak"}`),
	)
	if err == nil || !strings.Contains(err.Error(), errManagedGatewayPeerUnverified.Error()) {
		t.Fatalf("changed service PID error = %v", err)
	}
	if got := <-bytesRead; len(got) != 0 {
		t.Fatalf("PID-race listener received %d request bytes: %q", len(got), got)
	}
}

func TestManagedEnterpriseTransportAllowsStableSCMOwnedListener(t *testing.T) {
	managedTransportTestMu.Lock()
	defer managedTransportTestMu.Unlock()

	listener := listenManagedTransportTest(t)
	defer listener.Close()
	served := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			served <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		buffer := make([]byte, 4096)
		n, err := conn.Read(buffer)
		if err != nil {
			served <- err
			return
		}
		if !strings.Contains(string(buffer[:n]), "POST /api/v1/hook HTTP/1.1") {
			served <- &managedTransportTestError{"unexpected HTTP request"}
			return
		}
		_, err = io.WriteString(
			conn,
			"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 18\r\nConnection: close\r\n\r\n{\"action\":\"allow\"}",
		)
		served <- err
	}()
	restoreManagedTransportSeams(t,
		func(string) (uint32, error) { return 404, nil },
		func(net.Conn) (uint32, error) { return 404, nil },
	)

	client, err := managedEnterpriseHTTPClient(time.Second, listener.Addr().String(), "DefenseClawGateway")
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Post(
		"http://"+listener.Addr().String()+"/api/v1/hook",
		"application/json",
		strings.NewReader(`{}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("response status = %d", response.StatusCode)
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}

func TestConnectedManagedGatewayPIDUsesReverseTCP4Tuple(t *testing.T) {
	managedTransportTestMu.Lock()
	defer managedTransportTestMu.Unlock()

	listener := listenManagedTransportTest(t)
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	client, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := <-accepted
	defer server.Close()

	var pid uint32
	for attempt := 0; attempt < 10; attempt++ {
		pid, err = connectedManagedGatewayPID(client)
		if err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if want := uint32(os.Getpid()); pid != want {
		t.Fatalf("connected listener PID = %d, want current process %d", pid, want)
	}
}

func TestNormalizeManagedGatewayAddressRequiresCanonicalIPv4Loopback(t *testing.T) {
	for _, value := range []string{
		"localhost:8080",
		"[::1]:8080",
		"[::ffff:127.0.0.1]:8080",
		"127.0.0.2:8080",
		"127.1.2.3:8080",
		"127.0.0.1:08080",
		" 127.0.0.1:8080",
		"127.0.0.1:8080 ",
		"10.0.0.1:8080",
	} {
		if _, err := normalizeManagedGatewayAddress(value); err == nil {
			t.Fatalf("normalizeManagedGatewayAddress(%q) unexpectedly succeeded", value)
		}
	}
	if got, err := normalizeManagedGatewayAddress("127.0.0.1:8080"); err != nil || got != "127.0.0.1:8080" {
		t.Fatalf("canonical loopback = %q, %v", got, err)
	}
}

func listenManagedTransportTest(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return listener
}

func acceptManagedTransportBytes(t *testing.T, listener net.Listener) <-chan []byte {
	t.Helper()
	result := make(chan []byte, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			result <- nil
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buffer := make([]byte, 4096)
		n, _ := conn.Read(buffer)
		result <- append([]byte(nil), buffer[:n]...)
	}()
	return result
}

func restoreManagedTransportSeams(
	t *testing.T,
	query func(string) (uint32, error),
	connected func(net.Conn) (uint32, error),
) {
	t.Helper()
	oldQuery := managedEnterpriseQueryServicePID
	oldConnected := managedEnterpriseConnectedPID
	managedEnterpriseQueryServicePID = query
	managedEnterpriseConnectedPID = connected
	// The seam pointers are process-global. Callers hold
	// managedTransportTestMu across the test body, but t.Cleanup runs AFTER
	// the test's defer-based Unlock, so a naive restore could overwrite the
	// seams a sibling test has already installed. Re-acquire the mutex
	// inside the cleanup so the restore stays inside the same critical
	// section it was set up under.
	t.Cleanup(func() {
		managedTransportTestMu.Lock()
		defer managedTransportTestMu.Unlock()
		managedEnterpriseQueryServicePID = oldQuery
		managedEnterpriseConnectedPID = oldConnected
	})
}

type managedTransportTestError struct {
	message string
}

func (e *managedTransportTestError) Error() string { return e.message }

// GAP-0155: a gateway service that runs but does not listen yet (it is
// starting, or stopping) is tried again at once: the hook reads the listen
// table instead of a connect that Windows answers only after about 2 s.
func TestManagedEnterpriseTransportDoesNotDialAPortNobodyListensOn(t *testing.T) {
	managedTransportTestMu.Lock()
	defer managedTransportTestMu.Unlock()

	listener := listenManagedTransportTest(t)
	addr := listener.Addr().String()
	_ = listener.Close()
	restoreManagedTransportSeams(t,
		func(string) (uint32, error) { return 101, nil },
		func(net.Conn) (uint32, error) { return 101, nil },
	)
	client, err := managedEnterpriseHTTPClient(5*time.Second, addr, "DefenseClawGateway")
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	_, err = client.Post("http://"+addr+"/api/v1/hook", "application/json", strings.NewReader(`{}`))
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("the try took %s, want the listen table read instead of a connect", elapsed)
	}
	if !errors.Is(err, errManagedGatewayPeerUnverified) || errors.Is(err, errManagedGatewayNotRunning) || !gatewayRestartShaped(err) {
		t.Fatalf("err = %v, want a retryable peer refusal while the service runs", err)
	}
}

func TestTCPTableListensOn(t *testing.T) {
	port := uint16(18970)
	wirePort := uint32(bits.ReverseBytes16(port))
	loopback := uint32(127) | 1<<24
	rows := []mibTCPRowOwnerPID{
		{State: mibTCPStateEstab, LocalAddr: loopback, LocalPort: wirePort},
		{State: mibTCPStateListen, LocalAddr: loopback, LocalPort: uint32(bits.ReverseBytes16(port + 1))},
	}
	if tcpTableListensOn(rows, [4]byte{127, 0, 0, 1}, port) {
		t.Fatal("an established row or another port counted as a listener")
	}
	rows = append(rows, mibTCPRowOwnerPID{State: mibTCPStateListen, LocalAddr: 0, LocalPort: wirePort})
	if !tcpTableListensOn(rows, [4]byte{127, 0, 0, 1}, port) {
		t.Fatal("a listener on every address was not found")
	}
	if !tcpTableListensOn([]mibTCPRowOwnerPID{{State: mibTCPStateListen, LocalAddr: loopback, LocalPort: wirePort}}, [4]byte{127, 0, 0, 1}, port) {
		t.Fatal("a loopback listener was not found")
	}
}

func TestTCP6TableListensOnPortAtAnyAddress(t *testing.T) {
	port := uint32(bits.ReverseBytes16(18970))
	rows := []mibTCP6RowOwnerPID{{State: mibTCPStateEstab, LocalPort: port}}
	if tcp6TableListensOn(rows, 18970) {
		t.Fatal("established IPv6 row counted as a listener")
	}
	rows = append(rows, mibTCP6RowOwnerPID{State: mibTCPStateListen, LocalPort: port})
	if !tcp6TableListensOn(rows, 18970) {
		t.Fatal("IPv6 listener on the gateway port was missed")
	}
	if tcp6TableListensOn(rows, 18971) {
		t.Fatal("IPv6 listener matched another port")
	}
}

// A dual-stack listener on [::] keeps the gateway from binding 127.0.0.1, so
// the IPv6 table counts for a stopped service's IPv4 gateway address.
func TestManagedGatewayPortListeningSeesIPv6Listener(t *testing.T) {
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	listening, known := managedGatewayPortListening(net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if !known || !listening {
		t.Fatalf("IPv6 listener on port %d: listening=%t known=%t", port, listening, known)
	}
}

// A running service with no IPv4 listener has not bound its port yet, even
// when another process listens on the port over IPv6 only: the hook dials
// tcp4, so that is a peer failure the restart loop may retry, never an
// outage an open fail mode lets through.
func TestRunningManagedGatewayServiceNeedsAnIPv4Listener(t *testing.T) {
	managedTransportTestMu.Lock()
	defer managedTransportTestMu.Unlock()

	listener := listenManagedTransportTest(t)
	defer listener.Close()
	bytesRead := acceptManagedTransportBytes(t, listener)
	addr := listener.Addr().String()
	running := func(string) (uint32, error) { return 202, nil }
	restoreManagedTransportSeams(t, running, func(net.Conn) (uint32, error) { return 202, nil })
	previousListening, previousIPv4 := managedEnterpriseListening, managedEnterpriseListeningIPv4
	t.Cleanup(func() { managedEnterpriseListening, managedEnterpriseListeningIPv4 = previousListening, previousIPv4 })
	managedEnterpriseListening = func(string) (bool, bool) { return true, true }
	managedEnterpriseListeningIPv4 = func(string) (bool, bool) { return false, true }

	client, err := managedEnterpriseHTTPClientFor(time.Second, addr, "DefenseClawGateway", true)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Post("http://"+addr+"/api/v1/hook", "application/json", strings.NewReader(`{"secret":"must-not-leak"}`))
	if err == nil || !errors.Is(err, errManagedGatewayPeerUnverified) || !errors.Is(err, errGatewayNotConnected) {
		t.Fatalf("err = %v, want a peer failure for a service without an IPv4 listener", err)
	}
	if errors.Is(err, errManagedGatewayNotRunning) {
		t.Fatalf("a running service without an IPv4 listener was reported as stopped: %v", err)
	}
	// The call is never sent; Secure Client hooks never fail closed, so the
	// peer failure lets it run, and a standalone hook blocks it.
	open := Options{ManagedEnterprise: true, SecureClient: true, FailMode: "open"}
	if got := managedPeerFailMode(open, "closed", err); got != "open" {
		t.Fatalf("Secure Client fail mode decided %q for a running service without an IPv4 listener, want open: %v", got, err)
	}
	standalone := Options{ManagedEnterprise: true, ManagedStandalone: true, FailMode: "open"}
	if got := managedPeerFailMode(standalone, "open", err); got != "closed" {
		t.Fatalf("standalone open fail mode decided %q for a running service without an IPv4 listener, want closed: %v", got, err)
	}
	_ = listener.Close()
	if got := <-bytesRead; len(got) != 0 {
		t.Fatalf("the listener received %d request bytes: %q", len(got), got)
	}
}

// A stopped gateway service is an outage only when nothing listens on its
// port: another process on the port is an integrity failure that no fail
// mode lets through. A listen table that cannot be read identifies no owner
// (errManagedGatewayPeerUnconfirmed): a Secure Client hook follows its fail
// mode, the standalone profile stays closed.
func TestStoppedManagedGatewayServiceWithAPortListenerIsNotAnOutage(t *testing.T) {
	managedTransportTestMu.Lock()
	defer managedTransportTestMu.Unlock()
	fastManagedPeerRetries(t)

	listener := listenManagedTransportTest(t)
	defer listener.Close()
	bytesRead := acceptManagedTransportBytes(t, listener)
	addr := listener.Addr().String()
	stopped := func(string) (uint32, error) {
		return 0, fmt.Errorf("%w (state=1 pid=0)", errManagedGatewayNotRunning)
	}
	restoreManagedTransportSeams(t, stopped, func(net.Conn) (uint32, error) { return 202, nil })
	previousListening, previousIPv4 := managedEnterpriseListening, managedEnterpriseListeningIPv4
	t.Cleanup(func() { managedEnterpriseListening, managedEnterpriseListeningIPv4 = previousListening, previousIPv4 })
	standalone := Options{ManagedEnterprise: true, ManagedStandalone: true, FailMode: "open"}
	secureClient := Options{ManagedEnterprise: true, SecureClient: true, FailMode: "open"}

	for _, tc := range []struct {
		name  string
		ipv4  bool
		any   bool
		known bool
		// Whether each profile sees an outage (otherwise a held port, or a
		// listen table it cannot read).
		standaloneOutage, secureClientOutage bool
	}{
		{name: "another process holds the port over IPv4", ipv4: true, any: true, known: true},
		// Only Secure Client reads the IPv6 table; the standalone profile
		// keeps the IPv4 check it had.
		{name: "another process holds the port over IPv6 only", any: true, known: true, standaloneOutage: true},
		{name: "listen table unreadable", known: false},
		{name: "nothing listens", known: true, standaloneOutage: true, secureClientOutage: true},
	} {
		for _, profile := range []struct {
			name         string
			client       func() (*http.Client, error)
			opts         Options
			outage       bool
			secureClient bool
		}{
			{"standalone", func() (*http.Client, error) {
				return managedEnterpriseHTTPClientFor(time.Second, addr, "DefenseClawGateway", false)
			}, standalone, tc.standaloneOutage, false},
			{"secure client", func() (*http.Client, error) {
				return managedEnterpriseHTTPClientFor(time.Second, addr, "DefenseClawGateway", true)
			}, secureClient, tc.secureClientOutage, true},
			// The Secure Client plugin hook states no profile; it gets both
			// checks.
			{"plugin hook", func() (*http.Client, error) {
				return NewManagedEnterpriseGatewayHTTPClient(time.Second, addr, "DefenseClawGateway")
			}, secureClient, tc.secureClientOutage, true},
		} {
			t.Run(tc.name+"/"+profile.name, func(t *testing.T) {
				managedEnterpriseListening = func(string) (bool, bool) { return tc.any, tc.known }
				managedEnterpriseListeningIPv4 = func(string) (bool, bool) { return tc.ipv4, tc.known }
				client, err := profile.client()
				if err != nil {
					t.Fatal(err)
				}
				_, err = client.Post("http://"+addr+"/api/v1/hook", "application/json", strings.NewReader(`{"secret":"must-not-leak"}`))
				if err == nil || !errors.Is(err, errManagedGatewayPeerUnverified) {
					t.Fatalf("err = %v, want a peer failure", err)
				}
				if got := errors.Is(err, errManagedGatewayNotRunning); got != profile.outage {
					t.Fatalf("not running = %v, want %v (err %v)", got, profile.outage, err)
				}
				wantHeld := tc.known && !profile.outage
				if got := errors.Is(err, errManagedGatewayPortHeld); got != wantHeld {
					t.Fatalf("port held = %v, want %v (err %v)", got, wantHeld, err)
				}
				if got := errors.Is(err, errManagedGatewayPeerUnconfirmed); got != !tc.known {
					t.Fatalf("unconfirmed = %v, want %v (err %v)", got, !tc.known, err)
				}
				// Secure Client hooks never fail closed; the call is
				// still never sent to the foreign listener.
				want := "closed"
				if profile.outage || profile.secureClient {
					want = "open"
				}
				if got := managedPeerFailMode(profile.opts, "open", err); got != want {
					t.Fatalf("open fail mode decided %q, want %q (err %v)", got, want, err)
				}
				if profile.name == "standalone" {
					if got := ManagedOutageFailsOpen(profile.opts, err); got != profile.outage {
						t.Fatalf("ManagedOutageFailsOpen = %v, want %v (err %v)", got, profile.outage, err)
					}
				}
			})
		}
	}
	_ = listener.Close()
	if got := <-bytesRead; len(got) != 0 {
		t.Fatalf("the listener received %d request bytes: %q", len(got), got)
	}
}

// GAP-2442: an administrator command right after secret set restarted the
// gateway found the service running with no listener yet and failed at once.
// The awaiting client looks again until the listener is there, sends the
// request once, and still fails after its budget; the hook client keeps
// failing at once.
func TestManagedEnterpriseClientAwaitingStartWaitsForTheListener(t *testing.T) {
	managedTransportTestMu.Lock()
	defer managedTransportTestMu.Unlock()

	listener := listenManagedTransportTest(t)
	defer listener.Close()
	requests := make(chan string, 4)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			buffer := make([]byte, 4096)
			n, _ := conn.Read(buffer)
			requests <- string(buffer[:n])
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
			_ = conn.Close()
		}
	}()
	restoreManagedTransportSeams(t,
		func(string) (uint32, error) { return 404, nil },
		func(net.Conn) (uint32, error) { return 404, nil },
	)
	oldListening, oldPoll := managedEnterpriseListeningIPv4, managedGatewayStartPoll
	t.Cleanup(func() {
		managedTransportTestMu.Lock()
		defer managedTransportTestMu.Unlock()
		managedEnterpriseListeningIPv4, managedGatewayStartPoll = oldListening, oldPoll
	})
	managedGatewayStartPoll = 20 * time.Millisecond
	looks := 0
	listenAfter := 4
	managedEnterpriseListeningIPv4 = func(string) (bool, bool) {
		looks++
		return looks > listenAfter, true
	}
	post := func(client *http.Client) error {
		response, err := client.Post("http://"+listener.Addr().String()+"/v1/skill/scan", "application/json", strings.NewReader(`{"target":"x"}`))
		if err == nil {
			_ = response.Body.Close()
		}
		return err
	}

	hook, err := managedEnterpriseHTTPClient(time.Second, listener.Addr().String(), "DefenseClawGateway")
	if err != nil {
		t.Fatal(err)
	}
	if err := post(hook); !errors.Is(err, errGatewayNotConnected) || looks != 1 {
		t.Fatalf("hook client: %v after %d looks, want one look and errGatewayNotConnected", err, looks)
	}

	looks = 0
	cli, err := NewManagedEnterpriseGatewayHTTPClientAwaitingStart(5*time.Second, listener.Addr().String(), "DefenseClawGateway", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := post(cli); err != nil {
		t.Fatalf("awaiting client: %v after %d looks, want the request answered once the listener is up", err, looks)
	}
	if looks != listenAfter+1 {
		t.Fatalf("awaiting client looked %d times, want %d", looks, listenAfter+1)
	}
	select {
	case got := <-requests:
		if !strings.Contains(got, "POST /v1/skill/scan") {
			t.Fatalf("request %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the gateway got no request")
	}
	select {
	case got := <-requests:
		t.Fatalf("the request was sent twice: %q", got)
	default:
	}

	looks, listenAfter = 0, 1<<30
	short, err := NewManagedEnterpriseGatewayHTTPClientAwaitingStart(5*time.Second, listener.Addr().String(), "DefenseClawGateway", 150*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if err := post(short); !errors.Is(err, errGatewayNotConnected) {
		t.Fatalf("awaiting client past its budget: %v, want errGatewayNotConnected", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second || looks < 2 {
		t.Fatalf("awaiting client past its budget took %v and %d looks", elapsed, looks)
	}
}

// A service security descriptor that denies the user a status query is
// permission drift: a Secure Client hook lets the call run instead of failing closed,
// reports its own reason, and never dials the port.
func TestManagedEnterpriseTransportUnreadableServiceFollowsFailMode(t *testing.T) {
	managedTransportTestMu.Lock()
	defer managedTransportTestMu.Unlock()
	restoreManagedTransportSeams(t,
		func(string) (uint32, error) { return 0, windows.ERROR_ACCESS_DENIED },
		func(net.Conn) (uint32, error) { return 0, errors.New("must not resolve a connection") },
	)
	client, err := managedEnterpriseHTTPClient(time.Second, "127.0.0.1:18970", "DefenseClawGateway")
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Post("http://127.0.0.1:18970/api/v1/hook", "application/json", strings.NewReader(`{}`))
	if !errors.Is(err, errManagedGatewayPeerUnverified) || !errors.Is(err, errManagedGatewayServiceUnreadable) {
		t.Fatalf("unreadable service error = %v", err)
	}
	secureClient := Options{ManagedEnterprise: true, SecureClient: true}
	if got := managedPeerFailureReason(secureClient, err); got != managedGatewayServiceUnreadableReason {
		t.Fatalf("reason = %q", got)
	}
	if managedPeerFailMode(secureClient, "open", err) != "open" || managedPeerFailMode(secureClient, "closed", err) != "open" {
		t.Fatal("an unreadable service failed a Secure Client hook closed")
	}
	// A standalone hook's outage is only a proven stopped service.
	standalone := Options{ManagedEnterprise: true, ManagedStandalone: true}
	if got := managedPeerFailMode(standalone, "open", err); got != "closed" {
		t.Fatalf("standalone unreadable service fail mode = %q, want closed", got)
	}
}
