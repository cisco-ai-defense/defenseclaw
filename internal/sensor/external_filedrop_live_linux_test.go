// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package sensor

import (
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sensor/acquire"
)

const externalSmokeAddress = "192.0.2.17"

// Run as root in a disposable Linux network namespace with only loopback up
// and 192.0.2.17/32 additionally assigned to it. The fixture does not resolve,
// call, or forward traffic to an external service.
func TestExternalFileDropLiveLinux(t *testing.T) {
	if os.Getenv("DC_TEST_EXTERNAL_FILE_DROP_LIVE") != "1" {
		t.Skip("requires a disposable sudo Linux network namespace")
	}
	uid, errUID := strconv.ParseUint(os.Getenv("SUDO_UID"), 10, 32)
	gid, errGID := strconv.ParseUint(os.Getenv("SUDO_GID"), 10, 32)
	if os.Geteuid() != 0 || errUID != nil || errGID != nil || uid == 0 || gid == 0 {
		t.Fatal("run via sudo from the non-root account for the fixture actors")
	}
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) != 1 || ifaces[0].Flags&net.FlagLoopback == 0 {
		t.Fatal("the test namespace must have only loopback")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	scratch, err := os.MkdirTemp("/var/tmp", "dcfd-hosted-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(scratch) })
	// The non-root actors need to traverse this test-only directory. It is
	// root-owned, with no write permission for the actors.
	if err := os.Chmod(scratch, 0o711); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	actor := filepath.Join(scratch, "codex")
	if err := os.Link(exe, actor); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(scratch, "home")
	if err := os.MkdirAll(filepath.Join(home, ".docker"), 0o700); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", externalSmokeAddress+":0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	options := Options{
		Config: config.AIRuntimeConfig{
			Enabled: true, EnableHostPlane: true, Planes: []string{"b", "c"},
			DNSCapture: true, EnableFileDropDetection: true, MinRiskToReport: 18,
		},
		HomeDirs: []string{home},
		Resolver: StaticResolver{},
	}
	transport := "direct"
	if socket := os.Getenv("DC_TEST_EXTERNAL_FILE_DROP_HELPER"); socket != "" {
		info, err := os.Lstat(socket)
		if err != nil || !filepath.IsAbs(socket) || info.Mode()&os.ModeSocket == 0 {
			t.Fatal("the test helper must use an absolute Unix socket in the disposable guest")
		}
		options.Acquirer = acquire.NewHelper(socket)
		options.ManagedHooks = true
		transport = "managed-helper"
	}
	service, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	service.startHostPlane(ctx)
	defer service.hostPlane.close()
	if err := service.dnsCap.Start(ctx, service.dnsCache); err != nil {
		t.Fatal(err)
	}
	defer service.dnsCap.Close()
	syntheticExternalDNSAnswer(t)
	if !awaitLinuxFileDrop(t, ctx, func() bool {
		_, ok := service.dnsCache.LookupFresh(externalSmokeAddress, time.Now(), externalDNSFreshness)
		return ok
	}) {
		t.Fatal("Linux passive capture did not observe the isolated DNS answer")
	}
	credential := &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
	startExternalFileDropActor(t, ctx, actor, listener.Addr().String(), credential)
	if !awaitLinuxFileDrop(t, ctx, func() bool {
		service.Poll(ctx)
		return len(service.externalChannels) == 1
	}) {
		t.Fatal("first native established socket could not be bound to a non-root agent session")
	}
	readerPID := startExternalFileDropActor(t, ctx, actor, listener.Addr().String(), credential)
	if !awaitLinuxFileDrop(t, ctx, func() bool {
		for _, finding := range service.Poll(ctx).Findings {
			if finding.PID == readerPID {
				for _, signal := range finding.Signals {
					if signal.ID == "agent_shared_channel_use_external" && signal.Weight == 18 {
						return true
					}
				}
			}
		}
		return false
	}) {
		t.Fatal("no hosted corroboration from the second native agent socket")
	}
	t.Logf("Linux passive DNS capture and two non-root established sockets produced hosted corroboration via %s inside an isolated network namespace", transport)
}

func syntheticExternalDNSAnswer(t *testing.T) {
	t.Helper()
	domain, err := dnsmessage.NewName("pastebin.com.")
	if err != nil {
		t.Fatal(err)
	}
	message := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 1, Response: true},
		Questions: []dnsmessage.Question{{Name: domain, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: domain, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 20},
			Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 17}},
		}},
	}
	packet, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if _, err := server.WriteTo(packet, receiver.LocalAddr()); err != nil {
		t.Fatal(err)
	}
}

func startExternalFileDropActor(t *testing.T, ctx context.Context, exe, address string, credential *syscall.Credential) int {
	t.Helper()
	command := exec.CommandContext(ctx, exe, "-test.run=^TestExternalFileDropLiveActor$")
	command.Env = append(os.Environ(), "DC_TEST_EXTERNAL_ACTOR_ADDRESS="+address)
	command.SysProcAttr = &syscall.SysProcAttr{Credential: credential}
	command.Stderr = os.Stderr
	stdin, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_, _ = io.Copy(io.Discard, stdout)
		_ = command.Wait()
	})
	var ready [1]byte
	if _, err := io.ReadFull(stdout, ready[:]); err != nil || ready[0] != '1' {
		t.Fatalf("the fixture agent failed to connect: %q %v", ready, err)
	}
	return command.Process.Pid
}

func TestExternalFileDropLiveActor(t *testing.T) {
	address := os.Getenv("DC_TEST_EXTERNAL_ACTOR_ADDRESS")
	if address == "" {
		t.Skip("subprocess of hosted file-drop smoke")
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil || host != externalSmokeAddress || os.Geteuid() == 0 {
		t.Fatal("invalid fixture connection")
	}
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) != 1 || ifaces[0].Flags&net.FlagLoopback == 0 {
		t.Fatal("the actor namespace must have only loopback")
	}
	conn, err := net.DialTimeout("tcp4", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = os.Stdout.Write([]byte{'1'})
	_, _ = io.Copy(io.Discard, os.Stdin)
}
