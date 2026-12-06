// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package attach

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The detach key reaches the launcher through the keyboard reader in the
// kitty form too: a full cluster's wait, then the agent's screen, then
// Ctrl-] as CSI 93;5u detaches.
func TestKittyCtrlBracketDetaches(t *testing.T) {
	r := newRig(t, nil)
	r.admin.setAnswer(failFirst(1, http.StatusServiceUnavailable, nil))
	run := r.start(r.options())
	waitFor(t, "screen", func() bool { return strings.Contains(r.out.String(), "screen:1") })
	r.typ("\x1b[93;5u")
	got := r.wait(run)
	if got.err != nil || !got.res.Detached {
		t.Fatalf("%+v %v", got.res, got.err)
	}
}

// After a reconnect in ask mode the person's next key decides: Enter sends
// the kept keys, Esc drops them. With all keys reported (kitty flag 8) they
// are CSI 13u and CSI 27u.
func TestOfferAnswerReadsKittyEnterAndEsc(t *testing.T) {
	for _, tc := range []struct {
		key  string
		sent bool
		next string
	}{
		{"\r", true, ""}, {"\x1b[13u", true, ""}, {"\x1b", false, ""}, {"\x1b[27u", false, ""},
		{"\x1b[13;2u", false, "\x1b[13;2u"}, {"x", false, "x"},
	} {
		h := &inputHub{ch: make(chan []byte, 1), eof: make(chan struct{})}
		var decided *bool
		r := &inReader{h: h, stop: make(chan struct{}), offer: []byte("kept"), decided: func(s bool) { decided = &s }}
		h.ch <- []byte(tc.key)
		if err := r.answerOffer(); err != nil {
			t.Fatal(err)
		}
		if decided == nil || *decided != tc.sent {
			t.Fatalf("%q: decided %v, want sent=%v", tc.key, decided, tc.sent)
		}
		if tc.sent && string(r.replay) != "kept" {
			t.Fatalf("%q: replay %q", tc.key, r.replay)
		}
		if string(r.pending) != tc.next {
			t.Fatalf("%q: pending %q, want %q", tc.key, r.pending, tc.next)
		}
	}
}

// Ctrl-C at a wait for room ended the run with "context canceled" written
// over the counter line ("Error: context canceledting for room ... 48s").
// The line ends first and the answer says the wait stopped.
func TestStoppedWaitEndsTheLineAndSaysSo(t *testing.T) {
	var out syncBuf
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o := Options{Target: testTarget, Err: &out, MaxWait: time.Minute, Now: newFakeClock().now,
		Backoff: Backoff{Initial: time.Second, Jitter: -1}.withDefaults(),
		Sleep: func(ctx context.Context, _ time.Duration) error {
			cancel() // the person's Ctrl-C during the sleep
			return ctx.Err()
		}}
	l := &link{o: o, errTTY: true}
	err := l.newParker().wait(ctx, &RouteError{Kind: ErrClusterFull})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error %v, want one that unwraps to context.Canceled", err)
	}
	want := "stopped waiting; nothing changed. Come back with: defenseclaw substrate connect " + testTarget.Name
	if err.Error() != want {
		t.Fatalf("error %q, want %q", err, want)
	}
	if s := out.String(); !strings.HasSuffix(s, fullMsg+"\r\n") {
		t.Fatalf("status output %q: the waiting line must end before the error", s)
	}
}

func TestOutageReaderHonorsKittyCtrlCAndFirstStopKey(t *testing.T) {
	for _, tc := range []struct {
		keys string
		want error
	}{
		{"\x1b[99;5u", errOutageStop},
		{"\x1b[99;5u\x1d", errOutageStop},
		{"\x1d\x1b[99;5u", errOutageDetach},
	} {
		a := &attacher{
			link: &link{o: Options{Now: time.Now, Err: io.Discard}},
			term: &terminal{},
			hub:  &inputHub{ch: make(chan []byte, 1), eof: make(chan struct{})},
		}
		waitCtx, cancel := context.WithTimeout(t.Context(), time.Second)
		ctx, stop, _ := a.drainInput(waitCtx)
		a.hub.ch <- []byte(tc.keys)
		<-ctx.Done()
		stop()
		cancel()
		if got := context.Cause(ctx); got != tc.want {
			t.Errorf("%q: %v, want %v", tc.keys, got, tc.want)
		}
	}
}

func TestHealthFailureEndsPendingWaitLine(t *testing.T) {
	var out syncBuf
	healthErr := errors.New("agent stopped")
	l := &link{o: Options{
		Err:    &out,
		Health: func(context.Context) error { return healthErr },
	}, errTTY: true}
	l.say(fullMsg, false)
	if err := l.newParker().wait(t.Context(), &RouteError{Kind: ErrClusterFull}); !errors.Is(err, healthErr) {
		t.Fatalf("health error = %v", err)
	}
	if want := "\r\x1b[2K" + fullMsg + "\r\n"; out.String() != want {
		t.Errorf("status line = %q, want %q", out.String(), want)
	}
}
