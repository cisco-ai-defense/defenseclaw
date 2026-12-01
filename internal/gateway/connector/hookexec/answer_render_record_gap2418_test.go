// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// rel-1-0-10 GAP-2418: a managed call the gateway answers in time writes no
// durable decision record. The watchdog renders its fallback answers ahead
// of the deadline (renderNoAnswer, and the incomplete-response answer once
// the gateway's 2xx status is in); those renders wrote a Warning event each,
// four per allowed call on managed Windows, all reading decision=block.
func TestGAP2418AnsweredManagedCallWritesNoDurableRecord(t *testing.T) {
	shortAnswerBudget(t, time.Minute)
	records := captureManagedHookDecisions(t)
	for _, body := range []string{`{"action":"allow"}`, `{"action":"block","reason":"policy rule"}`} {
		*records = nil
		answer := &firstWriteRecorder{}
		exited := make(chan int, 1)
		var watchdog *AnswerWatchdog
		result := run(t, "claudecode", &stubRT{status: http.StatusOK, body: body}, func(opts *Options) {
			managedCodex(opts)
			started := time.Now()
			watchdog = ArmAnswerWatchdog(Options{
				Connector: "claudecode", ManagedEnterprise: true, StartedAt: started,
				Stdout: answer, Stderr: answer, Exit: func(code int) { exited <- code },
			}, []byte(preToolUsePayload))
			if watchdog == nil {
				t.Fatal("no watchdog for a managed PreToolUse call")
			}
			opts.StartedAt = started
			opts.Stdin = strings.NewReader(preToolUsePayload)
			opts.AnswerWatchdog = watchdog
		})
		select {
		case code := <-exited:
			t.Fatalf("%s: the watchdog ended the process (%d) after the call was answered", body, code)
		default:
		}
		if strings.Contains(body, "block") != (result.code == blockExit) {
			t.Fatalf("%s: code %d does not carry the gateway's decision", body, result.code)
		}
		if len(*records) != 0 {
			t.Fatalf("%s: an answered call wrote durable records %+v, want none", body, *records)
		}
	}
}

// The render-only copy keeps the record for the answer the watchdog really
// gives: its logFailure writes exactly one.
func TestGAP2418WatchdogAnswerStillWritesOneRecord(t *testing.T) {
	records := captureManagedHookDecisions(t)
	opts := withDefaults(Options{Connector: "claudecode", Event: "PreToolUse", ManagedEnterprise: true, FailMode: "closed"})
	sp, ok := specFor("claudecode")
	if !ok {
		t.Fatal("no claudecode spec")
	}
	answer := renderNoAnswer(opts, sp, "closed")
	if len(*records) != 0 {
		t.Fatalf("rendering the fallback wrote %+v, want nothing", *records)
	}
	if answer.logFailure == nil {
		t.Fatal("the rendered answer has no logFailure")
	}
	answer.logFailure()
	if len(*records) != 1 {
		t.Fatalf("the watchdog's answer wrote %+v, want one record", *records)
	}
	requireOneManagedRecord(t, *records, (*records)[0].marker, `decision="block"`)
}
