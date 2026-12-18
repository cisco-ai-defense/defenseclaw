// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
)

// hookFailureCorrelation is the session and call a hook-failure line names.
// toolID is the call id when it came from the payload's tool call field
// (Claude Code and Codex tool_use_id, tool_call_id, OpenCode callID): the
// gateway records a call the hook blocked itself under that tool id, beside
// the gateway's own decision row for the call (GAP-0271).
func hookFailureCorrelation(payload []byte) (sessionID, callID, toolID string) {
	var fields struct {
		SessionID     string `json:"session_id"`
		SessionCamel  string `json:"sessionID"`
		SessionTitle  string `json:"sessionId"`
		ThreadID      string `json:"thread_id"`
		SourceEventID string `json:"source_event_id"`
		ToolCallID    string `json:"tool_call_id"`
		ToolUseID     string `json:"tool_use_id"`
		CallCamel     string `json:"callID"`
		CallID        string `json:"call_id"`
	}
	if len(payload) > 0 && json.Unmarshal(payload, &fields) == nil {
		for _, value := range []string{fields.SessionID, fields.SessionCamel, fields.SessionTitle, fields.ThreadID} {
			if sessionID = strings.TrimSpace(value); sessionID != "" {
				break
			}
		}
		if callID = strings.TrimSpace(fields.SourceEventID); callID == "" {
			for _, value := range []string{fields.ToolCallID, fields.ToolUseID, fields.CallCamel} {
				if callID = strings.TrimSpace(value); callID != "" {
					toolID = callID
					break
				}
			}
		}
		if callID == "" {
			callID = strings.TrimSpace(fields.CallID)
		}
	}
	if len(sessionID) > 256 {
		sessionID = sessionID[:256]
	}
	if len(callID) > 256 {
		callID = callID[:256]
	}
	if toolID != "" {
		toolID = callID
	}
	if callID == "" {
		var id [16]byte
		if _, err := rand.Read(id[:]); err == nil {
			callID = hex.EncodeToString(id[:])
		}
	}
	return sessionID, callID, toolID
}

// firstOutageWarning reserves one user-visible warning per agent session.
// The marker is advisory only: failure to create it leaves the warning on,
// and neither its presence nor its contents can affect the hook verdict.
func firstOutageWarning(opts Options) bool {
	sessionID, _, _ := hookFailureCorrelation(opts.failurePayload)
	if sessionID == "" || opts.HookDir == "" {
		return true
	}
	dir := filepath.Join(opts.HookDir, ".outage-warnings")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return true
	}
	hash := sha256.Sum256([]byte(sessionID))
	path := filepath.Join(dir, hex.EncodeToString(hash[:]))
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return false
	}
	if err != nil {
		return true
	}
	_ = f.Close()
	// A rare new session pays for pruning; repeated calls never scan. The
	// marker is advisory and pruning never changes a verdict.
	if hash[0] == 0 {
		pruneOutageWarningMarkers(dir, time.Now().Add(-7*24*time.Hour))
	}
	return true
}

func pruneOutageWarningMarkers(dir string, before time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		info, err := entry.Info()
		if err == nil && info.ModTime().Before(before) {
			_ = os.Remove(filepath.Join(dir, entry.Name()))
		}
	}
}

// utf8BOM is the UTF-8 byte order mark. A Windows PowerShell (.NET
// Framework) host whose console input code page is UTF-8 (65001) writes it
// ahead of everything it sends to a redirected child stdin:
// Process.StandardInput encodes with Console.InputEncoding, whose UTF-8 form
// has a preamble. cursor-agent 2026.10.22 sets that code page for its hooks,
// so the Windows Cursor adapter handed the hook "\xEF\xBB\xBF{...}" and the
// gateway refused every call as invalid JSON (GAP-2449). JSON text never
// starts with one, and RFC 8259 section 8.1 lets a parser ignore it.
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// TrimUTF8BOM returns payload without one leading UTF-8 byte order mark: the
// hook payload any connector's wrapper delivers, before it is parsed or
// forwarded.
func TrimUTF8BOM(payload []byte) []byte {
	return bytes.TrimPrefix(payload, utf8BOM)
}

// readCapped reads up to max bytes from r. It returns overflow=true (and the
// first max bytes, which no caller hands on as the payload) when the input
// exceeds max, mirroring
// defenseclaw_read_stdin_capped: refuse, don't truncate. A 1-byte probe past
// the cap detects the overflow without buffering an unbounded body.
func readCapped(r io.Reader, max int64) (payload []byte, overflow bool, err error) {
	if r == nil {
		return nil, false, nil
	}
	limited := io.LimitReader(r, max+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, false, err
	}
	data = TrimUTF8BOM(data)
	if int64(len(data)) > max {
		// The prefix the cap kept: callers read only its leading fields.
		return data[:max], true, nil
	}
	return data, false, nil
}

// validTraceparent mirrors defenseclaw_validate_traceparent: a 55-char W3C
// traceparent (version-traceid-parentid-flags) with dashes at the fixed
// positions, strictly hex elsewhere, and non-zero trace-id / parent-id.
func validTraceparent(v string) bool {
	if len(v) != 55 {
		return false
	}
	if v[2] != '-' || v[35] != '-' || v[52] != '-' {
		return false
	}
	for i := 0; i < len(v); i++ {
		if i == 2 || i == 35 || i == 52 {
			continue
		}
		if !isHex(v[i]) {
			return false
		}
	}
	if v[3:35] == "00000000000000000000000000000000" {
		return false
	}
	if v[36:52] == "0000000000000000" {
		return false
	}
	return true
}

// validTracestate mirrors defenseclaw_validate_tracestate: <=512 bytes and
// only the W3C tracestate ABNF characters (no log-injectable bytes).
func validTracestate(v string) bool {
	if len(v) > 512 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if !isTracestateChar(v[i]) {
			return false
		}
	}
	return true
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func isTracestateChar(c byte) bool {
	switch {
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		return true
	case c == '=' || c == ',' || c == '@' || c == '_' || c == '/' || c == '.' || c == '-':
		return true
	case c == ' ' || c == '\t':
		return true
	default:
		return false
	}
}

// managedOpenCodeBackgroundEvent names callbacks that can report runtime
// health but cannot admit a tool. Their failures are diagnostics even when
// the native hook's unused answer happens to be allow- or block-shaped.
func managedOpenCodeBackgroundEvent(opts Options, sp spec) bool {
	if sp.connector != "opencode" || !managedNativeDecision(opts) || secureClientHook(opts) {
		return false
	}
	if NeutralLifecycleEvent(sp.connector, opts.Event) {
		return true
	}
	switch strings.TrimSpace(opts.Event) {
	case "defenseclaw.plugin.loaded", "tool.execute.after":
		return true
	}
	return false
}

// logHookFailure appends one JSON line to Home/logs/hook-failures.jsonl,
// when Home exists, mirroring defenseclaw_log_hook_failure. Best-effort: any
// error is ignored so a read-only home or full disk never changes the hook's
// decision. blocked is the delivery outcome the caller applies; a connector
// without a fail-closed contract records what the call got instead
// (loggedFailMode), so the fail-open report finds the calls that ran. Managed
// OpenCode callbacks that cannot admit a tool are diagnostics. A managed
// hook may have no Home at all, so it also leaves a durable platform record
// of the decision (recordManagedHookDecision).
func logHookFailure(opts Options, sp spec, reason, category, failMode string, blocked bool) {
	logHookFailureOf(opts, sp, reason, category, failMode, blocked, false)
}

// logUnreachableFailure is logHookFailure for failUnreachable, whose answer
// for reason the watchdog can render: a managed call's answer then names the
// reason its row names (claimFailureLog, rel-1-0-6 GAP-0294).
func logUnreachableFailure(opts Options, sp spec, reason, failMode string, blocked bool) {
	logHookFailureOf(opts, sp, reason, "transport", failMode, blocked, true)
}

func logHookFailureOf(opts Options, sp spec, reason, category, failMode string, blocked, unreachableAnswer bool) {
	if sp.failOpenOnly {
		blocked = loggedFailMode(opts, sp, failMode) == "closed"
	}
	if w := opts.answerWatch; w != nil {
		// Before anything below can block: a closed failure keeps the
		// watchdog's answer closed (claimFailureLog).
		frame := localFailureFallbackFrame(opts, sp, reason, category, failMode, blocked)
		done, claimed := w.claimFailureLog(opts, sp, blocked, reason, failMode, unreachableAnswer, frame)
		if !claimed {
			return
		}
		defer close(done)
	}
	if blocked && (opts.emergencyLatchSeen || emergencyLatchActive(opts)) {
		reason = "EMERGENCY_STOP"
		category = "emergency_stop"
	}
	if opts.ManagedEnterprise && !opts.renderOnly {
		recordManagedHookDecision(opts, sp, reason, category, loggedFailMode(opts, sp, failMode), blocked)
	}
	outcome := "fail_closed"
	if managedOpenCodeBackgroundEvent(opts, sp) {
		outcome = "diagnostic"
	} else if !blocked {
		outcome = "fail_open"
		// Quote diagnostics so an unexpected transport error cannot forge lines.
		// Never include request/response bodies or authentication credentials.
		// A Secure Client fail-open is in the durable record only; it would
		// print on every call while the account is not enrolled yet.
		if !opts.perUserOutage {
			writeFailureDiagnostic(opts, false, "defenseclaw: WARNING hook fail-open; inspection bypassed (connector=%s hook=%s category=%s): %q\n", sp.connector, sp.hookName, category, reason)
		}
	}
	home := opts.Home
	if opts.ManagedEnterprise {
		// A managed row goes only to the invoking user's diagnostic
		// directory, never to the administrator-owned enforcement home: an
		// account the lookup does not resolve writes no row.
		home = ""
		if opts.FailureLogHome != nil {
			home = opts.FailureLogHome()
		}
	}
	if home == "" {
		return
	}
	eventID := managedLocalDenyEventID(opts, outcome)
	logDir := filepath.Join(home, "logs")
	failMode = loggedFailMode(opts, sp, failMode)
	sessionID, callID, toolID := hookFailureCorrelation(opts.failurePayload)
	entry := hookFailureEntry{
		TS:        opts.Now().UTC().Format("2006-01-02T15:04:05Z"),
		Connector: sp.connector,
		Hook:      sp.hookName,
		Event:     strings.TrimSpace(opts.Event),
		SessionID: sessionID,
		CallID:    callID,
		ToolID:    toolID,
		Reason:    reason,
		Category:  category,
		FailMode:  failMode,
		Outcome:   outcome,
		EventID:   eventID,
	}
	if category == "emergency_stop" {
		entry.EmergencyStopEpoch = opts.emergencyLatchEpoch
		entry.Layer = "hook_outage"
	}
	if reason == perUserGatewayNoAnswerReason && perUserRestartWindowCall(opts, sp) {
		entry.RestartProof = opts.failureLog.getRestartReason()
		if entry.RestartProof == "" {
			entry.RestartProof = "no_verified_connection"
		}
		slog.Debug("per-user hook restart proof", "reason", entry.RestartProof)
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	line = append(line, '\n')
	markerEntry := entry
	if len(markerEntry.Reason) > 1024 {
		markerEntry.Reason = strings.ToValidUTF8(markerEntry.Reason[:1024], "")
	}
	if len(markerEntry.Event) > 128 {
		markerEntry.Event = strings.ToValidUTF8(markerEntry.Event[:128], "")
	}
	markerLine, err := json.Marshal(markerEntry)
	if err != nil {
		return
	}
	frame := append(append([]byte("DCID"), markerLine...), '\n')
	opts.failureLog.setFallbackFrame(frame)
	if opts.failureLog.fallbackRecorded() {
		return
	}
	appendMarker := func() bool {
		marker := opts.failureLog.takeMarker(home)
		if marker == nil {
			if !hookFailureLogFolderReady(opts, home, logDir, eventID) {
				return false
			}
			var openErr error
			marker, openErr = opts.failureLog.opener()(filepath.Join(logDir, "hook-failures.dropped"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
			if openErr != nil {
				return false
			}
		}
		defer marker.Close()
		n, writeErr := marker.Write(frame)
		return writeErr == nil && n == len(frame)
	}
	// The prepared descriptor avoids a second open on the deadline path.
	f := opts.failureLog.take(home)
	if f == nil {
		if !hookFailureLogFolderReady(opts, home, logDir, eventID) {
			return
		}
		var openErr error
		f, openErr = opts.failureLog.opener()(filepath.Join(logDir, "hook-failures.jsonl"),
			os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if openErr != nil {
			if blocked && !opts.ManagedEnterprise && !opts.SecureClient && appendMarker() {
				return
			}
			if !quietManagedFailureStderr(opts) { // a Secure Client hook writes nothing to stderr
				fmt.Fprintln(os.Stderr, "defenseclaw: local failure record could not be opened"+noSpaceDetail(openErr, logDir))
			}
			noteUnrecordedLocalDeny(opts, eventID, "the account's hook-failure log cannot be opened")
			return
		}
	}
	defer f.Close()
	if opts.failureLog.fallbackRecorded() {
		return
	}
	n, err := f.Write(line)
	if (err != nil || n != len(line)) && blocked && !opts.ManagedEnterprise && !opts.SecureClient && appendMarker() {
		return
	}
	if err != nil || n != len(line) {
		if !quietManagedFailureStderr(opts) { // a Secure Client hook writes nothing to stderr
			fmt.Fprintln(os.Stderr, "defenseclaw: local failure record could not be appended"+noSpaceDetail(err, logDir))
		}
		noteUnrecordedLocalDeny(opts, eventID, "the account's hook-failure log cannot be written")
		return
	}
	if entry.EventID != "" && opts.Stderr != nil && !quietManagedFailureStderr(opts) {
		// The answer names the record, so the refusal can be looked up
		// although the gateway that writes the audit log did not see it
		// (mgmt-p1 GAP-0134). A Secure Client hook writes nothing to the
		// agent's stderr; its row keeps the event id.
		fmt.Fprintf(opts.Stderr, "defenseclaw: event_id=%s: this refusal is recorded in %s\n",
			entry.EventID, filepath.Join(logDir, "hook-failures.jsonl"))
	}
}

// noSpaceDetail is the end of the line that says a failure record could not
// be written when the disk had no room for it: the folder and the step, where
// the line said only that the record could not be appended
// (rel-1-0-10:GAP-1222). Any other error adds nothing.
func noSpaceDetail(err error, folder string) string {
	if !noSpaceError(err) {
		return ""
	}
	return ": the disk that holds " + folder + " is full; free space on it, then try again"
}

// noSpaceError reports a write the disk had no room for: ENOSPC in the
// chain, or the Linux, macOS (ENOSPC, EDQUOT) or Windows (ERROR_DISK_FULL)
// message, as audit.IsStoreFullError reads them; the hook does not link the
// audit store.
func noSpaceError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ENOSPC) {
		return true
	}
	text := strings.ToLower(err.Error())
	for _, full := range []string{"no space left on device", "disk quota exceeded", "not enough space on the disk"} {
		if strings.Contains(text, full) {
			return true
		}
	}
	return false
}

// hookFailureLogFolderReady makes the logs folder of home for a failure line
// written without the prepared log, and reports false (with the note of a
// managed refusal) when there is no place for the line.
func hookFailureLogFolderReady(opts Options, home, logDir, eventID string) bool {
	// Never create the DefenseClaw folder for a log line: a managed hook whose
	// protected folder was missing recreated it here, user-owned with the
	// profile's inherited access control, and the next event's hook found a
	// folder and no longer said it was missing (GAP-0154, rel-1-0-4
	// GAP-0593). A managed account with no such folder writes no row; its
	// refusal still gets an event id, which the answer names with the reason
	// no row holds it (noteUnrecordedLocalDeny). Mkdir creates only logs, so
	// a purge that removes the folder while the call runs is not undone
	// either (GAP-0654).
	if info, err := os.Stat(home); err != nil || !info.IsDir() {
		noteUnrecordedLocalDeny(opts, eventID, "this account has no DefenseClaw folder")
		return false
	}
	if err := os.Mkdir(logDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		noteUnrecordedLocalDeny(opts, eventID, "the account's log folder cannot be created")
		return false
	}
	return true
}

// hookFailureEntry is one line of hook-failures.jsonl.
type hookFailureEntry struct {
	TS        string `json:"ts"`
	Connector string `json:"connector"`
	Hook      string `json:"hook"`
	// Event names the hook event, so a neutral stop event's allow
	// reads apart from a tool call's fail-open (GAP-0527).
	Event     string `json:"event,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	CallID    string `json:"call_id,omitempty"`
	// ToolID is CallID when it is the agent's tool call id.
	ToolID   string `json:"tool_id,omitempty"`
	Reason   string `json:"reason"`
	Category string `json:"category"`
	FailMode string `json:"fail_mode"`
	Outcome  string `json:"outcome"`
	// RestartProof names why the per-user restart-window proof did not
	// replace a no-answer refusal with the account's outage answer.
	RestartProof string `json:"restart_proof,omitempty"`
	// EventID names a managed call the hook blocked itself (the
	// gateway, which writes the audit log, did not decide it); the
	// hook's answer names the same id (managedLocalDenyEventID).
	EventID string `json:"event_id,omitempty"`
	// EmergencyStopEpoch and Layer are stamped when the local Emergency Stop
	// outage latch forced this OSS hook fail-closed while the gateway was down.
	EmergencyStopEpoch uint64 `json:"emergency_stop_epoch,omitempty"`
	Layer              string `json:"layer,omitempty"`
}

// noteUnrecordedLocalDeny names the event id of a managed refusal that no
// hook-failures row holds: the account has no DefenseClaw folder (the hook
// never creates one, and as the invoking user it has no machine-owned place
// to write), so the id is the one thing the user can quote and the answer
// says plainly that no local record exists (rel-1-0-6 GAP-0297, mgmt-p1
// GAP-0134). The line keeps the "defenseclaw: event_id=" prefix of the
// recorded form.
func noteUnrecordedLocalDeny(opts Options, eventID, why string) {
	if eventID == "" || opts.Stderr == nil {
		return
	}
	fmt.Fprintf(opts.Stderr, "defenseclaw: event_id=%s: this refusal is not recorded on this computer (%s); quote the id to your administrator\n", eventID, why)
}

// managedLocalDenyEventID is a new event id for a managed call the hook
// blocked itself (outcome fail_closed): the gateway is down, restarting or
// gave no answer, so no audit event id came back and no audit row holds the
// call. "" for any other row. A UUIDv7, the gateway's own event id form.
func managedLocalDenyEventID(opts Options, outcome string) string {
	if !opts.ManagedEnterprise || outcome != "fail_closed" {
		return ""
	}
	id, err := uuid.NewV7()
	if err != nil {
		return ""
	}
	return id.String()
}
