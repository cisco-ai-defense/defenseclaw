package gateway

import (
	"context"
	"errors"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// A Secure Client start check that failed open is no start verdict: it must
// not block the session's later calls. A start policy block still does, and
// so does a failed check outside Secure Client.
func TestSecureClientFailedOpenStartIsNoBlockingVerdict(t *testing.T) {
	newAPI := func(profile string) *APIServer {
		cfg := config.DefaultConfig()
		cfg.DataDir = t.TempDir()
		cfg.DeploymentMode = managed.DeploymentModeManagedEnterprise
		cfg.Enterprise.Profile = profile
		cfg.Guardrail.Mode = "action"
		return &APIServer{scannerCfg: cfg}
	}
	req := agentHookRequest{ConnectorName: "codex", HookEventName: "SessionStart"}
	sc := newAPI(managed.ProfileSecureClient).hookPanicResponse(context.Background(), "codex", req, nil, nil)
	if !sc.FailedOpen || sc.Action != "allow" {
		t.Fatalf("Secure Client start panic = %+v, want a fail-open allow", sc)
	}
	if sessionStartVerdictBlocks(sc) {
		t.Fatalf("Secure Client start panic %+v blocks the session, want no verdict", sc)
	}
	standalone := newAPI(managed.ProfileStandalone).hookPanicResponse(context.Background(), "codex", req, nil, nil)
	if standalone.FailedOpen || !sessionStartVerdictBlocks(standalone) {
		t.Fatalf("standalone start panic = %+v, want the closed verdict to block the session", standalone)
	}
	if !sessionStartVerdictBlocks(agentHookResponse{Action: "block", RawAction: "block", Mode: "action"}) {
		t.Fatal("a start policy block must block the session")
	}
}

// A start policy block without a reason is never read as an incomplete
// start check, which Secure Client lets run.
func TestSessionStartBlockWithoutReasonIsNotIncomplete(t *testing.T) {
	reason := sessionStartBlockedReason("")
	if sessionStartCheckIncomplete(reason) {
		t.Fatalf("empty-reason start block %q reads as an incomplete check", reason)
	}
	if !trustedSessionStartGateReason(reason) {
		t.Fatalf("empty-reason start block %q is not DefenseClaw text", reason)
	}
	if !sessionStartCheckIncomplete(sessionStartBlockedReason(sessionStartUnfinishedReason)) {
		t.Fatal("an unfinished start check must still read as incomplete")
	}
}

// A provider whose first token refresh failed leaves inspection available but
// unverified until the first outcome; an outcome verifies it.
func TestInspectionVerifiedFollowsTheFirstOutcome(t *testing.T) {
	s := &Sidecar{}
	s.setInspectionAvailability(nil)
	if available, _, verified := s.inspectionSnapshot(); !available || verified {
		t.Fatalf("after a rebuild: available=%t verified=%t, want available and unverified", available, verified)
	}
	s.inspectionAvailabilityObserver()(errors.New("aid: unreachable"))
	if available, detail, verified := s.inspectionSnapshot(); available || !verified || detail == "" {
		t.Fatalf("after a failed inspection: available=%t verified=%t detail=%q, want unavailable and verified", available, verified, detail)
	}
}
