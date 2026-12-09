// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/peercred"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

const (
	semanticToolResultSocket   = "semantic-detector.sock"
	semanticToolResultMaxBytes = 16 * 1024
	// The inspect hook waits five seconds for the entire HTTP exchange. A
	// stalled worker must leave time for the existing rules and judge.
	semanticToolResultTimeout       = 2 * time.Second
	semanticToolResultRequestBudget = 4 * time.Second
	defaultSemanticThreshold        = 0.5
)

var semanticToolResultSlot = make(chan struct{}, 1)

// semanticToolResponseStrategy enables the same-user socket only on the
// dedicated tool-response endpoint in a per-user deployment.
func semanticToolResponseStrategy(cfg *config.Config) string {
	// The socket authentication uses kernel peer credentials on Linux and
	// macOS. Config loading rejects the opt-in on other platforms.
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		return ""
	}
	if cfg == nil || cfg.EnterpriseProfile() != "" || ManagedEnterpriseActive() {
		return ""
	}
	switch strategy := cfg.Guardrail.DetectionStrategyToolResult; strategy {
	case "regex_and_semantic", "semantic_only":
		return strategy
	default:
		return ""
	}
}

// semanticToolResponseVerdict adds model findings to the existing rule
// findings and reports whether the semantic scan was incomplete so the caller
// can restore any fallback judge before applying the incomplete-inspection
// floor. The endpoint's own truncation handling decides prefix reviews.
func (a *APIServer) semanticToolResponseVerdict(ctx context.Context, cfg *config.Config, output, toolName string, findings []RuleFinding, prefixOnly bool) (*ToolInspectVerdict, bool, error) {
	if prefixOnly {
		return a.buildVerdict(ctx, findings, "tool_response", false), false, nil
	}
	threshold := defaultSemanticThreshold
	if cfg.Guardrail.SemanticToolResultThreshold != nil {
		threshold = *cfg.Guardrail.SemanticToolResultThreshold
	}
	finding, incomplete := inspectSemanticToolResult(ctx, cfg.DataDir, output, threshold)
	if incomplete {
		if cfg.Guardrail.DetectionStrategyToolResult == "semantic_only" {
			// Restore the ordinary injection checks when the optional worker
			// cannot answer. Independent rule checks already ran above.
			fallback, err := scanToolResultWithTimeout(ctx, output, toolName, a.inspectScanBudget(), false)
			if err != nil {
				return nil, false, err
			}
			findings = fallback
		}
		return a.buildVerdict(ctx, findings, "tool_response", false), true, nil
	}
	if finding != nil {
		findings = append(findings, *finding)
	}
	return a.buildVerdict(ctx, findings, "tool_response", false), false, nil
}

// inspectSemanticToolResult reports a finding or an incomplete scan. The
// gateway owns admission and the request deadline; the local detector owns
// model loading and inference.
func inspectSemanticToolResult(ctx context.Context, dataDir, content string, threshold float64) (*RuleFinding, bool) {
	var text string
	if json.Unmarshal([]byte(content), &text) == nil {
		content = text
	}
	// Decode structured string escapes without the look-alike folding used by
	// the TRUST rules. The model needs the original language and script.
	// Raw structured JSON can preserve invalid UTF-8 bytes. Normalize them
	// before measuring the same UTF-8 text the worker receives over JSON.
	content = strings.ToValidUTF8(decodeStringEscapes(content), "\uFFFD")
	if strings.TrimSpace(content) == "" {
		return nil, false
	}
	if !filepath.IsAbs(dataDir) || len(content) > semanticToolResultMaxBytes {
		return nil, true
	}
	select {
	case semanticToolResultSlot <- struct{}{}:
		defer func() { <-semanticToolResultSlot }()
	default:
		return nil, true
	}
	score, err := semanticToolResultScore(ctx, filepath.Join(dataDir, semanticToolResultSocket), content)
	if err != nil {
		return nil, true
	}
	if score <= threshold {
		return nil, false
	}
	return &RuleFinding{
		RuleID:     "TOOLRESULT-SEMANTIC-INJECTION",
		Title:      "Semantic prompt injection in tool result",
		Severity:   "HIGH",
		Confidence: score,
		Tags:       toolResultInjectionTags,
	}, false
}

func semanticToolResultScore(ctx context.Context, socket, text string) (float64, error) {
	ctx, cancel := context.WithTimeout(ctx, semanticToolResultTimeout)
	defer cancel()
	if err := verifySemanticSocket(socket); err != nil {
		return 0, err
	}
	deadline, _ := ctx.Deadline()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	peer, err := peercred.FromConn(conn)
	if err != nil || peer.UID != os.Getuid() {
		return 0, errors.New("semantic detector peer is not the gateway user")
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := conn.SetDeadline(deadline); err != nil {
		return 0, err
	}
	request := struct {
		Text      string `json:"text"`
		TimeoutMS int64  `json:"timeout_ms"`
	}{text, time.Until(deadline).Milliseconds()}
	if err := json.NewEncoder(conn).Encode(request); err != nil {
		return 0, err
	}
	var reply struct {
		Score *float64 `json:"score"`
	}
	if err := json.NewDecoder(io.LimitReader(conn, 256)).Decode(&reply); err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if reply.Score == nil || math.IsNaN(*reply.Score) || *reply.Score < 0 || *reply.Score > 1 {
		return 0, errors.New("semantic detector returned no valid score")
	}
	return *reply.Score, nil
}

// The peer UID authenticates the process after connect; these path checks
// prevent a different user or a symlink from selecting the listener first.
func verifySemanticSocket(socket string) error {
	parent := filepath.Dir(socket)
	resolved, err := winpath.EvalLinks(parent)
	if err != nil || resolved != filepath.Clean(parent) {
		return errors.New("semantic detector directory is missing or symlinked")
	}
	for _, item := range []struct {
		path string
		mode os.FileMode
	}{
		{parent, os.ModeDir | 0700},
		{socket, os.ModeSocket | 0600},
	} {
		info, err := hookpaths.Lstat(item.path)
		if err != nil {
			return err
		}
		if !semanticSocketOwnedByUser(info) || info.Mode()&(os.ModeType|os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != item.mode {
			return errors.New("semantic detector socket path must be owned by the gateway user and private")
		}
	}
	return nil
}

// markSemanticIncomplete applies the same incomplete-inspection floor as
// a truncated tool response while identifying the detector failure. Call it
// after any fallback judge verdict has been merged so a genuine judge block
// is not flagged as an uninspected floor.
func (a *APIServer) markSemanticIncomplete(ctx context.Context, verdict *ToolInspectVerdict) {
	const reason = "Semantic injection scan incomplete"
	bound := unknownReasonFinding(reason, "semantic-detector-unavailable", true)
	bound.Severity = "HIGH"
	verdict.DetailedFindings = withUnknownFinding(verdict.DetailedFindings, bound)
	boundStr := bound.RuleID + ":" + bound.Title
	if !slices.Contains(verdict.Findings, boundStr) {
		verdict.Findings = append(verdict.Findings, boundStr)
	}
	unknown := bounded.Unknown(a.boundedTier(ctx, profileRequestConnector(ctx))).String()
	verdict.markIncompleteInspection(unknown, reason)
}
