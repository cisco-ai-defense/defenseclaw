// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !darwin

package hookexec

import "errors"

type codexReviewTurn struct{ stopped bool }

func acquireCodexReviewTurn(string, CodexNativeReviewRequest) (*codexReviewTurn, error) {
	return nil, errors.New("macOS is required for Codex review turn reservations")
}

func (*codexReviewTurn) stop() error {
	return errors.New("macOS is required for Codex review turn reservations")
}
func (*codexReviewTurn) close() {}
