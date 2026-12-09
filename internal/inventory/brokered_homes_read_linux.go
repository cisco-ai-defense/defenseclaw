// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package inventory

import (
	"context"

	"github.com/defenseclaw/defenseclaw/internal/inventory/brokeredhomes"
)

// ReadBrokeredHomes is re-exported from internal/inventory/brokeredhomes.
func ReadBrokeredHomes(ctx context.Context, homes []string, allow BrokeredHomeAllowlist) BrokeredHomeReport {
	return brokeredhomes.ReadBrokeredHomesWithOptions(ctx, homes, allow, brokeredhomes.ReadOptions{
		MinUID:        brokeredHomeMinUID,
		AccountLookup: brokeredHomeAccount,
	})
}

type brokeredReadBudget = brokeredhomes.ReadBudget

type brokeredOutcome = brokeredhomes.Outcome

const (
	brokeredAbsent  = brokeredhomes.OutcomeAbsent
	brokeredPresent = brokeredhomes.OutcomePresent
	brokeredRefused = brokeredhomes.OutcomeRefused
)

// brokeredHomeAccount names the account of uid and its passwd home. A seam
// for tests.
var brokeredHomeAccount = brokeredhomes.DefaultAccountLookup

func readBrokeredEntry(homeFD, uid int, rel string, allowance brokeredAllowance, source string, budget *brokeredReadBudget) (BrokeredHomeEntry, brokeredOutcome) {
	return brokeredhomes.ReadBrokeredEntry(homeFD, uid, rel, allowance, source, budget)
}

func readBrokeredHome(ctx context.Context, home string, paths []string, allow BrokeredHomeAllowlist, budget *brokeredReadBudget) (BrokeredHome, bool) {
	return brokeredhomes.ReadBrokeredHome(ctx, home, paths, allow, budget, brokeredhomes.ReadOptions{
		MinUID:        brokeredHomeMinUID,
		AccountLookup: brokeredHomeAccount,
	})
}
