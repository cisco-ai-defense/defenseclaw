// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import "testing"

func TestParamsAlternativeFoldKeepsProvenUnreadAlert(t *testing.T) {
	syntaxRecord := unreadPartFindings("A harmless command remainder had unread syntax", true)
	argvMark := unreadPartAlert(unreadPartFindings(argvBodyUncheckedTitle, true), true)
	if len(syntaxRecord) != 1 || len(argvMark) != 1 || syntaxRecord[0].RuleID != argvMark[0].RuleID ||
		findingEnforcementRank(syntaxRecord[0]) != 1 || findingEnforcementRank(argvMark[0]) != 2 {
		t.Fatalf("fixture is not a same-rule LOW record and CRITICAL advisory: record=%+v mark=%+v", syntaxRecord, argvMark)
	}
	direct := withSimpleCommandFindings(unreadPartFindings("A harmless command remainder had unread syntax", true), argvMark)
	if len(direct) != 1 || findingEnforcementRank(direct[0]) != 2 || direct[0].Severity != "CRITICAL" {
		t.Fatalf("standalone command rank-raise control failed: %+v", direct)
	}
	alternative := withOverLimitTwinFindings(syntaxRecord, paramsAlternativeProven(argvMark))
	if len(alternative) != 1 || findingEnforcementRank(alternative[0]) != 2 || alternative[0].Severity != "CRITICAL" || alternative[0].Title != argvBodyUncheckedTitle {
		t.Errorf("alternate params view lost proven CRITICAL argv mark behind LOW syntax record: %+v", alternative)
	}
}
