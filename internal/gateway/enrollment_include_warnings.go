// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/text/unicode/norm"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// EnrollmentIncludeWarningPrefix starts the status, verify and ensure
// warning for enterprise.enrollment.include_users entries that enroll
// nobody; the managed lifecycles report it as enrollment_include_unmatched.
const EnrollmentIncludeWarningPrefix = "enterprise.enrollment.include_users:"

// Why an include_users entry enrolls nobody (enrollmentIncludeEntryState).
const (
	enrollmentIncludeEnrolls = iota
	enrollmentIncludeUnknown
	enrollmentIncludeRoot
)

var enrollmentIncludeCache struct {
	sync.Mutex
	key      string
	at       time.Time
	warnings []string
}

// enrollmentIncludeWarnings names, by position, the include_users entries of
// a standalone config that enroll nobody: one that names root, which the
// hook guardian never enrolls, and one the host's account database answers
// "no such account" for. ensure, status and verify said nothing about
// either, so an administrator could not tell an entry was skipped
// (GAP-2421). As for exclude_users (enrollmentExcludeWarnings), the entry
// text is not repeated, a failed lookup or anything past the bounded pass
// says nothing, and the warning never changes enrollment.
func enrollmentIncludeWarnings(cfg *config.Config) []string {
	if cfg == nil || !cfg.StandaloneEnterprise() || len(cfg.Enterprise.Enrollment.IncludeUsers) == 0 {
		return nil
	}
	entries := cfg.Enterprise.Enrollment.IncludeUsers
	key := strings.Join(entries, "\x00")
	enrollmentIncludeCache.Lock()
	if enrollmentIncludeCache.key == key && time.Since(enrollmentIncludeCache.at) < enrollmentExcludeCheckTTL {
		warnings := enrollmentIncludeCache.warnings
		enrollmentIncludeCache.Unlock()
		return warnings
	}
	enrollmentIncludeCache.Unlock()
	deadline := time.Now().Add(profileGroupCheckBudget)
	var root, unknown []string
	for i, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if i >= profileGroupCheckMax*4 || time.Now().After(deadline) {
			return nil // unchecked entries: say nothing, check again next time
		}
		switch enrollmentIncludeEntryState(norm.NFC.String(entry)) {
		case enrollmentIncludeRoot:
			root = append(root, strconv.Itoa(i+1))
		case enrollmentIncludeUnknown:
			unknown = append(unknown, strconv.Itoa(i+1))
		}
	}
	var warnings []string
	if len(root) > 0 {
		verb := "names"
		if len(root) > 1 {
			verb = "name"
		}
		warnings = append(warnings, fmt.Sprintf("%s %s (position %s in the list) %s root, which is never enrolled: "+
			"DefenseClaw never installs hooks for the superuser; remove it", EnrollmentIncludeWarningPrefix, entryCount(len(root)), strings.Join(root, ", "), verb))
	}
	if len(unknown) > 0 {
		verb := "matches"
		if len(unknown) > 1 {
			verb = "match"
		}
		warnings = append(warnings, fmt.Sprintf("%s %s (position %s in the list) %s no account this host knows, so nobody is enrolled for it "+
			"until such an account exists; check the spelling (the account name, user@domain as id prints it, DOMAIN\\name or the uid) or remove it",
			EnrollmentIncludeWarningPrefix, entryCount(len(unknown)), strings.Join(unknown, ", "), verb))
	}
	enrollmentIncludeCache.Lock()
	enrollmentIncludeCache.key, enrollmentIncludeCache.at, enrollmentIncludeCache.warnings = key, time.Now(), warnings
	enrollmentIncludeCache.Unlock()
	return warnings
}

func entryCount(n int) string {
	if n == 1 {
		return "1 entry"
	}
	return strconv.Itoa(n) + " entries"
}
