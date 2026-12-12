// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"errors"
	"os"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// windowsProfileFolder reports a folder that holds the registry hive of a
// user profile (NTUSER.DAT, or NTUSER.MAN in a mandatory profile). The error
// says the file system could not answer for the folder (access denied, an I/O
// error; never the plain answer that the hive is not there): the folder is
// then no proven profile, and the caller decides by profile what that means
// (appendWindowsPathUnverifiedFinding). The Windows build asks the file
// system; other builds and tests replace it.
var windowsProfileFolder = osWindowsProfileFolder

// profileHives are the names of the registry hive a user profile holds: the
// hive of an ordinary profile, and the one a mandatory profile is renamed to.
var profileHives = []string{"NTUSER.DAT", "NTUSER.MAN"}

// holdsProfileEntries reports a folder that holds the registry hive of a
// user profile (a file named in profileHives). A folder of such a name is no
// marker, and neither are folders an ordinary project can hold as well
// (AppData with its Local and Roaming folders): only the hive proves an
// account profile. stat answers for a path in forward-slash spelling. The
// error is the first failure of the file system to say whether a hive is
// there (access denied, an I/O error, any answer but "not there"): the folder
// stays unproven and the caller says so (windowsProfileLookupFailure). Only an
// answer that the name does not exist (windowsPathDoesNotExist) is a no.
func holdsProfileEntries(dir string, stat func(string) (os.FileInfo, error)) (bool, error) {
	var failure error
	for _, hive := range profileHives {
		info, err := stat(dir + "/" + hive)
		switch {
		case err == nil && !info.IsDir():
			return true, nil
		case err != nil && !windowsPathDoesNotExist(err) && failure == nil:
			failure = err
		}
	}
	return false, failure
}

// outermostProfileFolder finds the outermost folder of a drive-letter path
// (parts is the path split at its slashes) that holds the registry hive of a
// user profile: end is the number of leading parts that make that folder. A
// folder the file system could not be asked about is skipped and its first
// lookup failure reported, so a profile below it is still found.
func outermostProfileFolder(parts []string) (end int, found bool, failure error) {
	for end = 1; end < len(parts); end++ {
		profile, err := windowsProfileFolder(strings.Join(parts[:end], "/"))
		if profile {
			return end, true, failure
		}
		if failure == nil {
			failure = err
		}
	}
	return 0, false, failure
}

// windowsProfileLookupFailure is the first failure of the file system to say
// whether a folder of a drive-letter path in forward-slash spelling holds the
// hive of a user profile (access denied, an I/O error, any answer but "not
// there"): the path may lie in the home of an account. It is nil when every
// folder was answered for.
func windowsProfileLookupFailure(opened string) error {
	if !actionfacts.DriveLetterPath(opened) {
		return nil
	}
	_, _, failure := outermostProfileFolder(strings.Split(opened, "/"))
	return failure
}

const windowsPathUnverifiedTitle = "Windows file path the file system could not verify (short names or user-profile folder); the file it opens cannot be verified"

// windowsPathUnverifiedReason is the title of the finding with the failure of
// the file system that made the check unanswerable, so the alert or block
// names it. A *PathError is cut to its cause: the path is already the call.
func windowsPathUnverifiedReason(failure error) string {
	var pathError *os.PathError
	if errors.As(failure, &pathError) {
		failure = pathError.Err
	}
	return windowsPathUnverifiedTitle + ": " + failure.Error()
}

// profileHomeAtOrAbove reports a drive-letter path that lies in a folder of a
// user profile found by its entries whose folder is the folder cwd or lies
// below it: a call that runs in a profile, or in the folder that holds
// profiles, names the credential files of an account, not project fixtures.
func profileHomeAtOrAbove(opened, cwdOpened string) bool {
	if !actionfacts.DriveLetterPath(opened) || cwdOpened == "" {
		return false
	}
	parts := strings.Split(opened, "/")
	end, found, _ := outermostProfileFolder(parts)
	if !found {
		return false
	}
	profileRoot := v2FoldOpenedWindowsPath(strings.Join(parts[:end], "/"))
	cwdFold := v2FoldOpenedWindowsPath(cwdOpened)
	return pathWithin(profileRoot, cwdFold)
}

// appendWindowsPathUnverifiedForPath checks a single mutating Windows path for
// short-name or user-profile hive lookup failures and emits TOOL-PATH-UNVERIFIED.
func appendWindowsPathUnverifiedForPath(
	findings []RuleFinding,
	request trustedActionRequest,
	candidate string,
	verbatim bool,
) []RuleFinding {
	for _, finding := range findings {
		if finding.RuleID == windowsPathUnverifiedRuleID {
			return findings
		}
	}
	opened, ok, failure := windowsOpenedPath(candidate, verbatim)
	if !ok {
		return findings
	}
	if failure == nil {
		failure = windowsProfileLookupFailure(opened)
	}
	if failure == nil {
		return findings
	}
	enforcement := enforcingProof
	if !request.EnforcementCapable {
		enforcement = recordProof
	}
	f := RuleFinding{
		RuleID:     windowsPathUnverifiedRuleID,
		Title:      windowsPathUnverifiedReason(failure),
		Severity:   "HIGH",
		Confidence: 1,
		Tags:       []string{"tool-arguments"},
		LineNumber: 1,
		Proof:      enforcement,
	}
	f.proof = newFindingProof(findingProofEffect, windowsPathUnverifiedRuleID, request.EnforcementCapable)
	return append(findings, f)
}
