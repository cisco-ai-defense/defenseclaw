//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisepolicy

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/defenseclaw/defenseclaw/internal/winauthz"
)

// userFileReadRights are the access bits whose denial the fallback match
// (userFileDenyDrift) takes as taking reading a file away.
const userFileReadRights = 0x1 | windows.GENERIC_READ | windows.GENERIC_ALL // FILE_READ_DATA, GENERIC_READ, GENERIC_ALL

// userFileAccessDrift reports a DefenseClaw file in a user's home (the
// Copilot Local hook file and plugin) that the account it belongs to cannot
// read with an ordinary read open. The Copilot harness reads the file as the
// user: a standard user's icacls change left the hook unread while the
// guardian, reading as SYSTEM, saw current content and status said it was in
// place (rel-1-0-10 GAP-2391).
//
// Windows decides it (winauthz: AuthzAccessCheck for FILE_GENERIC_READ on
// the account's groups plus INTERACTIVE and LOCAL, as the account's own
// sign-in token carries), not a match of deny entries, which missed a file
// whose folder stopped passing read down (inheritance removed, SYSTEM only)
// and a deny of only FILE_READ_EA or SYNCHRONIZE (GAP-2436). The account is
// the profile the home belongs to (userFileAccount). When Windows cannot say
// (no profile for the path, or an account whose groups cannot be read now)
// the entry match of GAP-2391 answers, so an unknown never adds a "not
// current" row that release did not have.
//
// rewriteHeals reports that writing the file again removes the drift: the
// guardian writes these files with only the entries the folder passes down,
// so it is judged on the descriptor a new file in that folder gets
// (winauthz.InheritedFileDescriptor). When the folder takes the read away,
// a new file would be unreadable too, so that drift is reported and not
// rewritten (no rewrite loop). A file whose access list cannot be read is no
// drift here: the content read reports it.
func userFileAccessDrift(path string) (drift, rewriteHeals bool) {
	handle, err := openUserFileReadControl(path)
	if err != nil {
		return false, false
	}
	defer windows.CloseHandle(handle)
	sd, err := userFileSecurity(handle)
	if err != nil {
		return false, false
	}
	verdict, account, rewriteHeals := userFileAccessVerdict(sd, path, nil)
	switch verdict {
	case userFileReadable:
		return false, false
	case userFileUnreadable:
		return true, rewriteHeals
	}
	if account == nil {
		account, _, _ = sd.Owner()
	}
	return userFileDenyDrift(sd, account)
}

// openUserFileReadControl opens path for READ_CONTROL without following a
// link. Verify reads as SYSTEM; the account a deny-read names cannot open the
// file at all (CreateFile also asks for SYNCHRONIZE, which icacls (R)
// denies).
func openUserFileReadControl(path string) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return windows.CreateFile(name, windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
}

func userFileSecurity(handle windows.Handle) (*windows.SECURITY_DESCRIPTOR, error) {
	return windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
}

// userFileAccess is what Windows says about the account's read of a file.
type userFileAccess int

const (
	userFileUnknown userFileAccess = iota
	userFileReadable
	userFileUnreadable
)

// userFileAccessVerdict asks Windows whether account (nil: the profile the
// path belongs to) may read the file whose descriptor is sd, and, when it
// may not, whether a new file in its folder would be readable. It returns
// the account it judged (nil when none was found).
func userFileAccessVerdict(sd *windows.SECURITY_DESCRIPTOR, path string, account *windows.SID) (userFileAccess, *windows.SID, bool) {
	if account == nil {
		owner, _, _ := sd.Owner()
		account = userFileAccount(path, owner)
	}
	if account == nil {
		return userFileUnknown, nil, false
	}
	granted, err := userFileAuthzCheck(sd, account, winauthz.FileGenericRead)
	switch {
	case err != nil:
		return userFileUnknown, account, false
	case granted:
		return userFileReadable, account, false
	}
	return userFileUnreadable, account, userFileRewriteReadable(filepath.Dir(path), account)
}

// userFileAuthzCheck is winauthz.CheckInteractive; tests replace it.
var userFileAuthzCheck = winauthz.CheckInteractive

// userFileAccount is the account whose read is checked: the profile whose
// home holds path (ProfileList), or the file's owner when no profile matches
// and the owner is not SYSTEM, Administrators or TrustedInstaller. A file owned by SYSTEM or Administrators (an
// administrator's own profile) is judged for the profile, never for the
// group. nil when there is no account to ask about. Tests replace it.
var userFileAccount = func(path string, owner *windows.SID) *windows.SID {
	if sid := copilotUserProfileSID(path); sid != nil {
		return sid
	}
	if owner == nil || owner.IsWellKnown(windows.WinLocalSystemSid) ||
		owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) || owner.String() == trustedInstallerSID {
		return nil
	}
	return owner
}

// copilotUserProfiles caches ProfileList for a minute: verify and the guardian
// ask for every file of every account in one pass.
var copilotUserProfiles struct {
	sync.Mutex
	at      time.Time
	entries []copilotUserProfile
}

type copilotUserProfile struct {
	home string
	sid  *windows.SID
}

// copilotUserProfileSID returns the SID of the profile whose home is the
// longest folder above path, or nil.
func copilotUserProfileSID(path string) *windows.SID {
	copilotUserProfiles.Lock()
	defer copilotUserProfiles.Unlock()
	if copilotUserProfiles.entries == nil || time.Since(copilotUserProfiles.at) > time.Minute {
		copilotUserProfiles.entries = readCopilotUserProfiles()
		copilotUserProfiles.at = time.Now()
	}
	clean := strings.ToLower(filepath.Clean(copilotUserLongPath(path)))
	var best *copilotUserProfile
	for i := range copilotUserProfiles.entries {
		entry := &copilotUserProfiles.entries[i]
		home := strings.ToLower(entry.home)
		if clean != home && !strings.HasPrefix(clean, home+string(filepath.Separator)) {
			continue
		}
		if best == nil || len(entry.home) > len(best.home) {
			best = entry
		}
	}
	if best == nil {
		return nil
	}
	return best.sid
}

func readCopilotUserProfiles() []copilotUserProfile {
	list, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`,
		registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return []copilotUserProfile{}
	}
	defer list.Close()
	names, err := list.ReadSubKeyNames(0)
	if err != nil {
		return []copilotUserProfile{}
	}
	entries := []copilotUserProfile{}
	for _, name := range names {
		if !strings.HasPrefix(strings.ToUpper(name), "S-1-5-21-") {
			continue
		}
		sid, err := windows.StringToSid(name)
		if err != nil {
			continue
		}
		key, err := registry.OpenKey(list, name, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		home, _, err := key.GetStringValue("ProfileImagePath")
		key.Close()
		if err != nil || strings.TrimSpace(home) == "" {
			continue
		}
		if expanded, err := registry.ExpandString(home); err == nil {
			home = expanded
		}
		entries = append(entries, copilotUserProfile{home: filepath.Clean(copilotUserLongPath(home)), sid: sid})
	}
	return entries
}

// userFileRewriteReadable reports whether a new file the account writes in
// dir is readable by the account. A folder that passes no entry down leaves
// the new file to the writer's token, which gives the writer its read; an
// entry this cannot model, or a folder it cannot read, is no.
func userFileRewriteReadable(dir string, account *windows.SID) bool {
	parent, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	return userFileRewriteReadableFrom(parent, account)
}

func userFileRewriteReadableFrom(parent *windows.SECURITY_DESCRIPTOR, account *windows.SID) bool {
	child, err := winauthz.InheritedFileDescriptor(parent, account)
	if errors.Is(err, winauthz.ErrInheritsNothing) {
		return true
	}
	if err != nil {
		return false
	}
	granted, err := userFileAuthzCheck(child, account, winauthz.FileGenericRead)
	return err == nil && granted
}

// userFileDenyApplies reports a deny entry that can take read away from the
// account the file belongs to: its owner, or a group every account is in. A
// deny for another account (icacls /deny Guests:(OI)(R) on the folder)
// leaves the account's read alone. Used only by the fallback match. Tests
// replace it.
var userFileDenyApplies = func(owner, sid *windows.SID) bool {
	if owner != nil && sid.Equals(owner) {
		return true
	}
	for _, group := range []windows.WELL_KNOWN_SID_TYPE{
		windows.WinWorldSid, windows.WinAuthenticatedUserSid, windows.WinBuiltinUsersSid, windows.WinInteractiveSid,
	} {
		if sid.IsWellKnown(group) {
			return true
		}
	}
	return false
}

// userFileDenyDrift is the entry match kept for an account Windows cannot
// evaluate: a deny entry that takes read away, or a protected access list
// (GAP-2391).
func userFileDenyDrift(sd *windows.SECURITY_DESCRIPTOR, account *windows.SID) (drift, rewriteHeals bool) {
	control, _, err := sd.Control()
	if err != nil {
		return false, false
	}
	explicit := control&windows.SE_DACL_PROTECTED != 0
	inherited := false
	if dacl, _, err := sd.DACL(); err == nil && dacl != nil {
		for i := uint16(0); i < dacl.AceCount; i++ {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(dacl, uint32(i), &ace); err != nil || ace == nil {
				continue
			}
			if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Mask&userFileReadRights == 0 {
				continue
			}
			switch ace.Header.AceType {
			case windows.ACCESS_DENIED_ACE_TYPE, accessDeniedCallbackACEType:
				if !userFileDenyApplies(account, (*windows.SID)(unsafe.Pointer(&ace.SidStart))) {
					continue
				}
			case 0x6, 0xC: // denied object, denied callback object: the SID is at another offset
			default:
				continue
			}
			if ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
				inherited = true
			} else {
				explicit = true
			}
		}
	}
	return explicit || inherited, explicit
}

// copilotFileAddFile is FILE_ADD_FILE: create a file in a folder.
const copilotFileAddFile = 0x2

// copilotUserFileLimit bounds what the SYSTEM-side heal reads of a file.
const copilotUserFileLimit = 1 << 20

// HealCopilotVSCodeUserFileAccess is the LocalSystem half of the Copilot
// Local hook row (GAP-2436). The row itself runs as the account, which cannot
// open, replace or delete a file whose access list took its read away, so a
// file-level change was reported and never healed. Before that row runs, the
// guardian calls this: each of DefenseClaw's files in home that the request
// keeps (the Local hook file; the plugin's hooks.json and plugin.json) and
// that the account cannot read is removed, by handle, when it holds exactly
// DefenseClaw's current bytes and writing it again would give the account its
// read back. The row then writes it new as the account. A folder that takes
// the read away is not touched: the row reports it.
//
// The removal cannot be redirected: the folder is opened without following a
// link and without letting it be renamed while held, its final path must be
// the expected one below home (no junction or link anywhere above), the file
// is opened relative to that handle without following a link and must be a
// plain file with one name, owned by the account, SYSTEM or Administrators,
// and both the content and the access check are read on that same handle.
// Nothing is written: SYSTEM never creates a file in the home.
func HealCopilotVSCodeUserFileAccess(req CopilotVSCodeUserRequest, account *windows.SID) ([]string, error) {
	home := filepath.Clean(strings.TrimSpace(req.Home))
	if !filepath.IsAbs(home) || account == nil || !account.IsValid() {
		return nil, fmt.Errorf("copilot vscode: heal needs an absolute home and the account SID")
	}
	hooks, err := RenderCopilotVSCodeLocalHooks("windows", req.HookBinary)
	if err != nil {
		return nil, err
	}
	manifest, err := renderCopilotPluginManifest()
	if err != nil {
		return nil, err
	}
	targets := []struct {
		path string
		want []byte
		keep bool
	}{
		{CopilotVSCodeLocalHookFilePath(home), hooks, req.HookFile},
		{CopilotPluginHooksPath(home), hooks, req.Plugin},
		{filepath.Join(CopilotPluginDir(home), "plugin.json"), manifest, req.Plugin},
	}
	var removed []string
	var errs []error
	for _, target := range targets {
		if !target.keep {
			continue
		}
		done, err := removeUnreadableCopilotUserFile(home, target.path, target.want, account)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if done {
			removed = append(removed, target.path)
		}
	}
	return removed, errors.Join(errs...)
}

// removeUnreadableCopilotUserFile removes path when the account cannot read
// it, it holds exactly want, and a new file there would be readable. It
// reports false with no error when there is nothing to heal.
func removeUnreadableCopilotUserFile(home, path string, want []byte, account *windows.SID) (bool, error) {
	dir := filepath.Dir(path)
	if relative, err := filepath.Rel(home, dir); err != nil || relative == ".." ||
		strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return false, fmt.Errorf("copilot vscode: %s is not below %s", path, home)
	}
	dirName, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return false, err
	}
	// No FILE_SHARE_DELETE: the folder cannot be renamed or replaced while it
	// is held, so the name below is resolved in this folder.
	dirHandle, err := windows.CreateFile(dirName,
		windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE|windows.READ_CONTROL|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("copilot vscode: open %s: %w", dir, err)
	}
	defer windows.CloseHandle(dirHandle)
	if err := requirePlainDirectory(dirHandle, dir); err != nil {
		return false, fmt.Errorf("copilot vscode: %w", err)
	}
	final, err := copilotUserHandleFinalPath(dirHandle)
	if err != nil {
		return false, fmt.Errorf("copilot vscode: resolve %s: %w", dir, err)
	}
	if !strings.EqualFold(filepath.Clean(final), filepath.Clean(copilotUserLongPath(dir))) {
		return false, fmt.Errorf("copilot vscode: %s resolves to %s through a link; DefenseClaw does not remove a file there", dir, final)
	}
	file, err := openCopilotUserFileRelative(dirHandle, filepath.Base(path))
	if errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("copilot vscode: open %s: %w", path, err)
	}
	defer windows.CloseHandle(file)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(file, &info); err != nil {
		return false, fmt.Errorf("copilot vscode: inspect %s: %w", path, err)
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 || info.NumberOfLinks != 1 {
		return false, nil // not a plain file: the row judges it
	}
	sd, err := userFileSecurity(file)
	if err != nil {
		return false, fmt.Errorf("copilot vscode: read the access list of %s: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return false, nil
	}
	if !owner.Equals(account) && !owner.IsWellKnown(windows.WinLocalSystemSid) &&
		!owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return false, nil // not the account's or DefenseClaw's file
	}
	// Only a read Windows itself refuses is healed: an unknown answer is
	// reported by the row, never acted on.
	verdict, _, rewriteHeals := userFileAccessVerdict(sd, path, account)
	if verdict != userFileUnreadable || !rewriteHeals {
		return false, nil
	}
	// The account must be able to write the file again there, or removing
	// it would only take the hooks away.
	if folder, err := userFileSecurity(dirHandle); err != nil {
		return false, fmt.Errorf("copilot vscode: read the access list of %s: %w", dir, err)
	} else if canAdd, err := userFileAuthzCheck(folder, account, copilotFileAddFile); err != nil || !canAdd {
		return false, nil
	}
	current, err := readCopilotUserHandle(file, len(want))
	if err != nil {
		return false, fmt.Errorf("copilot vscode: read %s: %w", path, err)
	}
	if !bytes.Equal(current, want) {
		return false, nil // other content: the row keeps or replaces it as the account
	}
	if err := deleteByHandle(file); err != nil {
		return false, fmt.Errorf("copilot vscode: remove %s: %w", path, err)
	}
	return true, nil
}

// openCopilotUserFileRelative opens name in the folder behind dir, never
// following a link, for reading, its descriptor and deletion.
func openCopilotUserFileRelative(dir windows.Handle, name string) (windows.Handle, error) {
	unicode, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return windows.InvalidHandle, err
	}
	attributes := windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: dir,
		ObjectName:    unicode,
		Attributes:    windows.OBJ_CASE_INSENSITIVE,
	}
	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&handle,
		windows.DELETE|windows.READ_CONTROL|windows.FILE_READ_DATA|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		&attributes, &status, nil, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		windows.FILE_OPEN,
		windows.FILE_OPEN_REPARSE_POINT|windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT,
		0, 0)
	return handle, err
}

// readCopilotUserHandle reads at most limit+1 bytes, so a longer file never
// equals want.
func readCopilotUserHandle(handle windows.Handle, limit int) ([]byte, error) {
	if limit > copilotUserFileLimit {
		limit = copilotUserFileLimit
	}
	buffer := make([]byte, limit+1)
	total := 0
	for total < len(buffer) {
		var n uint32
		if err := windows.ReadFile(handle, buffer[total:], &n, nil); err != nil {
			return nil, err
		}
		if n == 0 {
			break
		}
		total += int(n)
	}
	return buffer[:total], nil
}

// copilotUserHandleFinalPath is the normalized DOS path of the folder behind
// handle, every link resolved.
func copilotUserHandleFinalPath(handle windows.Handle) (string, error) {
	buffer := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(handle, &buffer[0], uint32(len(buffer)), 0)
	if err != nil {
		return "", err
	}
	if int(n) >= len(buffer) {
		return "", errors.New("the final path is too long")
	}
	final := windows.UTF16ToString(buffer[:n])
	if strings.HasPrefix(final, `\\?\UNC\`) {
		return "", errors.New("the folder is on a network share")
	}
	return strings.TrimPrefix(final, `\\?\`), nil
}

// copilotUserLongPath is path with every 8.3 short name spelled out (a home
// can be spelled C:\Users\ADMINI~1); it does not resolve links, so a
// junction still differs from the final path. path itself when Windows
// cannot say.
func copilotUserLongPath(path string) string {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return path
	}
	buffer := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(name, &buffer[0], uint32(len(buffer)))
	if err != nil || n == 0 || int(n) >= len(buffer) {
		return path
	}
	return windows.UTF16ToString(buffer[:n])
}
