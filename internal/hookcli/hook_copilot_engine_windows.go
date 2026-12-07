// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package hookcli

import (
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procAccessCheck = windows.NewLazySystemDLL("advapi32.dll").NewProc("AccessCheck")

// File access rights (winnt.h) that let an account replace a file or the
// entry of a folder on its path.
const (
	fileWriteData   = 0x0002 // FILE_WRITE_DATA, FILE_ADD_FILE on a folder
	fileAppendData  = 0x0004 // FILE_APPEND_DATA
	fileDeleteChild = 0x0040 // FILE_DELETE_CHILD
	accessDelete    = 0x00010000
	accessWriteDAC  = 0x00040000
	accessWriteOwn  = 0x00080000
	maximumAllowed  = 0x02000000
)

// fileGenericMapping is the GENERIC_MAPPING of file objects.
var fileGenericMapping = [4]uint32{0x00120089, 0x00120116, 0x001200A0, 0x001F01FF}

// copilotEngineFilesLocked reports whether the account the hook runs as can
// change none of files (absolute local paths of regular files). Walking from
// each file up to the volume root, no element may be a reparse point, the
// account's token may hold no delete, owner or DACL right on any element
// (an owner holds the DACL right), no write right on a file, and no right
// to delete the entries of a folder on the way. The check is AccessCheck
// with the hook's own token, so a per-user install (%APPDATA%\npm, a VS Code
// extension) is writable. An elevated token can take ownership of any file,
// so the hook running elevated never finds the files locked.
func copilotEngineFilesLocked(files ...string) bool {
	if windows.GetCurrentProcessToken().IsElevated() {
		return false
	}
	var process windows.Token
	if windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &process) != nil {
		return false
	}
	defer process.Close()
	var token windows.Token
	if windows.DuplicateTokenEx(process, windows.TOKEN_QUERY|windows.TOKEN_IMPERSONATE, nil,
		windows.SecurityImpersonation, windows.TokenImpersonation, &token) != nil {
		return false
	}
	defer token.Close()
	for _, file := range files {
		if !filepath.IsAbs(file) || strings.HasPrefix(file, `\\`) {
			return false
		}
		element, leaf := filepath.Clean(file), true
		for {
			name, err := windows.UTF16PtrFromString(element)
			if err != nil {
				return false
			}
			attrs, err := windows.GetFileAttributes(name)
			if err != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
				leaf != (attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0) {
				return false
			}
			granted, ok := grantedFileAccess(token, element)
			if !ok {
				return false
			}
			refused := uint32(accessDelete | accessWriteDAC | accessWriteOwn)
			if leaf {
				refused |= fileWriteData | fileAppendData
			} else {
				refused |= fileDeleteChild
			}
			if granted&refused != 0 {
				return false
			}
			parent := filepath.Dir(element)
			if parent == element {
				break
			}
			element, leaf = parent, false
		}
	}
	return true
}

// grantedFileAccess returns the access the impersonation token holds on the
// file or folder at path (AccessCheck with MAXIMUM_ALLOWED).
func grantedFileAccess(token windows.Token, path string) (uint32, bool) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		return 0, false
	}
	var privileges [64]uint32
	privilegesLen := uint32(unsafe.Sizeof(privileges))
	var granted uint32
	var status int32
	r, _, _ := procAccessCheck.Call(uintptr(unsafe.Pointer(sd)), uintptr(token), maximumAllowed,
		uintptr(unsafe.Pointer(&fileGenericMapping)), uintptr(unsafe.Pointer(&privileges)),
		uintptr(unsafe.Pointer(&privilegesLen)), uintptr(unsafe.Pointer(&granted)), uintptr(unsafe.Pointer(&status)))
	runtime.KeepAlive(sd)
	if r == 0 {
		return 0, false
	}
	if status == 0 {
		return 0, true
	}
	return granted, true
}

// fileBasicInfo is FILE_BASIC_INFO.
type fileBasicInfo struct {
	CreationTime, LastAccessTime, LastWriteTime, ChangeTime int64
	FileAttributes                                          uint32
	_                                                       uint32
}

// fileChangeTime returns the latest of path's creation, last write and
// change times, without following a reparse point. NTFS sets the change time
// on every write, rename or attribute change; npm extracts a package with a
// fixed modification time, so the creation and change times tell a new file.
func fileChangeTime(path string) (time.Time, bool) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return time.Time{}, false
	}
	handle, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return time.Time{}, false
	}
	defer windows.CloseHandle(handle)
	var info fileBasicInfo
	if windows.GetFileInformationByHandleEx(handle, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))) != nil {
		return time.Time{}, false
	}
	latest := max(info.CreationTime, info.LastWriteTime, info.ChangeTime)
	ft := windows.Filetime{LowDateTime: uint32(latest), HighDateTime: uint32(latest >> 32)}
	return time.Unix(0, ft.Nanoseconds()), true
}
