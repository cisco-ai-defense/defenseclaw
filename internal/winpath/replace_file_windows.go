// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package winpath

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// FILE_RENAME_INFO flags (FileRenameInfoEx).
const (
	fileRenameReplaceIfExists = 0x00000001
	fileRenamePOSIXSemantics  = 0x00000002
)

// ReplaceFile is os.Rename of source over destination, but with POSIX
// semantics: a reader that opened the old file sharing delete access
// (OpenReadShared) keeps it and does not make the rename fail. os.Rename
// (MoveFileEx) is refused with "Access is denied" while any other handle has
// the destination open, whatever it shares. A volume that refuses the POSIX
// form gets the classic replacing rename.
func ReplaceFile(source, destination string) error {
	err := RenameReplacePOSIX(source, destination)
	if POSIXRenameRefused(err) {
		err = RenameReplaceClassic(source, destination)
	}
	if err != nil {
		return &os.LinkError{Op: "rename", Old: source, New: destination, Err: err}
	}
	return nil
}

// RenameReplacePOSIX renames source over destination with POSIX semantics
// (FileRenameInfoEx), outside any file transaction.
func RenameReplacePOSIX(source, destination string) error {
	return renameFileByHandle(source, destination, windows.FileRenameInfoEx,
		fileRenameReplaceIfExists|fileRenamePOSIXSemantics)
}

// RenameReplaceClassic renames source over destination the classic way
// (FileRenameInfo), which Windows refuses while a handle has the destination
// open.
func RenameReplaceClassic(source, destination string) error {
	// FILE_RENAME_INFO.ReplaceIfExists shares its first byte with Flags.
	return renameFileByHandle(source, destination, windows.FileRenameInfo, 1)
}

// POSIXRenameRefused reports the error of a volume or a filter driver that
// does not support RenameReplacePOSIX.
func POSIXRenameRefused(err error) bool {
	return errors.Is(err, windows.ERROR_INVALID_PARAMETER) ||
		errors.Is(err, windows.ERROR_NOT_SUPPORTED) ||
		errors.Is(err, windows.ERROR_INVALID_FUNCTION)
}

// fileRenameInformation is FILE_RENAME_INFO without its variable file name.
type fileRenameInformation struct {
	Flags          uint32
	RootDirectory  windows.Handle
	FileNameLength uint32
	FileName       [1]uint16
}

func renameFileByHandle(source, destination string, class uint32, flags uint32) error {
	from, err := UTF16Ptr(source)
	if err != nil {
		return err
	}
	name, err := windows.UTF16FromString(destination)
	if err != nil {
		return err
	}
	handle, err := windows.CreateFile(from, windows.DELETE|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)
	// name ends in its terminating zero; FileNameLength excludes it.
	size := unsafe.Offsetof(fileRenameInformation{}.FileName) + uintptr(len(name))*2
	buffer := make([]uint64, (size+7)/8)
	information := (*fileRenameInformation)(unsafe.Pointer(&buffer[0]))
	information.Flags = flags
	information.FileNameLength = uint32((len(name) - 1) * 2)
	copy(unsafe.Slice(&information.FileName[0], len(name)), name)
	return windows.SetFileInformationByHandle(handle, class, (*byte)(unsafe.Pointer(information)), uint32(size))
}
