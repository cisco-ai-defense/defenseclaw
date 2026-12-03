// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package winauthz

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The file generic mapping (FILE_GENERIC_READ and the others), used for the
// generic bits a folder keeps on the entries it passes down.
const (
	fileGenericRead    = 0x00120089
	fileGenericWrite   = 0x00120116
	fileGenericExecute = 0x001200A0
	fileAllAccess      = 0x001F01FF
)

// aclRevision is ACL_REVISION.
const aclRevision = 2

// FileGenericRead is FILE_GENERIC_READ: what a program's ordinary read open
// of a file asks for (read data, attributes, extended attributes, the
// descriptor, and SYNCHRONIZE).
const FileGenericRead windows.ACCESS_MASK = fileGenericRead

// MapFileGeneric replaces the generic bits of mask with the file rights they
// stand for.
func MapFileGeneric(mask windows.ACCESS_MASK) windows.ACCESS_MASK {
	out := mask &^ (windows.GENERIC_READ | windows.GENERIC_WRITE | windows.GENERIC_EXECUTE | windows.GENERIC_ALL)
	if mask&windows.GENERIC_READ != 0 {
		out |= fileGenericRead
	}
	if mask&windows.GENERIC_WRITE != 0 {
		out |= fileGenericWrite
	}
	if mask&windows.GENERIC_EXECUTE != 0 {
		out |= fileGenericExecute
	}
	if mask&windows.GENERIC_ALL != 0 {
		out |= fileAllAccess
	}
	return out
}

// ErrInheritsNothing is the answer of InheritedFileDescriptor for a folder
// that passes no entry down to a new file (no DACL, or no object-inherit
// entry): the creator's token then picks the access list, which the folder
// does not decide.
var ErrInheritsNothing = errors.New("the folder passes no access entry down to a new file")

// ErrUnmodeled is the answer of InheritedFileDescriptor for a folder whose
// inheritable entries this package does not model (an object or callback
// entry, or one for CREATOR GROUP): the caller must not guess.
var ErrUnmodeled = errors.New("the folder passes down an access entry that is not modeled")

const (
	sidCreatorOwner = "S-1-3-0"
	sidCreatorGroup = "S-1-3-1"
)

// InheritedFileDescriptor returns the security descriptor Windows gives a
// new file created in a folder whose descriptor is parent, when the creator
// passes no descriptor of its own: owner as given (the account that writes
// the file), and the folder's object-inherit entries in their order, marked
// inherited, with CREATOR OWNER replaced by owner and generic bits mapped to
// file rights. Inherit-only and no-propagate entries still reach a file in
// the folder; container-only entries do not.
//
// It returns ErrInheritsNothing when the folder passes nothing down, and
// ErrUnmodeled for an entry it does not model.
func InheritedFileDescriptor(parent *windows.SECURITY_DESCRIPTOR, owner *windows.SID) (*windows.SECURITY_DESCRIPTOR, error) {
	if parent == nil || owner == nil || !owner.IsValid() {
		return nil, errors.New("inherited file descriptor: a folder descriptor and an owner are required")
	}
	dacl, _, err := parent.DACL()
	if err != nil {
		if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
			return nil, ErrInheritsNothing // no DACL at all
		}
		return nil, fmt.Errorf("inherited file descriptor: read the folder DACL: %w", err)
	}
	if dacl == nil {
		return nil, ErrInheritsNothing
	}
	type entry struct {
		aceType byte
		mask    uint32
		sid     []byte
	}
	var entries []entry
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil || ace == nil {
			return nil, fmt.Errorf("inherited file descriptor: read entry %d: %v", i, err)
		}
		if ace.Header.AceFlags&windows.OBJECT_INHERIT_ACE == 0 {
			continue
		}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE, windows.ACCESS_DENIED_ACE_TYPE:
		default:
			return nil, fmt.Errorf("%w: entry %d has type %#x", ErrUnmodeled, i, ace.Header.AceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		switch sid.String() {
		case sidCreatorOwner:
			sid = owner
		case sidCreatorGroup:
			return nil, fmt.Errorf("%w: entry %d names CREATOR GROUP", ErrUnmodeled, i)
		}
		length := windows.GetLengthSid(sid)
		raw := make([]byte, length)
		copy(raw, unsafe.Slice((*byte)(unsafe.Pointer(sid)), length))
		entries = append(entries, entry{
			aceType: ace.Header.AceType,
			mask:    uint32(MapFileGeneric(ace.Mask)),
			sid:     raw,
		})
	}
	if len(entries) == 0 {
		return nil, ErrInheritsNothing
	}
	// ACL header (8 bytes), then each entry: ACE header (4), mask (4), SID.
	size := 8
	for _, e := range entries {
		size += 8 + len(e.sid)
	}
	if size > 0xFFFF {
		return nil, fmt.Errorf("%w: the inherited access list is too large", ErrUnmodeled)
	}
	buffer := make([]byte, size)
	buffer[0] = aclRevision
	binary.LittleEndian.PutUint16(buffer[2:], uint16(size))
	binary.LittleEndian.PutUint16(buffer[4:], uint16(len(entries)))
	offset := 8
	for _, e := range entries {
		aceSize := 8 + len(e.sid)
		buffer[offset] = e.aceType
		buffer[offset+1] = windows.INHERITED_ACE
		binary.LittleEndian.PutUint16(buffer[offset+2:], uint16(aceSize))
		binary.LittleEndian.PutUint32(buffer[offset+4:], e.mask)
		copy(buffer[offset+8:], e.sid)
		offset += aceSize
	}
	absolute, err := windows.NewSecurityDescriptor()
	if err != nil {
		return nil, err
	}
	acl := (*windows.ACL)(unsafe.Pointer(&buffer[0]))
	if err := absolute.SetOwner(owner, false); err != nil {
		return nil, err
	}
	if err := absolute.SetGroup(owner, false); err != nil {
		return nil, err
	}
	if err := absolute.SetDACL(acl, true, false); err != nil {
		return nil, err
	}
	return absolute.ToSelfRelative()
}
