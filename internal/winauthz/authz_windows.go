// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package winauthz

import (
	"errors"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modAuthz                           = windows.NewLazySystemDLL("authz.dll")
	procAuthzInitializeResourceManager = modAuthz.NewProc("AuthzInitializeResourceManager")
	procAuthzInitializeContextFromSid  = modAuthz.NewProc("AuthzInitializeContextFromSid")
	procAuthzAccessCheck               = modAuthz.NewProc("AuthzAccessCheck")
	procAuthzFreeContext               = modAuthz.NewProc("AuthzFreeContext")
	procAuthzAddSidsToContext          = modAuthz.NewProc("AuthzAddSidsToContext")
)

// authzRMFlagNoAudit is AUTHZ_RM_FLAG_NO_AUDIT.
const authzRMFlagNoAudit = 0x1

// contextMaxAge is how long the group list of an account is kept: a change
// of the account's groups reaches the next check after it.
const contextMaxAge = 5 * time.Minute

// authzAccessRequest is AUTHZ_ACCESS_REQUEST and authzAccessReply is
// AUTHZ_ACCESS_REPLY, for one result and no object type list.
type authzAccessRequest struct {
	DesiredAccess        uint32
	PrincipalSelfSid     *windows.SID
	ObjectTypeList       uintptr
	ObjectTypeListLength uint32
	OptionalArguments    uintptr
}

type authzAccessReply struct {
	ResultListLength      uint32
	GrantedAccessMask     *uint32
	SaclEvaluationResults *uint32
	Error                 *uint32
}

// state keeps the resource manager and one client context per account:
// building a context reads the account's groups, too much to do per file.
var state struct {
	sync.Mutex
	manager  uintptr
	contexts map[string]clientContext
}

type clientContext struct {
	handle uintptr
	at     time.Time
}

// ErrUnevaluated is the error of a check Windows could not run: no resource
// manager, or no client context for the account (a domain account whose
// groups cannot be read, for one). The caller decides what an unknown
// answer means; Granted reads it as not granted.
var ErrUnevaluated = errors.New("windows authorization check could not be evaluated")

// Check reports whether Windows grants account every right in need on
// descriptor (descriptor's owner and DACL decide; the account's groups are
// read). It returns ErrUnevaluated when the check cannot run.
func Check(descriptor *windows.SECURITY_DESCRIPTOR, account *windows.SID, need windows.ACCESS_MASK) (bool, error) {
	return check(descriptor, account, need, false)
}

// CheckInteractive is Check for the account as it signs in at the computer:
// its context also carries INTERACTIVE and LOCAL, which every interactive
// sign-in token holds and which a context built from the SID alone lacks,
// so an entry for either one counts (an allow gives the right, a deny takes
// it away).
func CheckInteractive(descriptor *windows.SECURITY_DESCRIPTOR, account *windows.SID, need windows.ACCESS_MASK) (bool, error) {
	return check(descriptor, account, need, true)
}

func check(descriptor *windows.SECURITY_DESCRIPTOR, account *windows.SID, need windows.ACCESS_MASK, interactive bool) (bool, error) {
	if descriptor == nil || account == nil || need == 0 {
		return false, ErrUnevaluated
	}
	state.Lock()
	defer state.Unlock()
	context, ok := contextFor(account, interactive)
	if !ok {
		return false, ErrUnevaluated
	}
	request := authzAccessRequest{DesiredAccess: uint32(need)}
	var granted, status uint32
	reply := authzAccessReply{ResultListLength: 1, GrantedAccessMask: &granted, Error: &status}
	done, _, _ := procAuthzAccessCheck.Call(0, context, uintptr(unsafe.Pointer(&request)), 0,
		uintptr(unsafe.Pointer(descriptor)), 0, 0, uintptr(unsafe.Pointer(&reply)), 0)
	if done == 0 {
		return false, ErrUnevaluated
	}
	return status == 0 && granted&uint32(need) == uint32(need), nil
}

// Granted is Check with any failure to evaluate read as not granted
// (GAP-2146).
func Granted(descriptor *windows.SECURITY_DESCRIPTOR, account *windows.SID, need windows.ACCESS_MASK) bool {
	granted, err := Check(descriptor, account, need)
	return err == nil && granted
}

// sidAndAttributes is SID_AND_ATTRIBUTES.
type sidAndAttributes struct {
	Sid        *windows.SID
	Attributes uint32
}

// interactiveContext adds INTERACTIVE and LOCAL to base and returns the new
// context; base is left as it is.
func interactiveContext(base uintptr) (uintptr, bool) {
	interactive, err := windows.CreateWellKnownSid(windows.WinInteractiveSid)
	if err != nil {
		return 0, false
	}
	local, err := windows.CreateWellKnownSid(windows.WinLocalSid)
	if err != nil {
		return 0, false
	}
	const enabled = windows.SE_GROUP_ENABLED | windows.SE_GROUP_ENABLED_BY_DEFAULT | windows.SE_GROUP_MANDATORY
	sids := []sidAndAttributes{{Sid: interactive, Attributes: enabled}, {Sid: local, Attributes: enabled}}
	var handle uintptr
	done, _, _ := procAuthzAddSidsToContext.Call(base, uintptr(unsafe.Pointer(&sids[0])), uintptr(len(sids)), 0, 0,
		uintptr(unsafe.Pointer(&handle)))
	if done == 0 {
		return 0, false
	}
	return handle, true
}

// contextFor returns the client context of account (with interactive, the
// one that also carries INTERACTIVE and LOCAL); the caller holds state.
func contextFor(account *windows.SID, interactive bool) (uintptr, bool) {
	if state.manager == 0 {
		var manager uintptr
		if done, _, _ := procAuthzInitializeResourceManager.Call(authzRMFlagNoAudit, 0, 0, 0, 0,
			uintptr(unsafe.Pointer(&manager))); done == 0 {
			return 0, false
		}
		state.manager = manager
	}
	key := account.String()
	if interactive {
		key = "interactive:" + key
	}
	if kept, ok := state.contexts[key]; ok {
		if time.Since(kept.at) < contextMaxAge {
			return kept.handle, true
		}
		_, _, _ = procAuthzFreeContext.Call(kept.handle)
		delete(state.contexts, key)
	}
	// The identifier is a LUID passed by value: two words on a 32-bit build.
	var handle, done uintptr
	if unsafe.Sizeof(uintptr(0)) == 4 {
		done, _, _ = procAuthzInitializeContextFromSid.Call(0, uintptr(unsafe.Pointer(account)), state.manager, 0, 0, 0, 0,
			uintptr(unsafe.Pointer(&handle)))
	} else {
		done, _, _ = procAuthzInitializeContextFromSid.Call(0, uintptr(unsafe.Pointer(account)), state.manager, 0, 0, 0,
			uintptr(unsafe.Pointer(&handle)))
	}
	if done == 0 {
		return 0, false
	}
	if interactive {
		extended, ok := interactiveContext(handle)
		_, _, _ = procAuthzFreeContext.Call(handle)
		if !ok {
			return 0, false
		}
		handle = extended
	}
	if state.contexts == nil {
		state.contexts = map[string]clientContext{}
	}
	state.contexts[key] = clientContext{handle: handle, at: time.Now()}
	return handle, true
}
