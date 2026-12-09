// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisehooks

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

// errWinMutexBusy reports that the named mutex already exists, so another holder (in
// this process or another one) has it.
var errWinMutexBusy = errors.New("named mutex is already held")

// errWinMutexTimeout reports that the named mutex stayed held for winMutexAcquire's whole wait.
var errWinMutexTimeout = errors.New("named mutex stayed held for the whole wait")

// winMutexTryAcquire creates the named mutex as its first owner, without waiting. It
// returns errWinMutexBusy when the mutex already exists.
//
// Only the OS thread that owns a Windows mutex can release it, and Go can move
// a goroutine to another thread at any blocking call. So one goroutine, locked
// to its OS thread for the whole hold, creates, releases and closes the mutex;
// release only asks it to and waits for the result. Release may be called from
// any goroutine, more than once.
func winMutexTryAcquire(name string, attrs *windows.SecurityAttributes) (release func() error, err error) {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, fmt.Errorf("encode mutex name: %w", err)
	}
	acquired := make(chan error, 1)
	releaseRequested := make(chan struct{})
	released := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		handle, err := windows.CreateMutex(attrs, true, namePtr)
		if err != nil {
			if handle != 0 {
				_ = windows.CloseHandle(handle)
			}
			runtime.UnlockOSThread()
			if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
				err = errWinMutexBusy
			}
			acquired <- err
			return
		}
		acquired <- nil
		<-releaseRequested
		if err := windows.ReleaseMutex(handle); err != nil {
			_ = windows.CloseHandle(handle)
			// Exit still locked: Go ends this thread and Windows marks the
			// mutex abandoned, so a waiter gets it now, not at process exit.
			released <- fmt.Errorf("release mutex: %w", err)
			return
		}
		runtime.UnlockOSThread()
		released <- windows.CloseHandle(handle)
	}()
	if err := <-acquired; err != nil {
		return nil, err
	}
	var once sync.Once
	var releaseErr error
	return func() error {
		once.Do(func() {
			close(releaseRequested)
			releaseErr = <-released
		})
		return releaseErr
	}, nil
}

// winMutexAcquire opens the named mutex, creating it when it does not exist, and
// waits up to timeout to own it. abandoned reports that the previous owner's
// thread ended without releasing it; the caller owns it either way. Release
// has winMutexTryAcquire's contract: one locked goroutine owns the mutex for the
// whole hold, and release may be called from any goroutine, more than once.
func winMutexAcquire(name string, attrs *windows.SecurityAttributes, timeout time.Duration) (release func() error, abandoned bool, err error) {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, false, fmt.Errorf("encode mutex name: %w", err)
	}
	type acquireResult struct {
		abandoned bool
		err       error
	}
	acquired := make(chan acquireResult, 1)
	releaseRequested := make(chan struct{})
	released := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		handle, err := windows.CreateMutex(attrs, false, namePtr)
		if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			if handle != 0 {
				_ = windows.CloseHandle(handle)
			}
			runtime.UnlockOSThread()
			acquired <- acquireResult{err: err}
			return
		}
		// A bounded wait: a non-positive timeout polls once, and a huge one
		// stops short of INFINITE instead of wrapping.
		wait := uint32(windows.INFINITE - 1)
		if timeout <= 0 {
			wait = 0
		} else if timeout < time.Duration(wait)*time.Millisecond {
			wait = uint32(timeout / time.Millisecond)
		}
		event, err := windows.WaitForSingleObject(handle, wait)
		switch {
		case err != nil:
			_ = windows.CloseHandle(handle)
			runtime.UnlockOSThread()
			acquired <- acquireResult{err: fmt.Errorf("wait for mutex: %w", err)}
			return
		case event == windows.WAIT_OBJECT_0, event == windows.WAIT_ABANDONED:
			acquired <- acquireResult{abandoned: event == windows.WAIT_ABANDONED}
		default:
			_ = windows.CloseHandle(handle)
			runtime.UnlockOSThread()
			acquired <- acquireResult{err: errWinMutexTimeout}
			return
		}
		<-releaseRequested
		if err := windows.ReleaseMutex(handle); err != nil {
			_ = windows.CloseHandle(handle)
			// Exit still locked, as in winMutexTryAcquire.
			released <- fmt.Errorf("release mutex: %w", err)
			return
		}
		runtime.UnlockOSThread()
		released <- windows.CloseHandle(handle)
	}()
	result := <-acquired
	if result.err != nil {
		return nil, false, result.err
	}
	var once sync.Once
	var releaseErr error
	return func() error {
		once.Do(func() {
			close(releaseRequested)
			releaseErr = <-released
		})
		return releaseErr
	}, result.abandoned, nil
}
