// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package shirudo

import (
	"errors"
	"hash/fnv"
	"testing"
)

// testDev is device 8:1 in the kernel's encoding.
const testDev = 8<<20 | 1

// fakeFiles models the host's files for plans: every path is a distinct
// file on device 8:1 unless ids names it (a hard link shares an id), and
// mounts lists the mount roots.
type fakeFiles struct {
	ids    map[string]FileID
	mounts map[string]bool
	err    error
}

func pathID(file string) FileID {
	h := fnv.New64a()
	h.Write([]byte(file))
	return FileID{Dev: testDev, Ino: h.Sum64() | 1}
}

func (f fakeFiles) Identity(file string) (FileID, error) {
	if f.err != nil {
		return FileID{}, f.err
	}
	if id, ok := f.ids[file]; ok {
		return id, nil
	}
	return pathID(file), nil
}

func (f fakeFiles) MountRoot(file string) (bool, error) {
	if f.err != nil {
		return false, f.err
	}
	return f.mounts[file], nil
}

// Plans in tests read fakeFiles unless they name their own Files.
func init() { hostPlanFiles = func() PlanFiles { return fakeFiles{} } }

// newEncodeDev is the kernel's new_encode_dev: what stat reports as st_dev.
func newEncodeDev(major, minor uint64) uint64 {
	return minor&0xff | major<<8 | (minor&^0xff)<<12
}

func TestKernelDev(t *testing.T) {
	for _, c := range []struct{ major, minor uint64 }{{8, 1}, {259, 3}, {0, 44}, {7, 0x12345}, {4095, 1<<20 - 1}} {
		got, err := KernelDev(newEncodeDev(c.major, c.minor))
		if err != nil || uint64(got) != c.major<<20|c.minor {
			t.Errorf("%d:%d -> %#x, %v; want %#x", c.major, c.minor, got, err, c.major<<20|c.minor)
		}
	}
	// glibc's 64-bit st_dev holds majors over 12 bits, which dev_t cannot.
	if _, err := KernelDev(1 << 44); err == nil {
		t.Error("a major over 12 bits was accepted")
	}
}

var errFakeFiles = errors.New("fake files unreadable")

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}
