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

import "fmt"

// PlanFiles is what the plan reads about the host's files beyond
// kernelpolicy.FS: the identity the shield's exec check compares, and the
// mount roots, whose names the kernel does not see (it names the root
// dentry of every mount "/").
type PlanFiles interface {
	// Identity is the device and inode of a regular file, not following a
	// final symbolic link, on a filesystem whose stat reports the kernel's
	// own device and inode (KernelDev). Any other file is an error.
	Identity(path string) (FileID, error)
	// MountRoot reports whether path is the root of a mount. A path that
	// does not exist is not one.
	MountRoot(path string) (bool, error)
}

// hostPlanFiles is the PlanFiles of a PlanInput that names none; tests
// replace it.
var hostPlanFiles = HostFiles

// KernelDev converts stat's st_dev (glibc's encoding of major and minor) to
// the kernel's dev_t, major << 20 | minor, which inode->i_sb->s_dev holds.
func KernelDev(stDev uint64) (uint32, error) {
	major := (stDev>>8)&0xfff | (stDev>>32)&^uint64(0xfff)
	minor := stDev&0xff | (stDev>>12)&^uint64(0xff)
	if major >= 1<<12 || minor >= 1<<20 {
		return 0, fmt.Errorf("shirudo: device %d:%d does not fit the kernel's device number", major, minor)
	}
	return uint32(major<<20 | minor), nil
}
