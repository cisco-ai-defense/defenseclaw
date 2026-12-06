// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"errors"
	"io/fs"
	"strings"
)

const AppArmorUserNSRestrictionPath = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"

type AppArmorUserNSState uint8

const (
	AppArmorUserNSAbsent AppArmorUserNSState = iota
	AppArmorUserNSOff
	AppArmorUserNSOn
)

// ReadAppArmorUserNSState gives doctor and launch the same closed reading.
// A missing kernel control is a supported non-AppArmor host; an unreadable or
// unrecognized control is never interpreted as restriction off.
func ReadAppArmorUserNSState(read func(string) ([]byte, error)) (AppArmorUserNSState, error) {
	if read == nil {
		return 0, errors.New("AppArmor user namespace restriction reader is unavailable")
	}
	data, err := read(AppArmorUserNSRestrictionPath)
	if errors.Is(err, fs.ErrNotExist) {
		return AppArmorUserNSAbsent, nil
	}
	if err != nil {
		return 0, errors.New("AppArmor user namespace restriction cannot be read safely")
	}
	switch strings.TrimSpace(string(data)) {
	case "0":
		return AppArmorUserNSOff, nil
	case "1":
		return AppArmorUserNSOn, nil
	default:
		return 0, errors.New("AppArmor user namespace restriction is invalid")
	}
}
