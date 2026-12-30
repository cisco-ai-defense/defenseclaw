// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package unixidentity

import (
	"fmt"
	"strconv"
	"strings"
)

// Account is one resolved user account.
type Account struct {
	Name  string
	UID   int
	GID   int // primary group
	Gecos string
	Home  string
	Shell string
}

const (
	maxNameLength  = 256
	maxFieldLength = 4096
)

// ParsePasswdLine strictly parses one passwd(5) entry
// (name:passwd:uid:gid:gecos:home:shell).
func ParsePasswdLine(line string) (Account, error) {
	line = strings.TrimRight(line, "\r\n")
	fields := strings.Split(line, ":")
	if len(fields) != 7 {
		return Account{}, fmt.Errorf("unixidentity: passwd entry has %d fields, want 7", len(fields))
	}
	name := fields[0]
	if err := validName(name); err != nil {
		return Account{}, err
	}
	uid, err := parseID(fields[2], "uid")
	if err != nil {
		return Account{}, err
	}
	gid, err := parseID(fields[3], "gid")
	if err != nil {
		return Account{}, err
	}
	for _, value := range fields[4:] {
		if len(value) > maxFieldLength || strings.ContainsRune(value, 0) {
			return Account{}, fmt.Errorf("unixidentity: passwd entry for %q has an oversized or malformed field", name)
		}
	}
	return Account{Name: name, UID: uid, GID: gid, Gecos: fields[4], Home: fields[5], Shell: fields[6]}, nil
}

func validName(name string) error {
	if name == "" || len(name) > maxNameLength {
		return fmt.Errorf("unixidentity: account or group name has invalid length")
	}
	for _, r := range name {
		if r < 0x21 || r == 0x7f || r == ':' || r == ',' || r == '/' {
			return fmt.Errorf("unixidentity: account or group name %q contains a forbidden character", name)
		}
	}
	return nil
}

func parseID(raw, label string) (int, error) {
	if raw == "" || len(raw) > 10 {
		return 0, fmt.Errorf("unixidentity: invalid %s %q", label, raw)
	}
	for _, r := range raw {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("unixidentity: invalid %s %q", label, raw)
		}
	}
	value, err := strconv.ParseUint(raw, 10, 32)
	if err != nil || value > 4294967294 {
		return 0, fmt.Errorf("unixidentity: %s %q is out of range", label, raw)
	}
	return int(value), nil
}
