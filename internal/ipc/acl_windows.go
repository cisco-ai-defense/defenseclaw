// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package ipc

import (
	"golang.org/x/sys/windows"

	"github.com/defenseclaw/defenseclaw/internal/ipc/securedlisten"
)

type aclObjectClass = securedlisten.ACLObjectClass

const (
	aclObjectDirectory  = securedlisten.ACLObjectDirectory
	aclObjectSocketFile = securedlisten.ACLObjectSocketFile
)

func applyBaselineIPCACL(path string, class aclObjectClass) error {
	return securedlisten.ApplyBaselineIPCACL(path, class)
}

func applyBaselineIPCACLEntries(path string, entries []windows.EXPLICIT_ACCESS) error {
	return securedlisten.ApplyBaselineIPCACLEntries(path, entries)
}

func applyGatewayOnlyIPCACL(path string, class aclObjectClass) error {
	return securedlisten.ApplyGatewayOnlyIPCACL(path, class)
}

func gatewayOnlyIPCACEsForGatewaySID(gatewaySID *windows.SID) ([]windows.EXPLICIT_ACCESS, error) {
	return securedlisten.GatewayOnlyIPCACEsForGatewaySID(gatewaySID)
}

func baselineIPCACEs(class aclObjectClass) ([]windows.EXPLICIT_ACCESS, error) {
	return securedlisten.BaselineIPCACEs(class)
}

func baselineIPCACEsForGatewaySID(class aclObjectClass, gatewaySID *windows.SID) ([]windows.EXPLICIT_ACCESS, error) {
	return securedlisten.BaselineIPCACEsForGatewaySID(class, gatewaySID)
}

func sidIsNTService(sid *windows.SID) bool {
	return securedlisten.SIDIsNTService(sid)
}
