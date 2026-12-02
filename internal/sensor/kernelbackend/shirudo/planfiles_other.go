//go:build !linux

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

import "errors"

// HostFiles reads files on Linux only: Shirudo is Linux only.
func HostFiles() PlanFiles { return otherFiles{} }

type otherFiles struct{}

var errLinuxOnly = errors.New("shirudo: the agent shield plan reads Linux hosts only")

func (otherFiles) Identity(string) (FileID, error) { return FileID{}, errLinuxOnly }
func (otherFiles) MountRoot(string) (bool, error)  { return false, errLinuxOnly }
