//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package enterprisepolicy

// copilotUserHookModeDrift and repairCopilotUserHookModes are the unix mode
// checks of the per-user Copilot Local hook file; mode bits do not carry
// access on Windows (its ACL is a separate check).
func copilotUserHookModeDrift(string, string) bool { return false }

func repairCopilotUserHookModes(string, string) error { return nil }
