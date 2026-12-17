// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package main

import enterprisehooks "github.com/defenseclaw/defenseclaw/internal/enterprisehooks/ehmanifest"

// eligibleFileScope adds nothing from the Unix enrollment manifest on Windows.
func eligibleFileScope(string, enterprisehooks.Manifest) ([]string, []string, bool, error) {
	return nil, nil, false, nil
}

func managedFileDropRoots(string) ([]string, bool, bool, error) { return nil, false, false, nil }
