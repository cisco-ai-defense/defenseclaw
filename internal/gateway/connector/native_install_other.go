//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package connector

import "os"

func canonicalNativeWindowsInstallRoot() string {
	return ""
}

func canonicalStandaloneWindowsHookBinary() string {
	return ""
}

func standaloneWindowsHookLaunchImages() []string {
	return nil
}

func canonicalNativeWindowsHookBinary() string {
	return ""
}

func canonicalNativeWindowsInstalledHookBinary() string {
	return ""
}

func canonicalNativeWindowsInstalledGatewayBinary() string {
	return ""
}

func nativeWindowsPathHasNoReparsePoints(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&os.ModeSymlink == 0
}

func managedWindowsEmergencyLatchPath(_ string) string {
	return ""
}
