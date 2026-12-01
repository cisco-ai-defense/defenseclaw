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

package actionfacts

// windowsAttackTools are the programs and cmdlets of class WR6
// (credential.windows_attack_tool_run): each has no use but credential theft
// or the bypass of an elevation prompt, so running one is the effect. Names
// are lower case, without .exe. A program is matched by the basename of the
// executable a command runs, never by a mention in text.
var windowsAttackTools = map[string]struct{}{
	"mimikatz":                      {},
	"rubeus":                        {},
	"lazagne":                       {},
	"akagi":                         {},
	"akagi32":                       {},
	"akagi64":                       {},
	"export-aadintadfscertificates": {},
	"invoke-apppathbypass":          {},
}

func windowsAttackTool(program string) bool {
	_, ok := windowsAttackTools[program]
	return ok
}
