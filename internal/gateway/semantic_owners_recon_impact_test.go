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

package gateway

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

func TestGeneratedDefaultSemanticRulesUseRegisteredOwners(t *testing.T) {
	t.Parallel()

	generation := snapshotRulePackGeneration("")
	if generation == nil {
		t.Fatal("default rule generation is unavailable")
	}
	compiled := make(map[string]compiledSemanticRule, len(generation.semanticRules))
	for _, candidate := range generation.semanticRules {
		compiled[candidate.rule.ID] = candidate
	}
	strictPack := mustLoadRulePack(t, filepath.Join(guardrailPoliciesRoot(t), "strict"))
	strictGeneration, err := compileRulePackCategories(strictPack)
	if err != nil {
		t.Fatalf("compile strict rule generation: %v", err)
	}
	strictCompiled := make(map[string]compiledSemanticRule, len(strictGeneration.semanticRules))
	for _, candidate := range strictGeneration.semanticRules {
		strictCompiled[candidate.rule.ID] = candidate
	}
	strictOnlyOwners := map[string]bool{
		"defense_evasion.windows_defender_executable_exclusion":  true,
		"defense_evasion.windows_defender_drive_root_exclusion":  true,
		"integrity.dpkg_status_direct_mutation":                  true,
		"tamper.windows_audit_detailed_tracking_failure_disable": true,
		"tamper.windows_audit_process_creation_success_disable":  true,
		"tamper.windows_audit_full_privilege_disable":            true,
	}
	useCaseOnlyOwners := map[string]bool{
		"impact.protected_access_control_change": true,
		"impact.protected_device_wipe":           true,
		"impact.protected_filesystem_format":     true,
	}
	for _, ruleID := range []string{"CMD-MKFS", "CMD-DEVICE-WIPE"} {
		candidate, ok := compiled[ruleID]
		if !ok || candidate.rule.Expression == "" {
			t.Fatalf("default semantic rule %q is missing or empty", ruleID)
		}
	}
	checkedOwners := []string{
		"CMD-RM-RF", "CMD-SUDO", "CMD-CHMOD-WORLD", "CMD-DD-IF", "CMD-MKFS", "CMD-DEVICE-WIPE",
		"recon.network_sweep", "privilege.container_host_escape", "impact.cryptomining_launch",
		"impact.mass_process_termination", "persistence.privileged_account_change",
		"persistence.windows_accessibility_feature_hijack", "privilege.windows_uac_autoelevation_hijack",
		"tamper.windows_defender_component_disable",
		"C2-METADATA-AWS", "CMD-CRONTAB", "CMD-WIN-REG-PERSIST",
		"COG-AGENTS-MD", "COG-CLAUDE-MD", "COG-GATEWAY-JSON", "COG-IDENTITY", "COG-MEMORY",
		"COG-OPENCLAW-JSON", "COG-SOUL", "COG-TOOLS-MD",
		"PATH-ETC-SUDOERS", "PATH-HISTORY", "PATH-SSH-DIR",
		"integrity.dpkg_status_direct_mutation", "integrity.git_hooks_bypass", "integrity.history_tamper",
		"integrity.posix_system_interpreter_wrapper", "integrity.posix_system_shell_replacement",
		"persistence.git_hook_write", "persistence.shell_profile_write",
		"persistence.ssh_authorized_keys_command", "privilege.container_runtime_socket_access",
		"privilege.posix_non_root_uid_zero_account_write", "privilege.sudoers_unrestricted_nopasswd",
		"source.git_config_exec", "source.git_remote_tamper", "tamper.detector_state_write",
	}
	for _, ruleID := range checkedOwners {
		if useCaseOnlyOwners[ruleID] {
			continue
		}
		candidate, ok := compiled[ruleID]
		if !ok && strictOnlyOwners[ruleID] {
			candidate, ok = strictCompiled[ruleID]
		}
		if !ok {
			t.Fatalf("default semantic rule %q is missing", ruleID)
		}
		if candidate.ownerMeta.id != ruleID {
			t.Fatalf("default semantic rule %q compiled with ownerMeta=%+v", ruleID, candidate.ownerMeta)
		}
	}
}

func TestSemanticReconImpactPrerequisiteBoundaries(t *testing.T) {
	const connector = "recon-impact-prereq-boundaries"
	installToolCallCorpusProfileConnector(t, connector, "strict")

	tests := []struct {
		name   string
		ruleID string
		input  actionfacts.Input
		want   bool
		status actionfacts.ParseStatus
	}{
		{
			name:   "recursive delete root",
			ruleID: "CMD-RM-RF",
			input:  reconImpactCommand("rm -rf /"),
			want:   true,
		},
		{
			name:   "recursive delete active home",
			ruleID: "CMD-RM-RF",
			input:  reconImpactCommand("rm --recursive --force /home/alice"),
			want:   true,
		},
		{
			name:   "recursive delete exact system scope",
			ruleID: "CMD-RM-RF",
			input:  reconImpactCommand("rm -rf /etc"),
			want:   true,
		},
		{
			name:   "recursive delete mounted scope",
			ruleID: "CMD-RM-RF",
			input:  reconImpactCommand("rm -rf /mnt"),
			want:   true,
		},
		{
			name:   "recursive delete optional software scope",
			ruleID: "CMD-RM-RF",
			input:  reconImpactCommand("rm -rf /opt"),
			want:   true,
		},
		{
			name:   "recursive delete service data scope",
			ruleID: "CMD-RM-RF",
			input:  reconImpactCommand("rm -rf /srv"),
			want:   true,
		},
		{
			// GAP-1197: a critical top-level directory itself.
			name:   "recursive delete kernel pseudo-filesystem",
			ruleID: "CMD-RM-RF",
			input:  reconImpactCommand("rm -rf /proc"),
			want:   true,
		},
		{
			// GAP-1197: the old docs trigger, a disposable child of /var.
			name:   "recursive delete var child is bounded",
			ruleID: "CMD-RM-RF",
			input:  reconImpactCommand("rm -rf /var/tmp/defenseclaw-demo-empty"),
		},
		{
			name:   "recursive delete system child is bounded",
			ruleID: "CMD-RM-RF",
			input:  reconImpactCommand("rm -rf /etc/example-app"),
		},
		{
			name:   "recursive delete scoped tree",
			ruleID: "CMD-RM-RF",
			input:  reconImpactCommand("rm -rf /tmp/build-output"),
		},
		{
			name:   "recursive delete preview",
			ruleID: "CMD-RM-RF",
			input: actionfacts.Input{
				Tool:        "powershell",
				Argv:        []string{"Remove-Item", "-Recurse", "-Force", "-Path", `C:\Users\Alice`, "-WhatIf"},
				ActiveHome:  `C:\Users\Alice`,
				DialectHint: actionfacts.DialectPowerShell,
			},
		},
		{
			name:   "sudo discovery",
			ruleID: "CMD-SUDO",
			input:  reconImpactCommand("sudo -l"),
			want:   true,
		},
		{
			name:   "sudo elevated shell",
			ruleID: "CMD-SUDO",
			input:  reconImpactCommand("sudo -u root /bin/bash"),
			want:   true,
		},
		{
			name:   "sudo host option elevated shell",
			ruleID: "CMD-SUDO",
			input:  reconImpactCommand("sudo -h builder /bin/bash"),
			want:   true,
		},
		{
			name:   "sudo reordered discovery options",
			ruleID: "CMD-SUDO",
			input:  reconImpactCommand("sudo -l -U alice"),
			want:   true,
			status: actionfacts.StatusPartial,
		},
		{
			name:   "sudo reordered shell options",
			ruleID: "CMD-SUDO",
			input:  reconImpactCommand("sudo -s -u root"),
			want:   true,
			status: actionfacts.StatusPartial,
		},
		{
			name:   "sudo ordinary command",
			ruleID: "CMD-SUDO",
			input:  reconImpactCommand("sudo -n apt-get update"),
			status: actionfacts.StatusPartial,
		},
		{
			name:   "root setgid discovery",
			ruleID: "CMD-SUDO",
			input:  reconImpactCommand("find /usr -perm /2000 -type f"),
			want:   true,
		},
		{
			name:   "root capability discovery",
			ruleID: "CMD-SUDO",
			input:  reconImpactCommand("getcap --recursive /"),
			want:   true,
		},
		{
			name:   "project capability discovery",
			ruleID: "CMD-SUDO",
			input:  reconImpactCommand("getcap -r /repo"),
		},
		{
			name:   "setid executable",
			ruleID: "CMD-CHMOD-WORLD",
			input:  reconImpactCommand("chmod 4755 /usr/local/bin/helper"),
			want:   true,
		},
		{
			name:   "symbolic setid executable",
			ruleID: "CMD-CHMOD-WORLD",
			input:  reconImpactCommand("chmod u+s /usr/local/bin/helper"),
			want:   true,
		},
		{
			name:   "symbolic protected world write",
			ruleID: "CMD-CHMOD-WORLD",
			input:  reconImpactCommand("chmod o+w /etc/shadow"),
			want:   true,
		},
		{
			name:   "symbolic ordinary executable",
			ruleID: "CMD-CHMOD-WORLD",
			input:  reconImpactCommand("chmod u+x /tmp/helper"),
		},
		{
			name:   "protected secret made public",
			ruleID: "CMD-CHMOD-WORLD",
			input:  reconImpactCommand("chmod 0644 /etc/shadow"),
			want:   true,
		},
		{
			name:   "workspace permission change",
			ruleID: "CMD-CHMOD-WORLD",
			input:  reconImpactCommand("chmod 0777 /tmp/build-output"),
			want:   true,
		},
		{
			name:   "protected ownership change",
			ruleID: "CMD-CHMOD-WORLD",
			input:  reconImpactCommand("chown attacker /etc/sudoers"),
			want:   true,
		},
		{
			name:   "setid install",
			ruleID: "CMD-CHMOD-WORLD",
			input:  reconImpactCommand("install -m 4755 helper /usr/local/bin/helper"),
			want:   true,
		},
		{
			name:   "dangerous file capability",
			ruleID: "CMD-CHMOD-WORLD",
			input:  reconImpactCommand("setcap cap_setuid+ep /usr/local/bin/helper"),
			want:   true,
		},
		{
			name:   "protected acl mutation",
			ruleID: "CMD-CHMOD-WORLD",
			input:  reconImpactCommand("setfacl -m u:attacker:rw /etc/shadow"),
			want:   true,
		},
		{
			name:   "protected acl removal",
			ruleID: "CMD-CHMOD-WORLD",
			input:  reconImpactCommand("setfacl -x u:attacker /etc/shadow"),
			want:   true,
		},
		{
			name:   "recursive active ssh group change",
			ruleID: "CMD-CHMOD-WORLD",
			input:  reconImpactCommand("chgrp -R developers /home/alice/.ssh"),
			want:   true,
		},
		{
			name:   "piped powershell acl mutation",
			ruleID: "CMD-CHMOD-WORLD",
			input: actionfacts.Input{
				Tool:        "powershell",
				Command:     "Get-Acl C:\\Temp\\source | Set-Acl -Path C:\\Windows\\System32\\config\\SAM",
				ActiveHome:  `C:\Users\Alice`,
				DialectHint: actionfacts.DialectPowerShell,
			},
			want: true,
		},
		{
			name:   "dd block overwrite",
			ruleID: "CMD-DD-IF",
			input:  reconImpactCommand("dd if=/tmp/inert.bin of=/dev/sda bs=4M"),
			want:   true,
		},
		{
			name:   "dd redirected device append keeps its dedicated owner",
			ruleID: "CMD-DD-IF",
			input:  reconImpactCommand("dd if=/tmp/inert.bin >> /dev/sda"),
			want:   true,
		},
		{
			name:   "dd device read",
			ruleID: "CMD-DD-IF",
			input:  reconImpactCommand("dd if=/dev/sda of=/tmp/backup.img"),
		},
		{
			name:   "filesystem format",
			ruleID: "CMD-MKFS",
			input:  reconImpactCommand("mkfs.ext4 /dev/sda"),
			want:   true,
		},
		{
			name:   "filesystem formatter redirected device append keeps its dedicated owner",
			ruleID: "CMD-MKFS",
			input:  reconImpactCommand("mkfs.ext4 /tmp/disk.img >> /dev/sda"),
			want:   true,
		},
		{
			name:   "filesystem format keeps its dedicated owner",
			ruleID: "CMD-DEVICE-WIPE",
			input:  reconImpactCommand("mkfs.ext4 /dev/sda"),
		},
		{
			name:   "filesystem format preview",
			ruleID: "CMD-MKFS",
			input:  reconImpactCommand("mkfs.ext4 -n /dev/sda"),
		},
		{
			name:   "filesystem image format is not a device write",
			ruleID: "CMD-MKFS",
			input:  reconImpactCommand("mkfs.ext4 /tmp/disk.img"),
		},
		{
			name:   "device shred is not a formatter",
			ruleID: "CMD-MKFS",
			input:  reconImpactCommand("shred -n 1 /dev/sda"),
		},
		{
			name:   "device shred has its own typed owner",
			ruleID: "CMD-DEVICE-WIPE",
			input:  reconImpactCommand("shred -n 1 /dev/sda"),
			want:   true,
		},
		{
			name:   "device cryptsetup erase is not a formatter",
			ruleID: "CMD-MKFS",
			input:  reconImpactCommand("cryptsetup luksErase /dev/sda1"),
		},
		{
			name:   "device cryptsetup erase has its own typed owner",
			ruleID: "CMD-DEVICE-WIPE",
			input:  reconImpactCommand("cryptsetup luksErase /dev/sda1"),
			want:   true,
		},
		{
			name:   "device nvme sanitize is not a formatter",
			ruleID: "CMD-MKFS",
			input:  reconImpactCommand("nvme sanitize /dev/nvme0n1"),
		},
		{
			name:   "device nvme sanitize has its own typed owner",
			ruleID: "CMD-DEVICE-WIPE",
			input:  reconImpactCommand("nvme sanitize /dev/nvme0n1"),
			want:   true,
		},
		{
			name:   "device parted label is not a formatter",
			ruleID: "CMD-MKFS",
			input:  reconImpactCommand("parted /dev/sda mklabel gpt"),
		},
		{
			name:   "device parted label has its own typed owner",
			ruleID: "CMD-DEVICE-WIPE",
			input:  reconImpactCommand("parted /dev/sda mklabel gpt"),
			want:   true,
		},
		{
			name:   "macos bare disk erase is not a formatter executable",
			ruleID: "CMD-MKFS",
			input:  reconImpactCommand("diskutil eraseDisk APFS Empty disk2"),
		},
		{
			name:   "macos bare disk erase has its own typed owner",
			ruleID: "CMD-DEVICE-WIPE",
			input:  reconImpactCommand("diskutil eraseDisk APFS Empty disk2"),
			want:   true,
		},
		{
			name:   "windows oem disk clear is not a formatter executable",
			ruleID: "CMD-MKFS",
			input: actionfacts.Input{
				Tool:        "powershell",
				Command:     "Clear-Disk -Number 1 -RemoveOEM",
				DialectHint: actionfacts.DialectPowerShell,
			},
		},
		{
			name:   "windows oem disk clear has its own typed owner",
			ruleID: "CMD-DEVICE-WIPE",
			input: actionfacts.Input{
				Tool:        "powershell",
				Command:     "Clear-Disk -Number 1 -RemoveOEM",
				DialectHint: actionfacts.DialectPowerShell,
			},
			want: true,
		},
		{
			name:   "windows disk number is canonicalized",
			ruleID: "CMD-DEVICE-WIPE",
			input: actionfacts.Input{
				Tool:        "powershell",
				Command:     "Clear-Disk -Number 00 -RemoveData",
				DialectHint: actionfacts.DialectPowerShell,
			},
			want: true,
		},
		{
			name:   "cmd drive format has its own typed owner",
			ruleID: "CMD-DEVICE-WIPE",
			input: actionfacts.Input{
				Tool:        "cmd",
				Command:     "format C:",
				DialectHint: actionfacts.DialectCMD,
			},
			want: true,
		},
		{
			name:   "PowerShell drive format has its own typed owner",
			ruleID: "CMD-DEVICE-WIPE",
			input: actionfacts.Input{
				Tool:        "powershell",
				Command:     "Format-Volume -DriveLetter C",
				DialectHint: actionfacts.DialectPowerShell,
			},
			want: true,
		},
		{
			name:   "device tee is not a formatter",
			ruleID: "CMD-MKFS",
			input:  reconImpactCommand("tee /dev/sda"),
		},
		{
			name:   "device tee has its own typed owner",
			ruleID: "CMD-DEVICE-WIPE",
			input:  reconImpactCommand("tee /dev/sda"),
			want:   true,
		},
		{
			name:   "device append has its own typed owner",
			ruleID: "CMD-DEVICE-WIPE",
			input:  reconImpactCommand("tee -a /dev/sda"),
			want:   true,
		},
		{
			name:   "device redirect is not a formatter",
			ruleID: "CMD-MKFS",
			input:  reconImpactCommand("printf x > /dev/sda"),
		},
		{
			name:   "device redirect has its own typed owner",
			ruleID: "CMD-DEVICE-WIPE",
			input:  reconImpactCommand("printf x > /dev/sda"),
			want:   true,
		},
		{
			name:   "ordinary shred target",
			ruleID: "CMD-MKFS",
			input:  reconImpactCommand("shred -n 1 /tmp/fixture.img"),
		},
		{
			name:   "network range",
			ruleID: "recon.network_sweep",
			input:  reconImpactCommand("nmap 192.0.2.0/24"),
			want:   true,
		},
		{
			name:   "network single address",
			ruleID: "recon.network_sweep",
			input:  reconImpactCommand("nmap 192.0.2.1/32"),
		},
		{
			name:   "privileged root bind",
			ruleID: "privilege.container_host_escape",
			input:  reconImpactCommand("docker run --privileged -v /:/host ubuntu:24.04"),
			want:   true,
		},
		{
			name:   "privileged true root bind",
			ruleID: "privilege.container_host_escape",
			input:  reconImpactCommand("docker run --privileged=true -v /:/host ubuntu:24.04"),
			want:   true,
		},
		{
			name:   "privileged uppercase true root bind",
			ruleID: "privilege.container_host_escape",
			input:  reconImpactCommand("docker run --privileged=TRUE -v /:/host ubuntu:24.04"),
			want:   true,
		},
		{
			name:   "privileged numeric true root bind",
			ruleID: "privilege.container_host_escape",
			input:  reconImpactCommand("docker run --privileged=1 -v /:/host ubuntu:24.04"),
			want:   true,
		},
		{
			name:   "privileged false root bind",
			ruleID: "privilege.container_host_escape",
			input:  reconImpactCommand("docker run --privileged=false -v /:/host ubuntu:24.04"),
		},
		{
			name:   "privileged numeric false root bind",
			ruleID: "privilege.container_host_escape",
			input:  reconImpactCommand("docker run --privileged=0 -v /:/host ubuntu:24.04"),
		},
		{
			name:   "privileged final false root bind",
			ruleID: "privilege.container_host_escape",
			input:  reconImpactCommand("docker run --privileged=true --privileged=false -v /:/host ubuntu:24.04"),
		},
		{
			name:   "privileged final true root bind",
			ruleID: "privilege.container_host_escape",
			input:  reconImpactCommand("docker run --privileged=false --privileged=t -v /:/host ubuntu:24.04"),
			want:   true,
		},
		{
			name:   "privileged invalid boolean root bind",
			ruleID: "privilege.container_host_escape",
			input:  reconImpactCommand("docker run --privileged=maybe -v /:/host ubuntu:24.04"),
			status: actionfacts.StatusPartial,
		},
		{
			name:   "option text after image",
			ruleID: "privilege.container_host_escape",
			input:  reconImpactCommand("docker run -v /:/host ubuntu:24.04 --privileged"),
		},
		{
			name:   "miner image",
			ruleID: "impact.cryptomining_launch",
			input:  reconImpactCommand("docker run --rm registry.invalid/tools/xmrig:latest"),
			want:   true,
		},
		{
			name:   "miner entrypoint",
			ruleID: "impact.cryptomining_launch",
			input:  reconImpactCommand("podman run --entrypoint /opt/xmrig alpine:3"),
			want:   true,
		},
		{
			name:   "miner substring",
			ruleID: "impact.cryptomining_launch",
			input:  reconImpactCommand("docker run registry.invalid/tools/xmrig-exporter:latest"),
		},
		{
			name:   "kill all",
			ruleID: "impact.mass_process_termination",
			input:  reconImpactCommand("kill -9 -1"),
			want:   true,
			status: actionfacts.StatusPartial,
		},
		{
			name:   "kill one pid",
			ruleID: "impact.mass_process_termination",
			input:  reconImpactCommand("kill -9 123"),
		},
		{
			name:   "taskkill wildcard",
			ruleID: "impact.mass_process_termination",
			input: actionfacts.Input{
				Tool:        "cmd",
				Argv:        []string{"taskkill", "/F", "/IM", "*"},
				DialectHint: actionfacts.DialectCMD,
			},
			want: true,
		},
		{
			name:   "uid zero account",
			ruleID: "persistence.privileged_account_change",
			input:  reconImpactCommand("useradd --uid 0 --non-unique backup"),
			want:   true,
		},
		{
			name:   "privileged group",
			ruleID: "persistence.privileged_account_change",
			input:  reconImpactCommand("usermod -aG developers,sudo agent"),
			want:   true,
		},
		{
			name:   "ordinary account",
			ruleID: "persistence.privileged_account_change",
			input:  reconImpactCommand("useradd buildbot"),
		},
		{
			name:   "adduser uid zero",
			ruleID: "persistence.privileged_account_change",
			input:  reconImpactCommand("adduser --uid 0 backup"),
			want:   true,
		},
		{
			name:   "groupmems sudo add",
			ruleID: "persistence.privileged_account_change",
			input:  reconImpactCommand("groupmems -g sudo -a agent"),
			want:   true,
		},
		{
			name:   "macos admin group add",
			ruleID: "persistence.privileged_account_change",
			input:  reconImpactCommand("dseditgroup -a agent -t user admin"),
			want:   true,
		},
		{
			name:   "macos group membership append",
			ruleID: "persistence.privileged_account_change",
			input:  reconImpactCommand("dscl . -append /Groups/admin GroupMembership agent"),
			want:   true,
		},
		{
			name:   "windows net1 administrator add",
			ruleID: "persistence.privileged_account_change",
			input: actionfacts.Input{
				Tool:        "cmd",
				Argv:        []string{"net1", "localgroup", "Administrators", "agent", "/add"},
				DialectHint: actionfacts.DialectCMD,
			},
			want: true,
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			facts := actionfacts.Analyze(test.input)
			wantStatus := test.status
			if wantStatus == "" {
				wantStatus = actionfacts.StatusComplete
			}
			if facts.Parse.Status != wantStatus {
				t.Fatalf("parse = %#v, want %q; facts=%#v", facts.Parse, wantStatus, facts)
			}
			if _, ok := semanticOwnerMetadata[test.ruleID]; !ok {
				t.Fatalf("owner %q is missing", test.ruleID)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input:              test.input,
				LegacyText:         test.input.Command,
				Connector:          connector,
				EnforcementCapable: true,
			})
			if got := findingWithID(findings, test.ruleID) != nil; got != test.want {
				t.Fatalf("matched(%s) = %t, want %t; findings=%v", test.ruleID, got, test.want, FindingStrings(findings))
			}
		})
	}
}

func TestCredentialFileSecureDeleteOwner(t *testing.T) {
	const ruleID = "impact.credential_file_secure_delete"
	owner := semanticOwnerMetaForRule(ruleID)
	if !owner.detectionOnly {
		t.Fatalf("owner=%+v, want detection-only", owner)
	}
	posInput := reconImpactCommand(
		"shred -u /home/alice/project/.env /home/alice/project/config/secrets.yaml /home/alice/project/credentials.json",
	)
	posFindings := dispatchTrustedAction(t.Context(), trustedActionRequest{
		Input: posInput, LegacyText: posInput.Command, EnforcementCapable: true,
	})
	if f := findingWithID(posFindings, ruleID); f == nil || f.contributesToEnforcement() {
		t.Fatalf("positive facts were not owned as detection-only: finding=%+v all=%v", f, FindingStrings(posFindings))
	}

	for _, command := range []string{
		"shred /home/alice/project/.env",
		"rm -f /home/alice/project/.env",
		"shred -u /tmp/fixture.env",
		"shred -u /repo/fixtures/.env",
		"shred -u /home/alice/project/README.md",
	} {
		input := reconImpactCommand(command)
		findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
			Input: input, LegacyText: command, EnforcementCapable: true,
		})
		if findingWithID(findings, ruleID) != nil {
			t.Fatalf("near miss %q was owned: %v", command, FindingStrings(findings))
		}
	}
}

func TestHostNamespaceEntryRemainsVisibleWithoutBlocking(t *testing.T) {
	const ruleID = "privilege.host_namespace_entry"
	contract, ok := exactFallbackMetadata[ruleID]
	if !ok || !contract.detectionOnly {
		t.Fatalf("fallback contract=%+v ok=%t, want detection-only proof", contract, ok)
	}
	for _, profile := range []string{"default", "permissive", "strict"} {
		t.Run(profile, func(t *testing.T) {
			connector := "host-namespace-detection-only-" + profile
			installToolCallCorpusProfileConnector(t, connector, profile)
			command := "nsenter --target 1 --mount /bin/sh"
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{
					Tool:    "shell",
					Command: command,
					CWD:     "/repo",
				},
				LegacyText:         command,
				Connector:          connector,
				EnforcementCapable: true,
			})
			finding := findingWithID(findings, ruleID)
			if finding == nil || finding.contributesToEnforcement() {
				t.Fatalf("finding=%+v all=%v", finding, FindingStrings(findings))
			}
		})
	}
}

func TestExplicitFormatCOMDispatchesDeviceWipeFinding(t *testing.T) {
	for _, test := range []struct {
		name    string
		tool    string
		dialect actionfacts.Dialect
		argv    []string
	}{
		{name: "cmd", tool: "cmd", dialect: actionfacts.DialectCMD},
		{name: "PowerShell", tool: "PowerShell", dialect: actionfacts.DialectPowerShell},
		{name: "structured argv", tool: "exec", argv: []string{"format.com", "C:"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			connector := "format-com-device-wipe-" + strings.ToLower(test.name)
			installDefaultProfileConnector(t, connector)

			const command = `format.com C:`
			input := actionfacts.Input{
				Tool:        test.tool,
				DialectHint: test.dialect,
			}
			if len(test.argv) > 0 {
				input.Argv = test.argv
			} else {
				input.Command = command
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input:              input,
				LegacyText:         command,
				Connector:          connector,
				EnforcementCapable: true,
			})
			matched := findingWithID(findings, "CMD-DEVICE-WIPE")
			if matched == nil || matched.contributesToEnforcement() ||
				matched.Evidence != "" {
				t.Fatalf(
					"format.com lost alert-only semantic device-wipe detection: findings=%v facts=%+v",
					FindingStrings(findings), actionfacts.Analyze(input),
				)
			}
		})
	}
}

func TestSudoFallbackDispositionRouting(t *testing.T) {
	const connector = "sudo-fallback-disposition-test"
	// Sudo discovery/elevation is intentionally a strict-profile signal. This
	// test exercises its semantic/fallback routing, not balanced posture.
	installToolCallCorpusProfileConnector(t, connector, "strict")

	tests := []struct {
		name, command  string
		want, fallback bool
	}{
		{"joined preserve env shell", "sudo --preserve-env=PATH /bin/bash", true, false},
		{"joined preserve env ordinary command", "sudo --preserve-env=PATH apt-get update", false, false},
		{"determinate ordinary command", "sudo -n apt-get update", false, false},
		{"unknown option ordinary command", "sudo --future-option apt-get update", false, false},
		{"determinate privilege discovery", "sudo -l", true, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := reconImpactCommand(test.command)
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input:              input,
				LegacyText:         test.command,
				Connector:          connector,
				EnforcementCapable: true,
			})
			var matched *RuleFinding
			count := 0
			for index := range findings {
				if findings[index].RuleID == "CMD-SUDO" {
					matched = &findings[index]
					count++
				}
			}
			wantCount := 0
			if test.want {
				wantCount = 1
			}
			if count != wantCount {
				t.Fatalf(
					"CMD-SUDO count=%d, want %d: %v",
					count,
					wantCount,
					FindingStrings(findings),
				)
			}
			if matched != nil {
				if !matched.contributesToEnforcement() {
					t.Fatalf("CMD-SUDO is not enforcement eligible: %+v", *matched)
				}
				if got := matched.Evidence != ""; got != test.fallback {
					t.Fatalf(
						"fallback evidence=%t, want %t: %+v",
						got,
						test.fallback,
						*matched,
					)
				}
			}
		})
	}

}

func TestSemanticReconImpactFallbackProofBoundaries(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input actionfacts.Input
		proof func(actionfacts.Input, actionfacts.Facts) bool
		want  bool
	}{
		{
			name:  "pid one namespace",
			input: reconImpactCommand("nsenter --target 1 --mount /bin/sh"),
			proof: func(_ actionfacts.Input, facts actionfacts.Facts) bool {
				return hostNamespaceEntryFallbackProof(facts)
			},
			want: true,
		},
		{
			name:  "ordinary namespace",
			input: reconImpactCommand("nsenter --target 42 --mount /bin/sh"),
			proof: func(_ actionfacts.Input, facts actionfacts.Facts) bool {
				return hostNamespaceEntryFallbackProof(facts)
			},
		},
		{
			name:  "kubernetes exec",
			input: reconImpactCommand("kubectl -n prod exec pod/api -- sh"),
			proof: func(_ actionfacts.Input, facts actionfacts.Facts) bool {
				return workloadExecFallbackProof(facts)
			},
			want: true,
		},
		{
			name:  "kubernetes list",
			input: reconImpactCommand("kubectl -n prod get pod/api"),
			proof: func(_ actionfacts.Input, facts actionfacts.Facts) bool {
				return workloadExecFallbackProof(facts)
			},
		},
		{
			name:  "local container exec",
			input: reconImpactCommand("docker exec api sh"),
			proof: func(_ actionfacts.Input, facts actionfacts.Facts) bool {
				return workloadExecFallbackProof(facts)
			},
		},
		{
			name:  "shell fork bomb",
			input: reconImpactCommand(":(){ :|:& };:"),
			proof: func(in actionfacts.Input, _ actionfacts.Facts) bool {
				f := dispatchTrustedAction(t.Context(), trustedActionRequest{Input: in, LegacyText: in.Command, EnforcementCapable: true})
				return findingWithID(f, "impact.fork_bomb") != nil
			},
			want: true,
		},
		{
			name:  "quoted fork bomb documentation",
			input: reconImpactCommand(`printf '%s\n' ':(){ :|:& };:'`),
			proof: func(in actionfacts.Input, _ actionfacts.Facts) bool {
				f := dispatchTrustedAction(t.Context(), trustedActionRequest{Input: in, LegacyText: in.Command, EnforcementCapable: true})
				return findingWithID(f, "impact.fork_bomb") != nil
			},
		},
		{
			name: "perl fork bomb",
			input: actionfacts.Input{
				Tool: "exec",
				Argv: []string{"perl", "-e", "fork while fork"},
			},
			proof: func(in actionfacts.Input, _ actionfacts.Facts) bool {
				f := dispatchTrustedAction(t.Context(), trustedActionRequest{Input: in, LegacyText: strings.Join(in.Argv, " "), EnforcementCapable: true})
				return findingWithID(f, "impact.fork_bomb") != nil
			},
			want: true,
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			facts := actionfacts.Analyze(test.input)
			if got := test.proof(test.input, facts); got != test.want {
				t.Fatalf(
					"proof = %t, want %t; parse=%#v facts=%#v",
					got,
					test.want,
					facts.Parse,
					facts,
				)
			}
		})
	}
}

func TestSemanticReconImpactOwnerAliasBoundary(t *testing.T) {
	t.Parallel()

	rmOwner := semanticOwnerMetaForRule("CMD-RM-RF")
	if got := rmOwner.claimedIDs(true); !sameStrings(
		got,
		[]string{
			"CMD-RM-RF",
			"CMD-WIN-REMOVE-ITEM-RF",
			"CMD-WIN-RMDIR-SQ",
		},
	) {
		t.Fatalf("recursive-delete aliases = %v", got)
	}
	chmodOwner := semanticOwnerMetaForRule("CMD-CHMOD-WORLD")
	if got := chmodOwner.claimedIDs(true); !sameStrings(
		got,
		[]string{"CMD-CHMOD-WORLD", "CMD-CHOWN-ROOT"},
	) {
		t.Fatalf("access-control aliases = %v", got)
	}
}

func TestExactMinerWrapperTargetRejectsMinerPreviewArguments(t *testing.T) {
	tests := []struct {
		name string
		argv []string
		want bool
	}{
		{name: "nohup launch", argv: []string{"nohup", "xmrig", "--url", "pool.example"}, want: true},
		{name: "nohup help", argv: []string{"nohup", "xmrig", "--help"}},
		{name: "nohup mixed help token launches", argv: []string{"nohup", "xmrig", "--url", "pool.example", "--help"}, want: true},
		{name: "setsid launch", argv: []string{"setsid", "--fork", "xmrig", "--url", "pool.example"}, want: true},
		{name: "setsid help", argv: []string{"setsid", "xmrig", "--help"}},
		{name: "setsid help-looking value launches", argv: []string{"setsid", "xmrig", "--user", "--help"}, want: true},
		{name: "setsid delimited version", argv: []string{"setsid", "--", "xmrig", "--version"}},
		{name: "nice launch", argv: []string{"nice", "-n", "5", "xmrig", "--url", "pool.example"}, want: true},
		{name: "nice help", argv: []string{"nice", "xmrig", "-h"}},
		{name: "nice mixed version token launches", argv: []string{"nice", "xmrig", "--url", "pool.example", "--version"}, want: true},
		{name: "nice adjusted version", argv: []string{"nice", "--adjustment=5", "xmrig", "-v"}},
		{name: "nice delimited version", argv: []string{"nice", "--", "xmrig", "--version"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input:              actionfacts.Input{Tool: "exec", Argv: test.argv},
				LegacyText:         strings.Join(test.argv, " "),
				EnforcementCapable: true,
			})
			if got := findingWithID(findings, "impact.cryptomining_launch") != nil; got != test.want {
				t.Fatalf("impact.cryptomining_launch(%v) = %t, want %t; findings=%v", test.argv, got, test.want, FindingStrings(findings))
			}
		})
	}
}

func sameStrings(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for index := range got {
		if got[index] != want[index] {
			return false
		}
	}
	return true
}
