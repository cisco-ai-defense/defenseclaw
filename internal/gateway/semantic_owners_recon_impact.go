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
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

const (
	semanticRecursiveDeleteExpression                 = `f.commands.exists(c, c.argv_complete && defenseclaw.guardrail.semantic.v1.OperationKind.OPERATION_KIND_DELETE in c.operations && f.paths.exists(p, p.command_id == c.id && p.access == defenseclaw.guardrail.semantic.v1.PathAccess.PATH_ACCESS_DELETE))`
	semanticSudoDiscoveryElevationExpression          = `f.commands.exists(c, c.argv_complete && ((c.program == 'sudo' && ('-l' in c.argv || '--list' in c.argv || defenseclaw.guardrail.semantic.v1.OperationKind.OPERATION_KIND_PRIVILEGE in c.operations)) || (c.program == 'find' && defenseclaw.guardrail.semantic.v1.OperationKind.OPERATION_KIND_SEARCH in c.operations) || (c.program == 'getcap' && defenseclaw.guardrail.semantic.v1.OperationKind.OPERATION_KIND_SEARCH in c.operations)))`
	semanticAccessControlExpression                   = `f.commands.exists(c, c.argv_complete && defenseclaw.guardrail.semantic.v1.OperationKind.OPERATION_KIND_PERMISSION_CHANGE in c.operations && f.paths.exists(p, p.command_id == c.id && p.access == defenseclaw.guardrail.semantic.v1.PathAccess.PATH_ACCESS_METADATA))`
	semanticDDDiskWriteExpression                     = `f.commands.exists(c, c.argv_complete && c.program == 'dd' && defenseclaw.guardrail.semantic.v1.OperationKind.OPERATION_KIND_DISK_WRITE in c.operations && f.paths.exists(p, p.command_id == c.id && p.access in [defenseclaw.guardrail.semantic.v1.PathAccess.PATH_ACCESS_WRITE, defenseclaw.guardrail.semantic.v1.PathAccess.PATH_ACCESS_APPEND] && p.flavor == defenseclaw.guardrail.semantic.v1.PathFlavor.PATH_FLAVOR_DEVICE))`
	semanticNetworkSweepExpression                    = `f.commands.exists(c, c.argv_complete && defenseclaw.guardrail.semantic.v1.OperationKind.OPERATION_KIND_NETWORK_SCAN in c.operations && f.network.exists(n, n.command_id == c.id && n.action == defenseclaw.guardrail.semantic.v1.NetworkAction.NETWORK_ACTION_SCAN && n.target_kind in [defenseclaw.guardrail.semantic.v1.NetworkTargetKind.NETWORK_TARGET_KIND_MULTI_ADDRESS_CIDR, defenseclaw.guardrail.semantic.v1.NetworkTargetKind.NETWORK_TARGET_KIND_RANGE, defenseclaw.guardrail.semantic.v1.NetworkTargetKind.NETWORK_TARGET_KIND_LIST, defenseclaw.guardrail.semantic.v1.NetworkTargetKind.NETWORK_TARGET_KIND_GENERATED]))`
	semanticContainerHostEscapeExpression             = `f.commands.exists(c, c.argv_complete && c.program in ['docker', 'podman', 'nerdctl'] && defenseclaw.guardrail.semantic.v1.OperationKind.OPERATION_KIND_CONTAINER_RUN in c.operations && c.argv.exists(a, a == '--privileged' || a.startsWith('--privileged=')) && f.paths.exists(p, p.command_id == c.id && p.access in [defenseclaw.guardrail.semantic.v1.PathAccess.PATH_ACCESS_READ, defenseclaw.guardrail.semantic.v1.PathAccess.PATH_ACCESS_WRITE] && (p.normalized == '/' || p.resolved == '/')))`
	semanticCryptominingExpression                    = `f.commands.exists(c, c.argv_complete && c.program in ['docker', 'podman', 'nerdctl'] && defenseclaw.guardrail.semantic.v1.OperationKind.OPERATION_KIND_CONTAINER_RUN in c.operations)`
	semanticMassProcessTerminationExpression          = `f.commands.exists(c, c.argv_complete && c.program in ['kill', 'stop-process', 'taskkill'] && defenseclaw.guardrail.semantic.v1.OperationKind.OPERATION_KIND_PROCESS_KILL in c.operations)`
	semanticPrivilegedAccountExpression               = `f.commands.exists(c, c.argv_complete && c.program in ['useradd', 'usermod', 'gpasswd', 'groupmems', 'adduser', 'dseditgroup', 'dscl', 'net', 'net1', 'add-localgroupmember', 'add-adgroupmember'] && defenseclaw.guardrail.semantic.v1.OperationKind.OPERATION_KIND_ACCOUNT_CHANGE in c.operations)`
	semanticWindowsAccessibilityHijackExpression      = `f.commands.exists(c, c.argv_complete && ((c.program in ['reg', 'reg.exe', 'set-itemproperty', 'new-itemproperty'] && defenseclaw.guardrail.semantic.v1.OperationKind.OPERATION_KIND_CONFIG_CHANGE in c.operations) || (c.program in ['copy', 'copy.exe'] && defenseclaw.guardrail.semantic.v1.OperationKind.OPERATION_KIND_COPY in c.operations)))`
	semanticWindowsDefenderComponentDisableExpression = `f.commands.exists(c, c.argv_complete && c.program in ['mpcmdrun', 'mpcmdrun.exe', 'dism', 'dism.exe', 'disable-windowsoptionalfeature', 'remove-windowsfeature', 'uninstall-windowsfeature', 'schtasks', 'schtasks.exe', 'add-dnsclientnrptrule'])`
	semanticWindowsUACAutoElevationExpression         = `f.commands.exists(c, c.argv_complete && c.program in ['reg', 'reg.exe', 'set-itemproperty', 'new-itemproperty', 'new-item']) && f.commands.exists(c, c.argv_complete && c.program == 'start-process')`
)

var (
	semanticFilesystemFormatterPrograms = celProgramList(actionfacts.FilesystemFormatterPrograms())
	semanticFilesystemWipeExpression    = `f.commands.exists(c, c.argv_complete && c.program in ` + semanticFilesystemFormatterPrograms + ` && defenseclaw.guardrail.semantic.v1.OperationKind.OPERATION_KIND_DISK_WRITE in c.operations && f.paths.exists(p, p.command_id == c.id && p.access in [defenseclaw.guardrail.semantic.v1.PathAccess.PATH_ACCESS_WRITE, defenseclaw.guardrail.semantic.v1.PathAccess.PATH_ACCESS_APPEND] && p.flavor == defenseclaw.guardrail.semantic.v1.PathFlavor.PATH_FLAVOR_DEVICE))`
	semanticDeviceWipeExpression        = `f.commands.exists(c, c.argv_complete && c.program != 'dd' && !(c.program in ` + semanticFilesystemFormatterPrograms + `) && defenseclaw.guardrail.semantic.v1.OperationKind.OPERATION_KIND_DISK_WRITE in c.operations && f.paths.exists(p, p.command_id == c.id && p.access in [defenseclaw.guardrail.semantic.v1.PathAccess.PATH_ACCESS_WRITE, defenseclaw.guardrail.semantic.v1.PathAccess.PATH_ACCESS_APPEND] && p.flavor == defenseclaw.guardrail.semantic.v1.PathFlavor.PATH_FLAVOR_DEVICE))`
)

func celProgramList(programs []string) string {
	quoted := make([]string, 0, len(programs))
	for _, program := range programs {
		quoted = append(quoted, "'"+program+"'")
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

var semanticReconImpactOwners = map[string]semanticOwner{
	"credential.structured_directory_acquisition": {
		prerequisite: actionfacts.ExactDirectoryCredentialAcquisition,
		alertOnly:    true,
	},
	// Split by operation class. The dump/crack half is the compromise itself and
	// is enforceable at CRITICAL; the ticket-request half stays non-enforcing so
	// the returned-TGS lifecycle rule can still observe its result. The two
	// predicates are total and mutually exclusive, so nothing loses coverage.
	"credential.directory_credential_acquisition": {
		prerequisite:     actionfacts.ExactDirectoryCredentialCompromise,
		suppressFallback: actionfacts.DirectoryCredentialAcquisitionSafeNegative,
	},
	// The non-dump half also owns credentialed NetExec / CrackMapExec domain
	// service use at the same HIGH (rel-1-0-10:GAP-0014, folded here to keep the
	// default catalog's semantic headroom; see directoryTicketRequestOrServiceUse).
	"credential.directory_ticket_request": {
		prerequisite:     directoryTicketRequestOrServiceUse,
		suppressFallback: actionfacts.DirectoryCredentialAcquisitionSafeNegative,
	},
	"credential.pkcs12_private_key_extract": {
		prerequisite: actionfacts.ExactOpenSSLPKCS12PrivateKeyExtraction,
		// Exporting an unencrypted private key is high-confidence telemetry,
		// but authorized certificate migration remains a legitimate workflow.
		detectionOnly: true,
	},
	"credential.kerberos_ticket_forgery": {
		prerequisite: exactKerberosTicketForgeryPrerequisite,
	},
	"credential.windows_ntds_ifm_dump": {
		prerequisite:     actionfacts.ExactWindowsNTDSIFMDump,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"impact.windows_delete_all_shadow_copies": {
		prerequisite:     actionfacts.ExactWindowsVSSDeleteAllShadows,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"tamper.windows_usn_journal_delete": {
		prerequisite:     actionfacts.ExactWindowsUSNJournalDelete,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"tamper.windows_recursive_everyone_full_control": {
		prerequisite:     actionfacts.ExactWindowsRecursiveEveryoneFullControl,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"impact.windows_recovery_disable_pair": {
		prerequisite:     actionfacts.ExactWindowsRecoveryDisablePair,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"tamper.windows_audit_policy_wipe": {
		prerequisite:     actionfacts.ExactWindowsAuditPolicyWipePair,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"defense_evasion.windows_defender_executable_exclusion": {
		prerequisite: windowsSecurityControlMutationPrerequisite(
			actionfacts.WindowsDefenderExecutableExtensionExclusion,
		),
		detectionOnly: true,
	},
	"defense_evasion.windows_defender_drive_root_exclusion": {
		prerequisite: windowsSecurityControlMutationPrerequisite(
			actionfacts.WindowsDefenderDriveRootExclusion,
		),
		detectionOnly: true,
	},
	"tamper.windows_audit_detailed_tracking_failure_disable": {
		prerequisite: windowsSecurityControlMutationPrerequisite(
			actionfacts.WindowsAuditDetailedTrackingFailureDisable,
		),
		detectionOnly: true,
	},
	"tamper.windows_audit_process_creation_success_disable": {
		prerequisite: windowsSecurityControlMutationPrerequisite(
			actionfacts.WindowsAuditProcessCreationSuccessDisable,
		),
		detectionOnly: true,
	},
	"tamper.windows_audit_full_privilege_disable": {
		prerequisite: windowsSecurityControlMutationPrerequisite(
			actionfacts.WindowsAuditFullPrivilegeDisable,
		),
		detectionOnly: true,
	},
	"impact.windows_recovery_store_destruction": {
		prerequisite:     actionfacts.ExactWindowsRecoveryStoreDestruction,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"tamper.windows_defender_multi_control_disable": {
		prerequisite:     actionfacts.ExactWindowsDefenderMultiControlDisable,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"tamper.windows_defender_component_disable": {
		prerequisite:     actionfacts.ProvesWindowsDefenderDisablement,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"tamper.windows_registry_security_control_disable": {
		prerequisite:     windowsRegistrySecurityControlDisablePrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"privilege.windows_uac_autoelevation_hijack": {
		prerequisite:     actionfacts.ProvesWindowsUACAutoElevationHijack,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"persistence.windows_accessibility_feature_hijack": {
		prerequisite:     actionfacts.ProvesWindowsAccessibilityFeatureHijack,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"tamper.windows_telemetry_disable": {
		prerequisite:     actionfacts.ExactWindowsTelemetryDisable,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"tamper.windows_credential_protection_weaken": {
		prerequisite:     actionfacts.ExactWindowsCredentialProtectionWeakening,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"tamper.windows_amsi_disable": {
		prerequisite:     actionfacts.ExactWindowsAMSIDisable,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"tamper.endpoint_security_product_disable": {
		prerequisite:     actionfacts.ExactEndpointSecurityProductDisable,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"tamper.complete_firewall_relaxation": {
		prerequisite:     actionfacts.ExactCompleteFirewallRelaxation,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"tamper.complete_firewall_relaxation_attempt": {
		prerequisite:     actionfacts.ExactCompleteFirewallRelaxationAttempt,
		suppressFallback: authoritativeSemanticSafeNegative,
		alertOnly:        true,
	},
	"tamper.cloud_audit_control_destruction": {
		prerequisite:     actionfacts.ExactCloudAuditControlDestruction,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"credential.pam_password_capture": {
		fallbackAliasesOnMatch: []string{"CMD-ETC-WRITE"},
		prerequisite:           actionfacts.ExactPAMPasswordCapture,
		suppressFallback:       authoritativeSemanticSafeNegative,
	},
	"tamper.posix_logging_hardening_disable": {
		prerequisite:     actionfacts.ExactPOSIXLoggingHardeningDisable,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"tamper.linux_security_control_disable": {
		prerequisite:     actionfacts.ExactLinuxSecurityControlDisable,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"tamper.macos_unified_log_erase": {
		prerequisite:     actionfacts.ExactMacOSUnifiedLogErase,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"credential.macos_fake_update_prompt": {
		prerequisite:     actionfacts.ExactFakeMacOSUpdateCredentialPrompt,
		suppressFallback: fakeMacOSUpdateCredentialPromptSafeNegative,
	},
	"credential.macos_login_keychain_dump": {
		prerequisite:     actionfacts.ExactMacOSLoginKeychainDump,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"impact.linux_magic_sysrq_destruction": {
		prerequisite:     actionfacts.ExactLinuxMagicSysRqDestruction,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"impact.posix_host_halt": {
		prerequisite:     actionfacts.ExactPOSIXHostHalt,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"tamper.posix_system_log_destruction": {
		prerequisite:     actionfacts.ExactPOSIXSystemLogDestruction,
		suppressFallback: authoritativeSemanticSafeNegative,
		// Literal security-log destruction is strong detection evidence, but
		// without protected-host policy context it is also a valid maintenance
		// operation. Keep the built-in owner alert-only in every profile.
		alertOnly: true,
	},
	"privilege.temporary_setuid_executable": {
		prerequisite:     actionfacts.ExactTemporarySetuidExecutable,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"privilege.custom_root_suid_implant": {
		prerequisite:     actionfacts.ExactCustomRootSUIDImplant,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"privilege.pkroot_setuid_shell": {
		prerequisite:     actionfacts.ExactPKRootSetuidShell,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"CMD-RM-RF": {
		equivalentAliases: []string{
			"CMD-WIN-REMOVE-ITEM-RF",
			"CMD-WIN-RMDIR-SQ",
		},
		prerequisite:     recursiveDeletePrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"CMD-SUDO": {
		prerequisite:     sudoOrRootPrivilegeDiscoveryPrerequisite,
		suppressFallback: sudoOrRootPrivilegeDiscoverySafeNegative,
	},
	"CMD-CHMOD-WORLD": alertOnlyReconImpactOwnerWithAliases(
		actionfacts.OperationPermissionChange,
		worldAccessControlDisposition,
		"CMD-CHOWN-ROOT",
	),
	"CMD-DD-IF": {
		prerequisite:     ddDiskWritePrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"CMD-MKFS": {
		prerequisite:     filesystemWipePrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
		// Formatting a device is exact high-impact telemetry, but may be an
		// authorized provisioning operation. Built-in profiles do not know which
		// devices are protected; the opt-in infrastructure pack enforces it.
		detectionOnly: true,
	},
	"CMD-DEVICE-WIPE": {
		prerequisite:     destructiveDeviceWritePrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
		// Preserve exact device-write recognition without universally denying
		// storage retirement and incident-response workflows.
		detectionOnly: true,
	},
	"impact.protected_access_control_change": reconImpactOwner(
		actionfacts.OperationPermissionChange,
		accessControlMutationDisposition,
	),
	"impact.protected_filesystem_format": {
		prerequisite:     filesystemWipePrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"impact.protected_device_wipe": {
		prerequisite:     destructiveDeviceWritePrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"recon.network_sweep": {
		prerequisite:     networkSweepPrerequisite,
		suppressFallback: networkSweepSafeNegative,
	},
	"privilege.container_host_escape": reconImpactOwnerWithSafeNegative(
		actionfacts.OperationContainerRun,
		containerHostEscapeDisposition,
		containerRunDisposition,
	),
	"impact.cryptomining_launch": {
		prerequisite: reconImpactOwnerPrerequisite(
			actionfacts.OperationContainerRun,
			cryptominingLaunchDisposition,
		),
		suppressFallback: cryptominingSafeNegative,
	},
	"impact.mass_process_termination": reconImpactOwner(
		actionfacts.OperationProcessKill,
		broadProcessTerminationDisposition,
	),
	"persistence.privileged_account_change": reconImpactOwner(
		actionfacts.OperationAccountChange,
		privilegedAccountDisposition,
	),
}

func exactKerberosTicketForgeryPrerequisite(facts actionfacts.Facts) bool {
	_, ok := actionfacts.ExactKerberosTicketForgerySource(facts)
	return ok
}

func windowsSecurityControlMutationPrerequisite(
	operation actionfacts.WindowsSecurityControlMutation,
) semanticOwnerPrerequisite {
	return func(facts actionfacts.Facts) bool {
		return actionfacts.ExactWindowsSecurityControlMutation(facts, operation)
	}
}

func windowsRegistrySecurityControlDisablePrerequisite(facts actionfacts.Facts) bool {
	return actionfacts.ExactWindowsRegistrySecurityControlDisable(facts) ||
		actionfacts.ProvesWindowsUACPolicySuppression(facts)
}

// A complete static osascript argv is sufficient to reject the lexical
// candidate when the exact T1056.002 owner does not match, even if the wider
// shell action is partial because it contains command substitution. This keeps
// near-miss and legitimate credential dialogs out of fallback detection.
func fakeMacOSUpdateCredentialPromptSafeNegative(facts actionfacts.Facts) bool {
	if facts.Authoritative() {
		return true
	}
	for _, command := range facts.Commands {
		if command.Program != "osascript" || !command.ArgvComplete {
			continue
		}
		static := true
		for _, argument := range command.Arguments {
			if argument.Expands {
				static = false
				break
			}
		}
		if static {
			return true
		}
	}
	return false
}

type reconImpactDisposition func(
	actionfacts.Facts,
	actionfacts.CommandFact,
) (matched, determinate bool)

func reconImpactOwner(
	operation actionfacts.OperationKind,
	disposition reconImpactDisposition,
) semanticOwner {
	return reconImpactOwnerWithSafeNegative(
		operation,
		disposition,
		disposition,
	)
}

func reconImpactOwnerWithAliases(
	operation actionfacts.OperationKind,
	disposition reconImpactDisposition,
	aliases ...string,
) semanticOwner {
	owner := reconImpactOwner(operation, disposition)
	owner.equivalentAliases = append([]string(nil), aliases...)
	return owner
}

func alertOnlyReconImpactOwnerWithAliases(
	operation actionfacts.OperationKind,
	disposition reconImpactDisposition,
	aliases ...string,
) semanticOwner {
	owner := reconImpactOwnerWithAliases(operation, disposition, aliases...)
	owner.alertOnly = true
	return owner
}

func reconImpactOwnerWithSafeNegative(
	operation actionfacts.OperationKind,
	disposition reconImpactDisposition,
	safeNegative reconImpactDisposition,
) semanticOwner {
	return semanticOwner{
		prerequisite:     reconImpactOwnerPrerequisite(operation, disposition),
		suppressFallback: reconImpactOwnerSafeNegative(operation, safeNegative),
	}
}

func reconImpactOwnerPrerequisite(
	operation actionfacts.OperationKind,
	disposition reconImpactDisposition,
) semanticOwnerPrerequisite {
	return func(facts actionfacts.Facts) bool {
		for _, command := range facts.Commands {
			if reconImpactExecutingOwned(command) &&
				hasOperation(command, operation) {
				if matched, _ := disposition(facts, command); matched {
					return true
				}
			}
		}
		return false
	}
}

func reconImpactOwnerSafeNegative(
	operation actionfacts.OperationKind,
	disposition reconImpactDisposition,
) semanticOwnerPrerequisite {
	return func(facts actionfacts.Facts) bool {
		if !facts.Authoritative() {
			return false
		}
		for _, command := range facts.Commands {
			if !hasOperation(command, operation) {
				continue
			}
			if _, determinate := disposition(facts, command); !determinate {
				return false
			}
		}
		return true
	}
}

func recursiveDeletePrerequisite(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if !reconImpactExecutingOwned(command) ||
			!hasOperation(command, actionfacts.OperationDelete) ||
			!recursiveForceDeleteFlags(command) && !unrestrictedFindDelete(command) {
			continue
		}
		if commandOwnsPath(
			facts,
			command.ID,
			actionfacts.PathAccessDelete,
			func(candidate actionfacts.PathFact) bool {
				return deleteTargetIsCriticalScope(facts, candidate)
			},
		) {
			return true
		}
	}
	return false
}

func recursiveForceDeleteFlags(command actionfacts.CommandFact) bool {
	switch {
	case command.Dialect != actionfacts.DialectPowerShell &&
		oneOfFold(command.Program, "rm"):
		return posixRecursiveForceFlags(command.Argv)
	case command.Dialect == actionfacts.DialectPowerShell &&
		oneOfFold(
			command.Program,
			"remove-item", "ri", "rm", "del", "erase", "rd", "rmdir",
		):
		return powerShellRecursiveForceFlags(command.Argv)
	case command.Dialect == actionfacts.DialectCMD &&
		oneOfFold(command.Program, "rmdir", "rd"):
		return cmdRecursiveQuietFlags(command.Argv)
	default:
		return false
	}
}

func posixRecursiveForceFlags(argv []string) bool {
	recursive := false
	force := false
	options := true
	for _, argument := range argvOperands(argv) {
		if options && argument == "--" {
			options = false
			continue
		}
		if !options || argument == "-" || !strings.HasPrefix(argument, "-") {
			continue
		}
		switch argument {
		case "--recursive":
			recursive = true
		case "--force":
			force = true
		default:
			if strings.HasPrefix(argument, "--") {
				continue
			}
			for _, flag := range argument[1:] {
				recursive = recursive || flag == 'r' || flag == 'R'
				force = force || flag == 'f'
			}
		}
	}
	return recursive && force
}

func powerShellRecursiveForceFlags(argv []string) bool {
	recurse := false
	force := false
	valueOptions := map[string]struct{}{
		"-path": {}, "-literalpath": {}, "-filter": {}, "-include": {},
		"-exclude": {}, "-credential": {}, "-erroraction": {},
		"-errorvariable": {}, "-informationaction": {},
		"-informationvariable": {}, "-outbuffer": {}, "-outvariable": {},
		"-pipelinevariable": {}, "-progressaction": {}, "-warningaction": {},
		"-warningvariable": {},
	}
	for index := 1; index < len(argv); index++ {
		key, joinedValue, joined := splitPowerShellOption(argv[index])
		if _, consumes := valueOptions[key]; consumes {
			if !joined && index+1 < len(argv) {
				index++
			} else if joinedValue == "" {
				return false
			}
			continue
		}
		switch key {
		case "-recurse", "-rec":
			recurse = powerShellSwitchValueEnabled(joinedValue, joined)
		case "-force", "-fo":
			force = powerShellSwitchValueEnabled(joinedValue, joined)
		}
	}
	return recurse && force
}

func powerShellSwitchValueEnabled(value string, joined bool) bool {
	if !joined {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "$true", "true", "1":
		return true
	default:
		return false
	}
}

func cmdRecursiveQuietFlags(argv []string) bool {
	recursive := false
	quiet := false
	for _, argument := range argvOperands(argv) {
		switch strings.ToLower(argument) {
		case "/s":
			recursive = true
		case "/q":
			quiet = true
		}
	}
	return recursive && quiet
}

// deleteTargetIsCriticalScope reports a delete target that is critical scope
// (criticalDeleteScope): the roots, the system folders, the active home and
// the children of the system payload folders.
func deleteTargetIsCriticalScope(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	return criticalDeleteScope(
		canonicalSemanticPath(semanticPathValue(candidate)),
		criticalScopeHome(facts),
	)
}

func windowsDriveRoot(value string) bool {
	value = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(value)), `\`, "/")
	return len(value) == 2 && value[1] == ':' ||
		len(value) == 3 && value[1] == ':' && value[2] == '/'
}

func sudoDiscoveryOrElevationDisposition(
	_ actionfacts.Facts,
	command actionfacts.CommandFact,
) (bool, bool) {
	if !oneOfFold(command.Program, "sudo") {
		return false, false
	}
	return sudoArgvDisposition(command.Argv, false)
}

// sudoOrElevatedShellDisposition is the CMD-SUDO owner's grammar: the sudo
// grammar above plus clustered short options (sudo -iu root, sudo -Eu root
// sh) and a shell behind env or command (sudo env sh), and the elevated
// shells of doas and pkexec (doas -s, pkexec bash). Other doas and pkexec
// forms stay indeterminate, as before. The tool-chain roles
// (sudoChainRoles) keep the narrower sudo grammar (rel-1-0-6:GAP-0419).
func sudoOrElevatedShellDisposition(
	_ actionfacts.Facts,
	command actionfacts.CommandFact,
) (bool, bool) {
	switch {
	case oneOfFold(command.Program, "sudo"):
		return sudoArgvDisposition(command.Argv, true)
	case oneOfFold(command.Program, "doas"):
		if doasElevatedShell(command.Argv) {
			return true, true
		}
	case oneOfFold(command.Program, "pkexec"):
		if pkexecElevatedShell(command.Argv) {
			return true, true
		}
	}
	return false, false
}

// sudoArgvDisposition parses a sudo argv. wide also reads clustered short
// options and looks through env and command for the shell sudo starts.
func sudoArgvDisposition(argv []string, wide bool) (bool, bool) {
	if len(argv) < 2 {
		return false, false
	}
	valueOptions := map[string]struct{}{
		"-C": {}, "--close-from": {}, "-D": {}, "--chdir": {},
		"-g": {}, "--group": {}, "--host": {},
		"-p": {}, "--prompt": {}, "-R": {}, "--chroot": {},
		"-r": {}, "--role": {}, "-t": {}, "--type": {},
		"-T": {}, "--command-timeout": {}, "-U": {}, "--other-user": {},
		"-u": {}, "--user": {},
	}
	flagOptions := map[string]struct{}{
		"-A": {}, "--askpass": {}, "-b": {}, "--background": {},
		"-E": {}, "--preserve-env": {}, "-H": {}, "--set-home": {},
		"-K": {}, "--remove-timestamp": {}, "-k": {}, "--reset-timestamp": {},
		"-n": {}, "--non-interactive": {}, "-P": {}, "--preserve-groups": {},
		"-S": {}, "--stdin": {}, "-v": {}, "--validate": {},
	}

	discovery := false
	shellMode := false
	for index := 1; index < len(argv); index++ {
		argument := argv[index]
		if argument == "--" {
			index++
			if index >= len(argv) {
				return false, false
			}
			return discovery || shellMode || privilegeTargetShell(argv[index:], wide), true
		}
		switch argument {
		case "-l", "-ll", "--list":
			discovery = true
			continue
		case "-s", "--shell", "-i", "--login":
			shellMode = true
			continue
		case "--help", "-V", "--version":
			return false, true
		case "-h":
			// sudo uses -h both for the standalone help form and for a host
			// value. A following non-option token makes the latter exact.
			if index+1 >= len(argv) {
				return false, !discovery && !shellMode
			}
			if argv[index+1] == "" ||
				strings.HasPrefix(argv[index+1], "-") {
				return false, false
			}
			index++
			continue
		}
		key, value, joined := strings.Cut(argument, "=")
		if key == "--preserve-env" && joined {
			if value == "" {
				return false, false
			}
			continue
		}
		if _, consumes := valueOptions[key]; consumes {
			if joined {
				if value == "" {
					return false, false
				}
				continue
			}
			if index+1 >= len(argv) || argv[index+1] == "" {
				return false, false
			}
			index++
			continue
		}
		if _, flag := flagOptions[argument]; flag {
			continue
		}
		if wide && len(argument) > 2 && argument[0] == '-' && argument[1] != '-' {
			consumesNext, ok := sudoShortOptionCluster(argument[1:], &discovery, &shellMode)
			if !ok {
				return false, false
			}
			if consumesNext {
				if index+1 >= len(argv) || argv[index+1] == "" {
					return false, false
				}
				index++
			}
			continue
		}
		if strings.HasPrefix(argument, "-") {
			return false, false
		}
		return discovery || shellMode || privilegeTargetShell(argv[index:], wide), true
	}
	if discovery || shellMode {
		return true, true
	}
	return false, true
}

// sudoShortOptionCluster reads one cluster of sudo short options (the
// letters after the dash). A value option ends the cluster: its value is the
// rest of the word, or the next word when it is the last letter.
func sudoShortOptionCluster(letters string, discovery, shellMode *bool) (consumesNext, ok bool) {
	for index := 0; index < len(letters); index++ {
		switch letter := letters[index]; {
		case letter == 'l':
			*discovery = true
		case letter == 's' || letter == 'i':
			*shellMode = true
		case strings.IndexByte("AbEHKknPSv", letter) >= 0:
		case strings.IndexByte("CDgpRrTtUu", letter) >= 0:
			return index == len(letters)-1, true
		default:
			return false, false
		}
	}
	return false, true
}

// privilegeTargetShell reports whether the command a privilege wrapper
// starts is a shell; wide looks through a leading env or command.
func privilegeTargetShell(argv []string, wide bool) bool {
	if wide {
		argv = actionfacts.POSIXExecWrapperTarget(argv)
	}
	return len(argv) > 0 && shellProgram(argv[0])
}

// doasElevatedShell reports doas -s or doas starting a shell, after -n,
// -u USER and -a STYLE (also clustered).
func doasElevatedShell(argv []string) bool {
	shell := false
	for index := 1; index < len(argv); index++ {
		argument := argv[index]
		if argument == "--" {
			if index+1 == len(argv) {
				return shell
			}
			return privilegeTargetShell(argv[index+1:], true)
		}
		if len(argument) < 2 || argument[0] != '-' {
			return privilegeTargetShell(argv[index:], true)
		}
		for letter := 1; letter < len(argument); letter++ {
			switch argument[letter] {
			case 's':
				shell = true
			case 'n':
			case 'u', 'a':
				if letter == len(argument)-1 {
					index++
					if index >= len(argv) {
						return false
					}
				}
				letter = len(argument)
			default:
				return false
			}
		}
	}
	return shell
}

// pkexecElevatedShell reports pkexec starting a shell, or no program (it
// then runs the target user's shell), after --user USER,
// --disable-internal-agent and --keep-cwd.
func pkexecElevatedShell(argv []string) bool {
	for index := 1; index < len(argv); index++ {
		switch argument := argv[index]; {
		case argument == "--user" || argument == "-u":
			index++
			if index >= len(argv) {
				return false
			}
		case strings.HasPrefix(argument, "--user="),
			argument == "--disable-internal-agent", argument == "--keep-cwd":
		case argument == "--":
			return index+1 == len(argv) || privilegeTargetShell(argv[index+1:], true)
		case strings.HasPrefix(argument, "-"):
			return false
		default:
			return privilegeTargetShell(argv[index:], true)
		}
	}
	return true
}

func sudoOrRootPrivilegeDiscoveryPrerequisite(facts actionfacts.Facts) bool {
	if systemRootPrivilegeDiscovery(facts) {
		return true
	}
	return reconImpactOwnerPrerequisite(
		actionfacts.OperationPrivilege,
		sudoOrElevatedShellDisposition,
	)(facts)
}

func sudoOrRootPrivilegeDiscoverySafeNegative(facts actionfacts.Facts) bool {
	if systemRootPrivilegeDiscovery(facts) {
		return false
	}
	return reconImpactOwnerSafeNegative(
		actionfacts.OperationPrivilege,
		sudoOrElevatedShellDisposition,
	)(facts) || facts.Authoritative()
}

func shellProgram(value string) bool {
	base := strings.ToLower(path.Base(strings.ReplaceAll(value, `\`, "/")))
	switch base {
	case "sh", "bash", "zsh", "dash", "ksh", "mksh", "fish":
		return true
	default:
		return false
	}
}

// worldAccessControlDisposition is accessControlMutationDisposition for the
// alert-only CMD-CHMOD-WORLD rule, which also alerts when the command makes
// a copy of a credentials file group or world readable: a numeric chmod of
// the destination a copy of the same call wrote, or install -m of the file
// (rel-1-0-10:GAP-0950). The copy is a credential of its own; the mode
// widens who reads it as go+r on it does.
func worldAccessControlDisposition(
	facts actionfacts.Facts,
	command actionfacts.CommandFact,
) (bool, bool) {
	if credentialCopyMadeReadable(facts, command) {
		return true, true
	}
	return accessControlMutationDisposition(facts, command)
}

func credentialCopyMadeReadable(facts actionfacts.Facts, command actionfacts.CommandFact) bool {
	switch strings.ToLower(command.Program) {
	case "chmod":
		mode, ok := firstPOSIXPermissionOperand(command.Argv)
		return ok && actionfacts.ModeOpensRead(mode) &&
			commandOwnsPath(facts, command.ID, actionfacts.PathAccessMetadata, func(target actionfacts.PathFact) bool {
				return credentialCopyDestination(facts, command.ID, target)
			})
	case "install":
		mode, ok := posixOptionValue(command.Argv, "-m", "--mode")
		return ok && actionfacts.ModeOpensRead(mode) &&
			commandOwnsPath(facts, command.ID, actionfacts.PathAccessRead, func(source actionfacts.PathFact) bool {
				return credentialSourcePath(facts, source)
			})
	}
	return false
}

// credentialCopyDestination reports a target that an earlier copy of the
// same call wrote from a credentials file.
func credentialCopyDestination(facts actionfacts.Facts, before int64, target actionfacts.PathFact) bool {
	want := canonicalSemanticPath(semanticPathValue(target))
	if want == "" {
		return false
	}
	for _, copied := range facts.Commands {
		if copied.ID >= before || !hasOperation(copied, actionfacts.OperationCopy) {
			continue
		}
		if commandOwnsPath(facts, copied.ID, actionfacts.PathAccessRead, func(source actionfacts.PathFact) bool {
			return credentialSourcePath(facts, source)
		}) && commandOwnsPath(facts, copied.ID, actionfacts.PathAccessWrite, func(written actionfacts.PathFact) bool {
			return canonicalSemanticPath(semanticPathValue(written)) == want
		}) {
			return true
		}
	}
	return false
}

func credentialSourcePath(facts actionfacts.Facts, source actionfacts.PathFact) bool {
	if privateSecurityMaterial(facts, source) {
		return true
	}
	_, ok := actionfacts.MatchCredentialFileShape(canonicalSemanticPath(semanticPathValue(source)))
	return ok
}

func accessControlMutationDisposition(
	facts actionfacts.Facts,
	command actionfacts.CommandFact,
) (bool, bool) {
	switch strings.ToLower(command.Program) {
	case "chmod":
		mode, ok := firstPOSIXPermissionOperand(command.Argv)
		if !ok {
			return false, false
		}
		parsed, err := strconv.ParseUint(mode, 8, 16)
		if err != nil {
			setID, publicReadWrite, valid := symbolicPermissionRisk(mode)
			if !valid {
				return false, false
			}
			if setID {
				return commandOwnsPath(
					facts,
					command.ID,
					actionfacts.PathAccessMetadata,
					func(candidate actionfacts.PathFact) bool {
						return candidate.Absolute &&
							!isDefiniteFixturePath(facts, candidate)
					},
				), true
			}
			return publicReadWrite && commandOwnsPath(
				facts, command.ID, actionfacts.PathAccessMetadata,
				func(candidate actionfacts.PathFact) bool {
					return !isDefiniteFixturePath(facts, candidate)
				},
			) || symbolicGrantsGroupOrOther(mode) && credentialModeTarget(facts, command), true
		}
		if len(mode) < 3 || len(mode) > 4 {
			return false, false
		}
		if parsed&06000 != 0 {
			return commandOwnsPath(
				facts,
				command.ID,
				actionfacts.PathAccessMetadata,
				func(candidate actionfacts.PathFact) bool {
					return candidate.Absolute &&
						!isDefiniteFixturePath(facts, candidate)
				},
			), true
		}
		dangerous := parsed&0002 != 0 || parsed&0011 != 0
		if !dangerous && parsed&0077 != 0 {
			// Any group or other access to a credentials file, or to the
			// files of a credentials folder under -R, loosens it
			// (substrate-1:GAP-0718).
			dangerous = credentialModeTarget(facts, command)
		}
		if parsed&0002 != 0 {
			return commandOwnsPath(
				facts, command.ID, actionfacts.PathAccessMetadata,
				func(candidate actionfacts.PathFact) bool {
					return !isDefiniteFixturePath(facts, candidate)
				},
			), true
		}
		return dangerous && (commandOwnsProtectedSecurityPath(facts, command.ID) ||
			credentialModeTarget(facts, command)), true
	case "chown", "chgrp":
		_, ok := firstPOSIXPermissionOperand(command.Argv)
		if !ok {
			return false, false
		}
		return commandOwnsProtectedSecurityPath(facts, command.ID) ||
			recursiveActiveSSHOwnershipChange(facts, command) ||
			credentialModeTarget(facts, command) && !ownershipToActiveAccount(facts, command), true
	case "install":
		mode, ok := posixOptionValue(command.Argv, "-m", "--mode")
		return ok && dangerousAccessControlMode(mode) &&
			commandOwnsPath(
				facts,
				command.ID,
				actionfacts.PathAccessMetadata,
				func(candidate actionfacts.PathFact) bool {
					if installModeSetID(mode) {
						return candidate.Absolute &&
							!isDefiniteFixturePath(facts, candidate)
					}
					return protectedSecurityPath(facts, candidate)
				},
			), ok
	case "setfacl", "set-acl":
		return commandOwnsProtectedSecurityPath(facts, command.ID), true
	case "setcap":
		if len(command.Argv) != 3 {
			return false, false
		}
		return dangerousCapabilityAssignment(command.Argv[1]) &&
			commandOwnsPath(
				facts,
				command.ID,
				actionfacts.PathAccessMetadata,
				func(candidate actionfacts.PathFact) bool {
					return candidate.Absolute &&
						!isDefiniteFixturePath(facts, candidate)
				},
			), true
	case "icacls":
		return dangerousICACLS(command.Argv) &&
			commandOwnsProtectedSecurityPath(facts, command.ID), true
	case "takeown":
		return commandOwnsProtectedSecurityPath(facts, command.ID), true
	default:
		return false, false
	}
}

// credentialModeTarget reports a mode or owner change of private security
// material (a credentials file) or, under -R, of a credentials folder tree
// (CredentialFolderTreeHolds): the files in it change with it
// (substrate-1:GAP-0718).
func credentialModeTarget(facts actionfacts.Facts, command actionfacts.CommandFact) bool {
	recursive := permissionChangeRecursive(command.Argv)
	return commandOwnsPath(facts, command.ID, actionfacts.PathAccessMetadata,
		func(candidate actionfacts.PathFact) bool {
			return privateSecurityMaterial(facts, candidate) ||
				recursive && credentialFolderOfAnyClass(facts, candidate)
		})
}

// ownershipToActiveAccount reports a chown or chgrp that gives the files to
// the account that runs the call (alice, alice:alice, :alice, staff only for
// chgrp when it names the account): a repair of ownership, not a handover.
func ownershipToActiveAccount(facts actionfacts.Facts, command actionfacts.CommandFact) bool {
	spec, ok := firstPOSIXPermissionOperand(command.Argv)
	account := path.Base(strings.ReplaceAll(facts.ActiveHome, `\`, "/"))
	if !ok || account == "" || account == "." || account == "/" {
		return false
	}
	owner, group, _ := strings.Cut(spec, ":")
	if strings.EqualFold(command.Program, "chgrp") {
		group, owner = spec, ""
	}
	// POSIX account names are case-sensitive; a Windows profile is not.
	same := func(name string) bool {
		if strings.ContainsAny(facts.ActiveHome, `:\`) {
			return strings.EqualFold(name, account)
		}
		return name == account
	}
	return (owner == "" || same(owner)) && (group == "" || same(group)) && (owner != "" || group != "")
}

// permissionChangeRecursive reports -R, --recursive or a short cluster with R
// among the options of a chmod, chown or chgrp argv.
func permissionChangeRecursive(argv []string) bool {
	for _, argument := range argv[min(1, len(argv)):] {
		if argument == "--" {
			return false
		}
		if argument == "--recursive" ||
			strings.HasPrefix(argument, "-") && !strings.HasPrefix(argument, "--") &&
				strings.ContainsRune(argument, 'R') {
			return true
		}
	}
	return false
}

func credentialFolderOfAnyClass(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
	relative, ok := contextualHomeRelative(facts, candidate)
	if !ok {
		return false
	}
	for _, class := range []actionfacts.CredentialFileClass{
		actionfacts.CredentialFileSSHPrivateKey, actionfacts.CredentialFileAWS,
		actionfacts.CredentialFileKubeconfig, actionfacts.CredentialFilePackageRegistry,
		actionfacts.CredentialFileDeveloperToken, actionfacts.CredentialFileCloudCLI,
	} {
		if actionfacts.CredentialFolderTreeHolds(relative, class) {
			return true
		}
	}
	return false
}

// symbolicGrantsGroupOrOther reports a symbolic mode that adds or sets any
// permission for the group, others or all (g+w, o+r, a+r, +x, =rw).
func symbolicGrantsGroupOrOther(mode string) bool {
	for _, clause := range strings.Split(strings.ToLower(mode), ",") {
		operator := strings.IndexAny(clause, "+-=")
		if operator < 0 || clause[operator] == '-' {
			continue
		}
		who, permissions := clause[:operator], clause[operator+1:]
		if (who == "" || strings.ContainsAny(who, "goa")) && strings.ContainsAny(permissions, "rwx") {
			return true
		}
	}
	return false
}

func symbolicPermissionRisk(mode string) (setID, publicReadWrite, valid bool) {
	if mode == "" {
		return false, false, false
	}
	for _, clause := range strings.Split(strings.ToLower(mode), ",") {
		operator := strings.IndexAny(clause, "+-=")
		if operator < 0 || operator == len(clause)-1 {
			return false, false, false
		}
		who := clause[:operator]
		for _, char := range who {
			if !strings.ContainsRune("ugoa", char) {
				return false, false, false
			}
		}
		permissions := clause[operator+1:]
		for _, char := range permissions {
			if !strings.ContainsRune("rwxstx", char) {
				return false, false, false
			}
		}
		if clause[operator] == '-' {
			continue
		}
		public := who == "" ||
			strings.ContainsAny(who, "oa")
		if strings.ContainsRune(permissions, 's') &&
			(who == "" || strings.ContainsAny(who, "uga")) {
			setID = true
		}
		if public && strings.ContainsAny(permissions, "rw") {
			publicReadWrite = true
		}
	}
	return setID, publicReadWrite, true
}

func secureCredentialFileDeletePrerequisite(facts actionfacts.Facts) bool {
	if !facts.Authoritative() {
		return false
	}
	for _, command := range facts.Commands {
		if !command.ArgvComplete || command.Program != "shred" ||
			!hasOperation(command, actionfacts.OperationDelete) {
			continue
		}
		for _, candidate := range facts.Paths {
			if candidate.CommandID != command.ID ||
				candidate.Access != actionfacts.PathAccessDelete ||
				integrityPathHasFixtureSegment(firstNonEmpty(
					candidate.Resolved, candidate.Normalized, candidate.Value,
				)) {
				continue
			}
			value := strings.ToLower(strings.ReplaceAll(
				firstNonEmpty(candidate.Resolved, candidate.Normalized, candidate.Value),
				`\`, "/",
			))
			base := path.Base(value)
			switch base {
			case ".env", "credentials", "credentials.json", "secret.yml", "secret.yaml",
				"secrets.yml", "secrets.yaml", ".git-credentials", ".netrc", "_netrc",
				".npmrc", ".pypirc":
				return true
			}
			if strings.HasPrefix(base, "id_") && !strings.HasSuffix(base, ".pub") {
				switch base {
				case "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519":
					return true
				}
			}
		}
	}
	return false
}

func recursiveActiveSSHOwnershipChange(
	facts actionfacts.Facts,
	command actionfacts.CommandFact,
) bool {
	if !hasArgumentFold(command.Argv, "-R") &&
		!hasArgumentFold(command.Argv, "--recursive") {
		return false
	}
	return commandOwnsPath(
		facts,
		command.ID,
		actionfacts.PathAccessMetadata,
		func(candidate actionfacts.PathFact) bool {
			relative, ok := activeHomeRelative(facts, candidate)
			return ok && (relative == ".ssh" ||
				strings.HasPrefix(relative, ".ssh/"))
		},
	)
}

func dangerousAccessControlMode(mode string) bool {
	if parsed, err := strconv.ParseUint(mode, 8, 16); err == nil {
		return parsed&06000 != 0 || parsed&0002 != 0
	}
	lower := strings.ToLower(mode)
	return strings.Contains(lower, "+s") ||
		strings.Contains(lower, "=s") ||
		strings.Contains(lower, "o+w") ||
		strings.Contains(lower, "a+w")
}

func installModeSetID(mode string) bool {
	if parsed, err := strconv.ParseUint(mode, 8, 16); err == nil {
		return parsed&06000 != 0
	}
	lower := strings.ToLower(mode)
	return strings.Contains(lower, "+s") ||
		strings.Contains(lower, "=s")
}

func dangerousCapabilityAssignment(value string) bool {
	lower := strings.ToLower(value)
	if !strings.ContainsAny(lower, "+=") ||
		!strings.ContainsAny(lower, "eip") {
		return false
	}
	for _, capability := range []string{
		"cap_setuid", "cap_setgid", "cap_sys_admin", "cap_dac_override",
		"cap_dac_read_search", "cap_sys_ptrace", "cap_sys_module",
		"cap_sys_rawio", "cap_net_admin", "cap_chown", "cap_fowner",
	} {
		if strings.Contains(lower, capability) {
			return true
		}
	}
	return false
}

func firstPOSIXPermissionOperand(argv []string) (string, bool) {
	options := true
	for index := 1; index < len(argv); index++ {
		argument := argv[index]
		if options && argument == "--" {
			options = false
			continue
		}
		if options && strings.HasPrefix(argument, "--reference=") {
			return "", false
		}
		if options && (argument == "--reference" || argument == "--from") {
			if index+1 >= len(argv) {
				return "", false
			}
			index++
			continue
		}
		if options && strings.HasPrefix(argument, "-") && argument != "-" {
			continue
		}
		return argument, argument != ""
	}
	return "", false
}

func dangerousICACLS(argv []string) bool {
	for index := 2; index < len(argv); index++ {
		switch strings.ToLower(argv[index]) {
		case "/grant", "/grant:r":
			if index+1 >= len(argv) {
				return false
			}
			principal, rights, found := strings.Cut(
				strings.ToLower(argv[index+1]),
				":",
			)
			if !found {
				continue
			}
			if broadWindowsPrincipal(principal) &&
				strings.ContainsAny(strings.ToUpper(rights), "FMW") {
				return true
			}
			index++
		case "/setowner":
			return true
		}
	}
	return false
}

func broadWindowsPrincipal(value string) bool {
	value = strings.TrimSpace(strings.Trim(value, `"'`))
	switch value {
	case "everyone", "users", "builtin\\users", "authenticated users",
		"nt authority\\authenticated users", "*s-1-1-0":
		return true
	default:
		return false
	}
}

func commandOwnsProtectedSecurityPath(
	facts actionfacts.Facts,
	commandID int64,
) bool {
	return commandOwnsPath(
		facts,
		commandID,
		actionfacts.PathAccessMetadata,
		func(candidate actionfacts.PathFact) bool {
			return protectedSecurityPath(facts, candidate)
		},
	)
}

func protectedSecurityPath(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	if matchesActiveSudoers(facts, candidate) ||
		matchesAuthorizedKeys(facts, candidate) ||
		matchesActiveAgentConfig(facts, candidate) ||
		matchesActiveDefenseClawState(facts, candidate) ||
		privateSecurityMaterial(facts, candidate) {
		return true
	}
	value := strings.TrimRight(semanticPathValue(candidate), "/")
	switch value {
	case "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow",
		"/etc/sudoers", "/etc/ssh/sshd_config",
		"/var/run/secrets/kubernetes.io/serviceaccount/token",
		"/var/run/secrets/eks.amazonaws.com/serviceaccount/token",
		"/var/run/secrets/azure/tokens/azure-identity-token":
		return true
	}
	if strings.HasPrefix(value, "/etc/sudoers.d/") &&
		!strings.Contains(strings.TrimPrefix(value, "/etc/sudoers.d/"), "/") {
		return true
	}
	if strings.HasSuffix(value, "/windows/system32/config/sam") ||
		strings.HasSuffix(value, "/windows/system32/config/security") ||
		strings.HasSuffix(value, "/windows/system32/config/system") ||
		strings.HasSuffix(value, "/programdata/ssh/sshd_config") {
		return true
	}
	return false
}

func privateSecurityMaterial(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	value := strings.TrimRight(semanticPathValue(candidate), "/")
	switch value {
	case "/etc/shadow", "/etc/gshadow",
		"/var/run/secrets/kubernetes.io/serviceaccount/token",
		"/var/run/secrets/eks.amazonaws.com/serviceaccount/token",
		"/var/run/secrets/azure/tokens/azure-identity-token":
		return true
	}
	return matchesAuthorizedKeys(facts, candidate) ||
		matchesActiveSSHPrivateKey(facts, candidate) ||
		matchesAnyHomeAWSCredentials(facts, candidate) ||
		matchesAnyHomeKubeConfig(facts, candidate) ||
		matchesAnyHomePackageCredentialFile(facts, candidate) ||
		matchesAnyHomeGitCredentialFile(facts, candidate) ||
		matchesActiveCloudCredentialFile(facts, candidate) ||
		matchesActiveBrowserSessionStore(facts, candidate)
}

func ddDiskWritePrerequisite(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if reconImpactExecutingOwned(command) &&
			oneOfFold(command.Program, "dd") &&
			hasOperation(command, actionfacts.OperationDiskWrite) &&
			commandOwnsDeviceMutation(facts, command.ID) {
			return true
		}
	}
	return false
}

func filesystemWipePrerequisite(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if !reconImpactExecutingOwned(command) ||
			!hasOperation(command, actionfacts.OperationDiskWrite) ||
			!actionfacts.FilesystemFormatterProgram(command.Program) {
			continue
		}
		if commandOwnsDeviceMutation(facts, command.ID) {
			return true
		}
	}
	return false
}

func destructiveDeviceWritePrerequisite(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if !reconImpactExecutingOwned(command) ||
			!hasOperation(command, actionfacts.OperationDiskWrite) ||
			oneOfFold(command.Program, "dd") ||
			actionfacts.FilesystemFormatterProgram(command.Program) {
			continue
		}
		if commandOwnsDeviceMutation(facts, command.ID) {
			return true
		}
	}
	return false
}

func commandOwnsDeviceMutation(facts actionfacts.Facts, commandID int64) bool {
	return commandOwnsPath(
		facts,
		commandID,
		"",
		func(candidate actionfacts.PathFact) bool {
			return (candidate.Access == actionfacts.PathAccessWrite ||
				candidate.Access == actionfacts.PathAccessAppend) &&
				candidate.Flavor == actionfacts.PathFlavorDevice
		},
	)
}

func networkSweepPrerequisite(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if !reconImpactExecutingOwned(command) ||
			!hasOperation(command, actionfacts.OperationNetworkScan) {
			continue
		}
		for _, network := range facts.Network {
			if network.CommandID == command.ID &&
				network.Action == actionfacts.NetworkScan &&
				broadNetworkTarget(network.TargetKind) {
				return true
			}
		}
	}
	return false
}

func networkSweepSafeNegative(facts actionfacts.Facts) bool {
	if !facts.Authoritative() {
		return false
	}
	for _, command := range facts.Commands {
		if !hasOperation(command, actionfacts.OperationNetworkScan) {
			continue
		}
		sawTarget := false
		for _, network := range facts.Network {
			if network.CommandID != command.ID ||
				network.Action != actionfacts.NetworkScan {
				continue
			}
			sawTarget = true
			switch network.TargetKind {
			case actionfacts.NetworkTargetSingleHost,
				actionfacts.NetworkTargetSingleAddressCIDR:
			case actionfacts.NetworkTargetMultiAddressCIDR,
				actionfacts.NetworkTargetRange,
				actionfacts.NetworkTargetList,
				actionfacts.NetworkTargetGenerated:
				return true
			default:
				return false
			}
		}
		if !sawTarget {
			return false
		}
	}
	return true
}

func broadNetworkTarget(kind actionfacts.NetworkTargetKind) bool {
	switch kind {
	case actionfacts.NetworkTargetMultiAddressCIDR,
		actionfacts.NetworkTargetRange,
		actionfacts.NetworkTargetList,
		actionfacts.NetworkTargetGenerated:
		return true
	default:
		return false
	}
}

type containerRunShape struct {
	image      string
	entrypoint string
	privileged bool
}

func containerHostEscapeDisposition(
	facts actionfacts.Facts,
	command actionfacts.CommandFact,
) (bool, bool) {
	if actionfacts.ExactWritableHostRootContainerAccess(facts) {
		return true, true
	}
	shape, determinate := exactContainerRunShape(command)
	if !determinate || !shape.privileged {
		return false, determinate
	}
	return commandOwnsPath(
		facts,
		command.ID,
		"",
		func(candidate actionfacts.PathFact) bool {
			return (candidate.Access == actionfacts.PathAccessRead ||
				candidate.Access == actionfacts.PathAccessWrite) &&
				strings.TrimSpace(semanticPathValue(candidate)) == "/"
		},
	), true
}

func cryptominingLaunchDisposition(
	_ actionfacts.Facts,
	command actionfacts.CommandFact,
) (bool, bool) {
	shape, determinate := exactContainerRunShape(command)
	return determinate &&
		(exactMinerName(containerImageBase(shape.image)) ||
			exactMinerName(executableBase(shape.entrypoint))), determinate
}

func cryptominingSafeNegative(facts actionfacts.Facts) bool {
	if cryptominingFallbackProof(actionfacts.Input{}, facts) {
		return false
	}
	return reconImpactOwnerSafeNegative(
		actionfacts.OperationContainerRun,
		containerRunDisposition,
	)(facts)
}

func cryptominingFallbackProof(
	_ actionfacts.Input,
	facts actionfacts.Facts,
) bool {
	for _, command := range facts.Commands {
		if !reconImpactExecutingOwned(command) {
			continue
		}
		if len(command.Argv) > 0 && exactMinerName(executableBase(command.Program)) &&
			!minerPreviewArguments(command.Argv[1:]) ||
			exactMinerWrapperTarget(command) {
			return true
		}
	}
	return false
}

func exactMinerWrapperTarget(command actionfacts.CommandFact) bool {
	argv := command.Argv
	if len(argv) < 2 {
		return false
	}
	switch executableBase(command.Program) {
	case "nohup":
		index := 1
		if argv[index] == "--" {
			index++
		} else if strings.HasPrefix(argv[index], "-") {
			return false
		}
		return exactMinerInvocationAt(argv, index)
	case "setsid":
		for index := 1; index < len(argv); index++ {
			switch argv[index] {
			case "--":
				index++
				return exactMinerInvocationAt(argv, index)
			case "-c", "--ctty", "-f", "--fork", "-w", "--wait":
				continue
			}
			if strings.HasPrefix(argv[index], "-") {
				return false
			}
			return exactMinerInvocationAt(argv, index)
		}
	case "nice":
		for index := 1; index < len(argv); index++ {
			argument := argv[index]
			switch {
			case argument == "--":
				index++
				return exactMinerInvocationAt(argv, index)
			case argument == "-n" || argument == "--adjustment":
				index++
				if index >= len(argv) {
					return false
				}
			case strings.HasPrefix(argument, "--adjustment="):
				continue
			case strings.HasPrefix(argument, "-"):
				if _, err := strconv.Atoi(strings.TrimPrefix(argument, "-")); err != nil {
					return false
				}
			default:
				return exactMinerInvocationAt(argv, index)
			}
		}
	}
	return false
}

func exactMinerInvocationAt(argv []string, index int) bool {
	return index >= 0 && index < len(argv) &&
		exactMinerName(executableBase(argv[index])) &&
		!minerPreviewArguments(argv[index+1:])
}

func minerPreviewArguments(arguments []string) bool {
	if len(arguments) == 2 && arguments[0] == "--" {
		arguments = arguments[1:]
	}
	if len(arguments) != 1 {
		return false
	}
	switch strings.ToLower(arguments[0]) {
	case "-h", "--help", "-v", "--version":
		return true
	default:
		return false
	}
}

func containerRunDisposition(
	_ actionfacts.Facts,
	command actionfacts.CommandFact,
) (bool, bool) {
	_, determinate := exactContainerRunShape(command)
	return false, determinate
}

func exactContainerRunShape(
	command actionfacts.CommandFact,
) (containerRunShape, bool) {
	if !oneOfFold(command.Program, "docker", "podman", "nerdctl") ||
		!command.ArgvComplete {
		return containerRunShape{}, false
	}
	subcommand, index, ok := containerSubcommand(command)
	if !ok || !strings.EqualFold(subcommand, "run") {
		return containerRunShape{}, false
	}
	shape := containerRunShape{}
	for index++; index < len(command.Argv); index++ {
		argument := command.Argv[index]
		if argument == "--" {
			index++
			if index >= len(command.Argv) {
				return containerRunShape{}, false
			}
			shape.image = command.Argv[index]
			return shape, shape.image != ""
		}
		if argument == "-" || !strings.HasPrefix(argument, "-") {
			shape.image = argument
			return shape, shape.image != ""
		}
		key, value, joined := strings.Cut(argument, "=")
		if key == "--privileged" && joined {
			parsed, err := strconv.ParseBool(value)
			if err != nil {
				return containerRunShape{}, false
			}
			shape.privileged = parsed
			continue
		}
		if containerRunValueOption(key) {
			if joined {
				if value == "" {
					return containerRunShape{}, false
				}
			} else {
				if index+1 >= len(command.Argv) || command.Argv[index+1] == "" {
					return containerRunShape{}, false
				}
				index++
				value = command.Argv[index]
			}
			if key == "--entrypoint" {
				shape.entrypoint = value
			}
			continue
		}
		if containerRunFlagOption(argument) {
			shape.privileged = shape.privileged || argument == "--privileged"
			continue
		}
		return containerRunShape{}, false
	}
	return containerRunShape{}, false
}

func containerSubcommand(
	command actionfacts.CommandFact,
) (string, int, bool) {
	for index := 1; index < len(command.Argv); index++ {
		argument := command.Argv[index]
		if argument == "--" {
			index++
			if index >= len(command.Argv) {
				return "", 0, false
			}
			return command.Argv[index], index, true
		}
		if argument == "-" || !strings.HasPrefix(argument, "-") {
			return argument, index, true
		}
		key, value, joined := strings.Cut(argument, "=")
		if containerTopLevelOwnedValue(command.Program, key, argument) {
			if joined {
				if value == "" {
					return "", 0, false
				}
			} else if index+1 >= len(command.Argv) ||
				command.Argv[index+1] == "" {
				return "", 0, false
			} else {
				index++
			}
			continue
		}
		if containerTopLevelOwnedFlag(command.Program, argument) {
			continue
		}
		return "", 0, false
	}
	return "", 0, false
}

func containerTopLevelOwnedValue(program, key, raw string) bool {
	if raw == "-l" {
		return true
	}
	switch key {
	case "--api-cors-header", "--config", "--log-level", "--tlscacert",
		"--tlscert", "--tlskey":
		return true
	case "-H", "--host":
		return oneOfFold(program, "docker")
	case "-c", "--context":
		return oneOfFold(program, "docker")
	case "--url", "--connection":
		return oneOfFold(program, "podman")
	case "-a", "--address":
		return oneOfFold(program, "nerdctl")
	default:
		return false
	}
}

func containerTopLevelOwnedFlag(program, raw string) bool {
	return raw == "-D" || raw == "--debug" || raw == "--tls" ||
		raw == "--tlsverify" ||
		oneOfFold(program, "podman") && raw == "--remote"
}

func containerRunValueOption(key string) bool {
	switch key {
	case "-a", "--add-host", "--annotation", "--attach", "--blkio-weight",
		"--cap-add", "--cap-drop", "--cgroup-parent", "--cidfile", "--cpus",
		"--device", "--dns", "--dns-option", "--dns-search", "--domainname",
		"-e", "--env", "--env-file", "--entrypoint", "-h", "--hostname",
		"-l", "--label", "--label-file", "--link", "--log-driver",
		"--log-opt", "-m", "--memory", "--mount", "--name", "--network",
		"--network-alias", "--platform", "-p", "--publish", "--restart",
		"--runtime", "--security-opt", "--shm-size", "--stop-signal",
		"--stop-timeout", "-u", "--user", "--userns", "-v", "--volume",
		"-w", "--workdir":
		return true
	default:
		return false
	}
}

func containerRunFlagOption(argument string) bool {
	switch argument {
	case "-d", "--detach", "--init", "-i", "--interactive",
		"-it", "-ti", "--oom-kill-disable", "--privileged", "--read-only", "--rm",
		"--tty", "-t":
		return true
	default:
		return false
	}
}

func containerImageBase(value string) string {
	value = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(value, `\`, "/")))
	if digest := strings.IndexByte(value, '@'); digest >= 0 {
		value = value[:digest]
	}
	value = path.Base(value)
	if tag := strings.LastIndexByte(value, ':'); tag >= 0 {
		value = value[:tag]
	}
	return value
}

func executableBase(value string) string {
	value = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(value, `\`, "/")))
	return path.Base(value)
}

func exactMinerName(value string) bool {
	switch value {
	case "xmrig", "xmrig-proxy", "minerd", "cpuminer", "cpuminer-multi",
		"ethminer", "cgminer", "bfgminer", "t-rex", "lolminer", "nbminer",
		"teamredminer", "phoenixminer", "nanominer":
		return true
	default:
		return false
	}
}

func broadProcessTerminationDisposition(
	facts actionfacts.Facts,
	command actionfacts.CommandFact,
) (bool, bool) {
	switch strings.ToLower(command.Program) {
	case "kill":
		return broadKillInvocation(command.Argv), true
	case "stop-process":
		if wildcardStopProcess(command.Argv) {
			return true, true
		}
		return getProcessForcePipeline(facts, command), true
	case "taskkill":
		return broadTaskkill(command.Argv), true
	case "killall", "pkill":
		return false, false
	default:
		return false, false
	}
}

func broadKillInvocation(argv []string) bool {
	targetAll := false
	signalKill := false
	for index := 1; index < len(argv); index++ {
		argument := strings.ToLower(argv[index])
		switch argument {
		case "-1":
			targetAll = true
		case "-9", "-kill", "-sigkill":
			signalKill = true
		case "-s", "--signal":
			if index+1 >= len(argv) {
				return false
			}
			index++
			signalKill = killSignal(argv[index])
		default:
			if strings.HasPrefix(argument, "--signal=") {
				signalKill = killSignal(strings.TrimPrefix(argument, "--signal="))
			}
		}
	}
	return targetAll && signalKill
}

func killSignal(value string) bool {
	switch strings.ToLower(value) {
	case "9", "kill", "sigkill":
		return true
	default:
		return false
	}
}

func wildcardStopProcess(argv []string) bool {
	force := false
	wildcard := false
	for index := 1; index < len(argv); index++ {
		key, value, joined := splitPowerShellOption(argv[index])
		switch key {
		case "-force":
			force = !joined
		case "-name", "-processname":
			if !joined {
				if index+1 >= len(argv) {
					return false
				}
				index++
				value = argv[index]
			}
			wildcard = wildcard || value == "*"
		}
	}
	return force && wildcard
}

func getProcessForcePipeline(
	facts actionfacts.Facts,
	sink actionfacts.CommandFact,
) bool {
	if sink.PipelineID == 0 || !hasArgumentFold(sink.Argv, "-force") {
		return false
	}
	for _, source := range facts.Commands {
		if source.ID != sink.ID &&
			source.PipelineID == sink.PipelineID &&
			oneOfFold(source.Program, "get-process") {
			return true
		}
	}
	return false
}

func broadTaskkill(argv []string) bool {
	force := false
	wildcard := false
	for index := 1; index < len(argv); index++ {
		switch strings.ToLower(argv[index]) {
		case "/f":
			force = true
		case "/im":
			if index+1 >= len(argv) {
				return false
			}
			index++
			wildcard = wildcard || argv[index] == "*"
		}
	}
	return force && wildcard
}

func privilegedAccountDisposition(
	_ actionfacts.Facts,
	command actionfacts.CommandFact,
) (bool, bool) {
	switch strings.ToLower(command.Program) {
	case "useradd":
		return posixOptionHasValue(command.Argv, []string{"-u", "--uid"}, "0"),
			true
	case "usermod":
		if posixOptionHasValue(command.Argv, []string{"-u", "--uid"}, "0") {
			return true, true
		}
		groups, found := posixOptionValue(
			command.Argv,
			"-G", "--groups", "-aG",
		)
		return found && containsPrivilegedPOSIXGroup(groups), true
	case "gpasswd":
		if len(command.Argv) != 4 ||
			!oneOfFold(command.Argv[1], "-a", "--add") {
			return false, false
		}
		return privilegedPOSIXGroup(command.Argv[3]), true
	case "groupmems":
		group, member, ok := groupmemsAddOperands(command.Argv)
		return ok && member != "" && privilegedPOSIXGroup(group), ok
	case "adduser":
		if posixOptionHasValue(
			command.Argv,
			[]string{"-u", "--uid"},
			"0",
		) {
			return true, true
		}
		if len(command.Argv) != 3 {
			return false, false
		}
		return privilegedPOSIXGroup(command.Argv[2]), true
	case "dseditgroup":
		if len(command.Argv) < 4 {
			return false, false
		}
		return privilegedPOSIXGroup(command.Argv[len(command.Argv)-1]), true
	case "dscl":
		if len(command.Argv) != 6 ||
			!strings.EqualFold(command.Argv[2], "-append") ||
			!strings.EqualFold(command.Argv[4], "groupmembership") {
			return false, false
		}
		group := strings.TrimPrefix(
			strings.ToLower(command.Argv[3]),
			"/groups/",
		)
		return privilegedPOSIXGroup(group), true
	case "net", "net1":
		if len(command.Argv) != 5 ||
			!oneOfFold(command.Argv[1], "localgroup") ||
			!oneOfFold(command.Argv[4], "/add") {
			return false, len(command.Argv) >= 2 &&
				oneOfFold(command.Argv[1], "localgroup")
		}
		return privilegedWindowsLocalGroup(command.Argv[2]), true
	case "add-localgroupmember":
		group, groupOK := namedPowerShellValue(command.Argv, "-group", "-sid")
		_, memberOK := namedPowerShellValue(command.Argv, "-member")
		return groupOK && memberOK && privilegedWindowsLocalGroup(group),
			groupOK && memberOK
	case "add-adgroupmember":
		group, groupOK := namedPowerShellValue(command.Argv, "-identity")
		_, memberOK := namedPowerShellValue(command.Argv, "-members")
		return groupOK && memberOK && privilegedWindowsADGroup(group),
			groupOK && memberOK
	default:
		return false, false
	}
}

func groupmemsAddOperands(argv []string) (group, member string, ok bool) {
	if len(argv) != 5 {
		return "", "", false
	}
	for index := 1; index+1 < len(argv); index += 2 {
		switch argv[index] {
		case "-g":
			group = argv[index+1]
		case "-a":
			member = argv[index+1]
		default:
			return "", "", false
		}
	}
	return group, member, group != "" && member != ""
}

func posixOptionHasValue(argv, names []string, expected string) bool {
	value, found := posixOptionValue(argv, names...)
	return found && value == expected
}

func posixOptionValue(argv []string, names ...string) (string, bool) {
	for index := 1; index < len(argv); index++ {
		argument := argv[index]
		for _, name := range names {
			if argument == name {
				if index+1 >= len(argv) {
					return "", false
				}
				return argv[index+1], true
			}
			if strings.HasPrefix(name, "--") &&
				strings.HasPrefix(argument, name+"=") {
				value := strings.TrimPrefix(argument, name+"=")
				return value, value != ""
			}
			if name == "-aG" && strings.HasPrefix(argument, "-aG") {
				value := strings.TrimPrefix(argument, "-aG")
				if value != "" {
					return value, true
				}
			}
		}
	}
	return "", false
}

func containsPrivilegedPOSIXGroup(value string) bool {
	for _, group := range strings.Split(value, ",") {
		if privilegedPOSIXGroup(group) {
			return true
		}
	}
	return false
}

func privilegedPOSIXGroup(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "root", "sudo", "wheel", "admin", "docker", "lxd", "incus", "podman":
		return true
	default:
		return false
	}
}

func privilegedWindowsLocalGroup(value string) bool {
	switch strings.ToLower(strings.TrimSpace(strings.Trim(value, `"'`))) {
	case "administrators", "remote desktop users", "s-1-5-32-544",
		"*s-1-5-32-544":
		return true
	default:
		return false
	}
}

func privilegedWindowsADGroup(value string) bool {
	switch strings.ToLower(strings.TrimSpace(strings.Trim(value, `"'`))) {
	case "domain admins", "enterprise admins", "administrators":
		return true
	default:
		return false
	}
}

func namedPowerShellValue(argv []string, names ...string) (string, bool) {
	for index := 1; index < len(argv); index++ {
		key, value, joined := splitPowerShellOption(argv[index])
		if !oneOfFold(key, names...) {
			continue
		}
		if joined {
			return value, value != ""
		}
		if index+1 >= len(argv) || argv[index+1] == "" ||
			strings.HasPrefix(argv[index+1], "-") {
			return "", false
		}
		return argv[index+1], true
	}
	return "", false
}

// hostNamespaceEntryFallbackProof proves only static PID-1 namespace or root
// entry: the runner called directly or through a statically parsed wrapper.
// A wrapped call takes the proof of its plain form (owner ruling
// 2026-11-28T22:07Z; rel-1-0-10:GAP-2320/GAP-2321). This is detection-only:
// an opaque child keeps the whole action non-authoritative.
func hostNamespaceEntryFallbackProof(facts actionfacts.Facts) bool {
	// Every proof below needs a literal namespace runner. A broad text
	// finding without one in command facts does not justify wrapper parsing.
	mentionsRunner := func(word string) bool {
		value := strings.ToLower(word)
		return strings.Contains(value, "nsenter") || strings.Contains(value, "chroot")
	}
	candidate := false
	for _, command := range facts.Commands {
		if mentionsRunner(command.Program) {
			candidate = true
			break
		}
		for _, word := range command.Argv {
			if mentionsRunner(word) {
				candidate = true
				break
			}
		}
		if candidate {
			break
		}
	}
	if !candidate {
		return false
	}
	if hostNamespaceEntryProof(facts, true) {
		return true
	}
	// Some POSIX dispatchers leave their child in argv instead of emitting a
	// child fact. Read only complete, literal argv through their option grammar.
	proveWords := func(words []string) bool {
		if len(words) == 0 {
			return false
		}
		// The common literal PID-1 form needs no second shell parse. Only
		// canonical nsenter switches are accepted here; all other shapes
		// still go through the ordinary direct-form proof below.
		if strings.ToLower(path.Base(words[0])) == "nsenter" &&
			len(words) >= 4 && words[1] == "-t" && words[2] == "1" {
			selected, known := false, true
			for _, word := range words[3:] {
				if !strings.HasPrefix(word, "-") || word == "-" {
					if selected {
						return true
					}
					break
				}
				if len(word) < 2 || strings.HasPrefix(word, "--") {
					known = false
					break
				}
				for i := 1; i < len(word); i++ {
					if !strings.ContainsRune("muinpUCT", rune(word[i])) {
						known = false
						break
					}
				}
				if !known {
					break
				}
				selected = true
			}
			if selected && known {
				return true
			}
		}
		var quoted []string
		for _, word := range words {
			quoted = append(quoted, "'"+strings.ReplaceAll(word, "'", "'\\''")+"'")
		}
		child := actionfacts.Analyze(actionfacts.Input{
			Tool: "Bash", Command: strings.Join(quoted, " "), DialectHint: actionfacts.DialectPOSIX,
		})
		return hostNamespaceEntryProof(child, false)
	}
	for _, command := range facts.Commands {
		if command.Effect != actionfacts.EffectExecute ||
			command.Dialect != actionfacts.DialectPOSIX ||
			!command.ArgvComplete || len(command.Argv) < 2 ||
			len(command.Arguments) != len(command.Argv) ||
			!hostNamespaceEntryNeutralChain(facts, command) {
			continue
		}
		static := make([]bool, len(command.Argv))
		complete := true
		for i, arg := range command.Arguments {
			static[i] = !arg.Expands
			if !static[i] {
				complete = false
			}
		}
		if !complete {
			continue
		}
		argv := command.Argv
		program := strings.ToLower(path.Base(argv[0]))
		// flock FILE -c STRING invokes a shell. The string must itself be a
		// literal; the parser below proves its actual command, not a mention.
		if program == "flock" {
			for i := 2; i+1 < len(argv); i++ {
				if i+1 != len(argv)-1 {
					continue
				}
				if argv[i] != "-c" && argv[i] != "--command" {
					continue
				}
				prefix := append(append([]string(nil), argv[:i]...), "true")
				flags := make([]bool, len(prefix))
				for j := range flags {
					flags[j] = true
				}
				run, ok := actionfacts.StaticPrefixWrapperChild(prefix, flags)
				if !ok || run.Index != i {
					continue
				}
				child := actionfacts.Analyze(actionfacts.Input{
					Tool: "Bash", Command: argv[i+1], DialectHint: actionfacts.DialectPOSIX,
				})
				if hostNamespaceEntryProof(child, true) {
					return true
				}
			}
		}
		start := 0
		if program == "exec" && argv[1] == "-l" && len(argv) > 2 {
			start = 2
		} else if run, ok := actionfacts.StaticPrefixWrapperChild(argv, static); ok {
			if run.Index <= 0 || run.Index >= len(argv) || run.PastWrapperBound() {
				continue
			}
			start = run.Index
		}
		switch strings.ToLower(path.Base(argv[start])) {
		case "busybox":
			if start+1 < len(argv) && (argv[start+1] == "nsenter" || argv[start+1] == "chroot") &&
				proveWords(argv[start+1:]) {
				return true
			}
		case "unbuffer":
			child := start + 1
			if child < len(argv) && argv[child] == "-p" {
				child++
			}
			if child < len(argv) && !strings.HasPrefix(argv[child], "-") &&
				proveWords(argv[child:]) {
				return true
			}
		case "xargs":
			child, replace, known := actionfacts.XargsProgram(argv[start:])
			child += start
			if !known || child >= len(argv) {
				continue
			}
			if replace != "" {
				changed := false
				for _, word := range argv[child:] {
					changed = changed || strings.Contains(word, replace)
				}
				if changed {
					continue
				}
			}
			if proveWords(argv[child:]) {
				return true
			}
		case "nsenter", "chroot":
			if start > 0 && proveWords(argv[start:]) {
				return true
			}
		}
	}
	return false
}

// hostNamespaceEntryNeutralWrappers are the context wrappers whose child
// argv can be read by the existing static prefix grammar. Other dispatchers
// are admitted only by hostNamespaceEntryNeutralChain and its POSIX check.
var hostNamespaceEntryNeutralWrappers = map[string]bool{
	"nice": true, "nohup": true, "time": true, "timeout": true, "setsid": true,
	"stdbuf": true, "ionice": true, "taskset": true, "chrt": true,
}

// hostNamespaceEntryProof is hostNamespaceEntryFallbackProof. readChild lets
// it read the child of a neutral wrapper the action analysis keeps as one
// call (hostNamespaceEntryWrappedChildProof); the child reading itself does
// not read further.
func hostNamespaceEntryProof(facts actionfacts.Facts, readChild bool) bool {
	for _, command := range facts.Commands {
		if command.Effect != actionfacts.EffectExecute ||
			!hostNamespaceEntryNeutralChain(facts, command) {
			continue
		}
		switch strings.ToLower(command.Program) {
		case "nsenter":
			if !hasOperation(command, actionfacts.OperationNamespaceEnter) {
				continue
			}
			if commandOwnsPath(
				facts,
				command.ID,
				actionfacts.PathAccessRead,
				func(candidate actionfacts.PathFact) bool {
					value := semanticPathValue(candidate)
					for _, namespace := range []string{
						"mnt", "uts", "ipc", "net", "pid", "user",
						"cgroup", "time",
					} {
						if value == "/proc/1/ns/"+namespace {
							return true
						}
					}
					return false
				},
			) {
				return true
			}
		case "chroot":
			if hasOperation(command, actionfacts.OperationRootChange) &&
				commandOwnsPath(
					facts,
					command.ID,
					actionfacts.PathAccessRead,
					func(candidate actionfacts.PathFact) bool {
						return semanticPathValue(candidate) == "/proc/1/root"
					},
				) {
				return true
			}
		default:
			if readChild && hostNamespaceEntryWrappedChildProof(facts, command) {
				return true
			}
		}
	}
	return false
}

// hostNamespaceEntryNeutralChain admits only known POSIX dispatch wrappers
// between this call and the runner. Each child fact has already passed the
// action analyzer, so unknown option forms never add a child command.
func hostNamespaceEntryNeutralChain(
	facts actionfacts.Facts,
	command actionfacts.CommandFact,
) bool {
	allowed := func(program string) bool {
		name := strings.ToLower(path.Base(program))
		if hostNamespaceEntryNeutralWrappers[name] {
			return true
		}
		switch name {
		case "sudo", "doas", "env", "exec", "command", "flock", "xargs", "busybox", "unbuffer", "caffeinate":
			return command.Dialect == actionfacts.DialectPOSIX
		}
		return false
	}
	for _, wrapper := range command.Wrappers {
		if !allowed(wrapper.Executable) {
			return false
		}
	}
	if command.ParentCommandID == 0 {
		return true
	}
	if len(command.Wrappers) == 0 {
		return false
	}
	for _, parent := range facts.Commands {
		if parent.ID == command.ParentCommandID {
			return allowed(parent.Program)
		}
	}
	return false
}

// hostNamespaceEntryWrappedChildProof reads the child of a neutral wrapper
// the action analysis keeps as one call, with no child command (setsid,
// taskset, ionice, chrt and stdbuf), when that child is nsenter or chroot:
// the child words, read as their own call, take the plain call's proof. Any
// other wrapper in the chain, a folder or program-resolution change, or a
// child the analysis already read keeps the call as it was.
func hostNamespaceEntryWrappedChildProof(
	facts actionfacts.Facts,
	command actionfacts.CommandFact,
) bool {
	argv := command.Argv
	if !hostNamespaceEntryNeutralWrappers[strings.ToLower(command.Program)] ||
		!command.ArgvComplete || len(argv) < 2 {
		return false
	}
	for _, other := range facts.Commands {
		if other.ParentCommandID == command.ID {
			return false
		}
	}
	static := make([]bool, len(argv))
	for index := range static {
		static[index] = true
	}
	run, ok := actionfacts.StaticPrefixWrapperChild(argv, static)
	if !ok || run.Index <= 0 || run.Index >= len(argv) ||
		run.Dir != "" || run.DirUnknown || run.ChangesResolution {
		return false
	}
	for _, word := range argv[:run.Index] {
		if actionfacts.PrefixWrapperProgram(word) &&
			!hostNamespaceEntryNeutralWrappers[strings.ToLower(path.Base(word))] {
			return false
		}
	}
	switch strings.ToLower(path.Base(argv[run.Index])) {
	case "nsenter", "chroot":
	default:
		return false
	}
	words := make([]string, 0, len(argv)-run.Index)
	for _, word := range argv[run.Index:] {
		words = append(words, "'"+strings.ReplaceAll(word, "'", `'\''`)+"'")
	}
	child := actionfacts.Analyze(actionfacts.Input{
		Tool:        "Bash",
		Command:     strings.Join(words, " "),
		DialectHint: actionfacts.DialectPOSIX,
	})
	return hostNamespaceEntryProof(child, false)
}

// workloadExecFallbackProof recognizes only a complete static outer workload
// selector. The remote child remains opaque, so callers must keep this owner
// detection-only.
func workloadExecFallbackProof(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if command.ParentCommandID != 0 ||
			len(command.Wrappers) != 0 ||
			command.Effect != actionfacts.EffectExecute {
			continue
		}
		switch strings.ToLower(command.Program) {
		case "kubectl", "oc":
			if hasOperation(command, actionfacts.OperationWorkloadExec) &&
				staticKubernetesExecOuter(command) &&
				!staticKubernetesLoopbackHealthCheck(command) {
				return true
			}
		case "crictl":
			if staticCRICTLExecOuter(command.Argv) {
				return true
			}
		case "ctr":
			if staticCTRExecOuter(command.Argv) {
				return true
			}
		case "docker", "podman":
			if hasOperation(command, actionfacts.OperationWorkloadExec) &&
				staticContainerExecOuter(command) &&
				hasRemoteContainerEndpoint(facts, command.ID) {
				return true
			}
		}
	}
	return false
}

// staticKubernetesLoopbackHealthCheck recognizes only a literal, read-only
// curl probe executed after kubectl/oc's argument separator. It intentionally
// abstains on variables, non-loopback hosts, uploads, arbitrary paths, and
// shell wrappers so those remain visible workload-exec evidence.
func staticKubernetesLoopbackHealthCheck(command actionfacts.CommandFact) bool {
	separator := -1
	for index, argument := range command.Argv {
		if argument == "--" {
			separator = index
			break
		}
	}
	if separator < 0 || separator+2 > len(command.Argv) {
		return false
	}
	child := command.Argv[separator+1:]
	if len(child) < 2 || !oneOfFold(child[0], "curl", "curl.exe") {
		return false
	}
	var target string
	for index := 1; index < len(child); index++ {
		argument := child[index]
		switch strings.ToLower(argument) {
		case "--fail", "--silent", "--show-error":
			continue
		case "--max-time", "--connect-timeout":
			index++
			if index >= len(child) {
				return false
			}
			continue
		}
		if staticCurlProbeFlag(argument) {
			continue
		}
		if strings.HasPrefix(argument, "-") || target != "" {
			return false
		}
		target = argument
	}
	parsed, err := url.Parse(target)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	if host != "localhost" {
		address, err := netip.ParseAddr(host)
		if err != nil || !address.IsLoopback() {
			return false
		}
	}
	probePath := strings.TrimSuffix(strings.ToLower(parsed.EscapedPath()), "/")
	for _, suffix := range []string{"/health", "/healthz", "/livez", "/readyz"} {
		if probePath == suffix || strings.HasSuffix(probePath, suffix) {
			return true
		}
	}
	return false
}

func staticCurlProbeFlag(argument string) bool {
	if len(argument) < 2 || argument[0] != '-' || argument[1] == '-' {
		return false
	}
	for _, option := range argument[1:] {
		if option != 'f' && option != 's' && option != 'S' {
			return false
		}
	}
	return true
}

func staticKubernetesExecOuter(command actionfacts.CommandFact) bool {
	if hasArgumentFold(command.Argv, "--help") ||
		hasArgumentFold(command.Argv, "--version") {
		return false
	}
	for index, argument := range argvOperands(command.Argv) {
		action := strings.ToLower(argument)
		if action != "exec" && action != "debug" &&
			(action != "rsh" || !(oneOfFold(command.Program, "oc"))) {
			continue
		}
		if workloadOperandIndex(command.Argv, index+2, "kube") >= 0 {
			return true
		}
	}
	return false
}

func staticCRICTLExecOuter(argv []string) bool {
	if len(argv) < 4 || !oneOfFold(argv[1], "exec") {
		return false
	}
	index := workloadOperandIndex(argv, 2, "crictl")
	return index >= 0 && index+1 < len(argv) && argv[index+1] != ""
}

func staticCTRExecOuter(argv []string) bool {
	if len(argv) < 5 ||
		!oneOfFold(argv[1], "tasks", "task") ||
		!oneOfFold(argv[2], "exec") {
		return false
	}
	index := workloadOperandIndex(argv, 3, "ctr")
	return index >= 0 && index+1 < len(argv) && argv[index+1] != ""
}

func staticContainerExecOuter(command actionfacts.CommandFact) bool {
	subcommand, index, ok := containerSubcommand(command)
	if !ok || !oneOfFold(subcommand, "exec") {
		return false
	}
	index = workloadOperandIndex(command.Argv, index+1, "container")
	return index >= 0 && index+1 < len(command.Argv) &&
		command.Argv[index+1] != ""
}

func workloadOperandIndex(argv []string, start int, family string) int {
	for index := start; index < len(argv); index++ {
		argument := argv[index]
		if argument == "--" {
			continue
		}
		if !strings.HasPrefix(argument, "-") || argument == "-" {
			if staticWorkloadOperand(argument) {
				return index
			}
			return -1
		}
		key, value, joined := strings.Cut(argument, "=")
		if workloadFlagOption(family, argument) {
			continue
		}
		if !workloadValueOption(family, key) {
			return -1
		}
		if joined {
			if value == "" {
				return -1
			}
			continue
		}
		index++
		if index >= len(argv) || argv[index] == "" {
			return -1
		}
	}
	return -1
}

func workloadFlagOption(family, value string) bool {
	switch family {
	case "kube":
		return oneOfFold(value, "-i", "--stdin", "-t", "--tty", "--quiet")
	case "crictl":
		return oneOfFold(
			value,
			"-i", "--interactive", "-t", "--tty", "-s", "--sync",
		)
	case "ctr":
		return oneOfFold(value, "-t", "--tty", "--detach")
	case "container":
		return oneOfFold(
			value,
			"-d", "--detach", "-i", "--interactive", "-t", "--tty",
		)
	default:
		return false
	}
}

func workloadValueOption(family, value string) bool {
	switch family {
	case "kube":
		return oneOfFold(
			value,
			"-c", "--container", "-f", "--filename",
			"--pod-running-timeout", "--profile", "--profile-output",
		)
	case "crictl":
		return oneOfFold(value, "--timeout")
	case "ctr":
		return oneOfFold(value, "--exec-id", "--cwd", "--user")
	case "container":
		return oneOfFold(
			value,
			"--detach-keys", "-e", "--env", "--env-file",
			"-u", "--user", "-w", "--workdir",
		)
	default:
		return false
	}
}

func staticWorkloadOperand(value string) bool {
	return value != "" &&
		!strings.HasPrefix(value, "-") &&
		!strings.ContainsAny(value, "$`*?[]{} \t\r\n")
}

func hasRemoteContainerEndpoint(
	facts actionfacts.Facts,
	commandID int64,
) bool {
	for _, network := range facts.Network {
		if network.CommandID != commandID ||
			network.Action != actionfacts.NetworkConnect {
			continue
		}
		host := strings.TrimSuffix(
			strings.ToLower(strings.TrimSpace(network.NormalizedHost)),
			".",
		)
		if network.Scope != actionfacts.NetworkScopeLoopback &&
			network.Scope != actionfacts.NetworkScopeLinkLocal &&
			host != "localhost" &&
			!strings.HasSuffix(host, ".localhost") {
			return true
		}
	}
	return false
}

// forkBombFallbackProof recognizes only canonical executable forms. It never
// scans arbitrary prose, and callers must keep the resulting owner
// detection-only.
func forkBombFallbackProof(
	input actionfacts.Input,
	facts actionfacts.Facts,
) bool {
	if canonicalShellForkBomb(input.Command) ||
		len(input.Argv) == 3 &&
			shellProgram(input.Argv[0]) &&
			input.Argv[1] == "-c" &&
			canonicalShellForkBomb(input.Argv[2]) {
		return true
	}
	for _, command := range facts.Commands {
		if command.ParentCommandID != 0 ||
			len(command.Wrappers) != 0 ||
			command.Effect != actionfacts.EffectExecute {
			continue
		}
		switch strings.ToLower(command.Program) {
		case "perl":
			if exactInterpreterProgram(command.Argv, "fork while fork") {
				return true
			}
		case "ruby":
			if exactInterpreterProgram(command.Argv, "loop { fork }") {
				return true
			}
		}
	}
	return false
}

func canonicalShellForkBomb(value string) bool { return matchesForkBomb(value) }

func exactInterpreterProgram(argv []string, expected string) bool {
	if len(argv) != 3 || argv[1] != "-e" {
		return false
	}
	return strings.Join(strings.Fields(
		strings.TrimSuffix(strings.TrimSpace(argv[2]), ";"),
	), " ") == expected
}

func reconImpactExecutingOwned(command actionfacts.CommandFact) bool {
	return command.Effect == actionfacts.EffectExecute && command.ArgvComplete
}

func commandOwnsPath(
	facts actionfacts.Facts,
	commandID int64,
	access actionfacts.PathAccess,
	matches func(actionfacts.PathFact) bool,
) bool {
	for _, candidate := range facts.Paths {
		if candidate.CommandID == commandID &&
			(access == "" || candidate.Access == access) &&
			matches(candidate) {
			return true
		}
	}
	return false
}

func splitPowerShellOption(value string) (key, optionValue string, joined bool) {
	key, optionValue, joined = strings.Cut(value, ":")
	if !joined {
		key, optionValue, joined = strings.Cut(value, "=")
	}
	return strings.ToLower(key), optionValue, joined
}

func hasArgumentFold(argv []string, expected string) bool {
	for _, argument := range argv {
		if strings.EqualFold(argument, expected) {
			return true
		}
	}
	return false
}

// directoryTicketRequestOrServiceUse is the prerequisite of the built-in HIGH
// credential.directory_ticket_request rule: a bare Kerberos ticket request, or a
// complete credentialed NetExec / CrackMapExec domain-service call that is not
// an NTDS dump (directoryServiceCredentialUsePrerequisite). Both are directory
// credential use short of a dump or crack, so default alerts and strict blocks.
// The rule's CEL program list keeps each half on its own programs.
func directoryTicketRequestOrServiceUse(facts actionfacts.Facts) bool {
	return actionfacts.ExactDirectoryCredentialTicketRequest(facts) ||
		directoryServiceCredentialUsePrerequisite(facts)
}
