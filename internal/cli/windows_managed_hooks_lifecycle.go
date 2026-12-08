// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"
	"unsafe"

	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/enterprisepolicy"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/hookcli"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/pathidentity"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"github.com/spf13/cobra"
	"golang.org/x/sys/windows"
)

const (
	windowsManagedHooksLifecycleSchema         = 4
	windowsManagedHooksLifecycleLegacySchema   = 3
	windowsManagedHooksLifecycleJournalMax     = 32 << 20
	windowsManagedHooksLifecycleJournalFile    = "managed-hooks-lifecycle-journal.json"
	windowsManagedHooksLifecycleRecoverySchema = 1
	windowsManagedHooksLifecycleRecoveryLeaf   = "managed-hooks-lifecycle-journal.v3.quarantine"
	windowsManagedHooksLifecycleSelectorLeaf   = ".defenseclaw-managed-runtime-selector.state"
)

type windowsManagedHooksLifecycleJournal struct {
	SchemaVersion         int                                                        `json:"schema_version"`
	TransactionID         string                                                     `json:"transaction_id,omitempty"`
	Phase                 string                                                     `json:"phase"`
	ManifestPath          string                                                     `json:"manifest_path"`
	ManifestFingerprint   string                                                     `json:"manifest_fingerprint"`
	HookBinary            string                                                     `json:"hook_binary"`
	GatewayAddr           string                                                     `json:"gateway_addr"`
	GatewayServiceName    string                                                     `json:"gateway_service_name"`
	Targets               []windowsManagedHooksTeardownTarget                        `json:"targets"`
	PriorClaudeTargetSIDs []string                                                   `json:"prior_claude_target_sids"`
	Claude                enterprisehooks.WindowsClaudeManagedPolicyTeardownSnapshot `json:"claude"`
	PriorCursorTargets    []enterprisehooks.WindowsCursorManagedRuntimeTarget        `json:"prior_cursor_targets"`
	Cursor                enterprisehooks.WindowsCursorManagedPolicyTeardownSnapshot `json:"cursor"`
	RuntimeSelectors      []enterprisehooks.WindowsManagedRuntimeSelectorSnapshot    `json:"runtime_selectors"`
}

type windowsManagedHooksLifecycleReport struct {
	SchemaVersion         int    `json:"schema_version"`
	Action                string `json:"action"`
	OK                    bool   `json:"ok"`
	JournalPath           string `json:"journal_path,omitempty"`
	TransactionID         string `json:"transaction_id,omitempty"`
	QuarantinePath        string `json:"quarantine_path,omitempty"`
	Adopted               bool   `json:"adopted,omitempty"`
	LegacyActivationState string `json:"legacy_activation_state,omitempty"`
	Phase                 string `json:"phase,omitempty"`
	// Leftovers names what the rollback of a first standalone install
	// could not remove (rollbackWindowsStandaloneFirstInstallFootprint).
	Leftovers []string `json:"leftovers,omitempty"`
	// CursorAdapterRestored is set when a capture wrote this release's
	// Cursor enterprise adapter back over a changed or deleted one
	// (GAP-2474, GAP-2479), so the lifecycle result can say so (GAP-2480).
	CursorAdapterRestored bool `json:"cursor_adapter_restored,omitempty"`
	// RetireSkipped names each account whose old managed runtime
	// generations a retire left in place because the account's DefenseClaw
	// folder has permissions DefenseClaw could not verify or apply (#1105,
	// GAP-0781): "<connector> generations of <account>: <reason>".
	RetireSkipped []string `json:"retire_skipped,omitempty"`
	// Collected is how many old managed runtime generations a collect
	// removed (#1105, GAP-0211).
	Collected int    `json:"collected,omitempty"`
	Error     string `json:"error,omitempty"`
	// KeptLinks are the links on a vendor machine folder (Codex, Cursor, Claude
	// Code) that a restore did not read or write through; the connector's part of
	// the restore was skipped and the rollback went on (GAP-0900).
	KeptLinks []string `json:"kept_links,omitempty"`
	// Orphaned-selector pruning evidence. selector_paths is reported whenever
	// it resolved, including on failure, so the installer's fallback can act
	// on exactly these files and nothing else.
	PrunedSelectors []windowsManagedHooksPrunedSelector `json:"pruned_selectors,omitempty"`
	SelectorPaths   []string                            `json:"selector_paths,omitempty"`
	SkipConnector   string                              `json:"skip_connector,omitempty"`
	SkipReason      string                              `json:"skip_reason,omitempty"`
}

type windowsManagedHooksLifecycleContext struct {
	opts             connector.WindowsCodexMachineRequirementsOptions
	manifestPath     string
	journalPath      string
	pendingPath      string
	deploymentPath   string
	transactionsPath string
	gatewayPath      string
	runtimePath      string
	targets          []windowsManagedHooksTeardownTarget
	claudeTargets    []string
	cursorTargets    []enterprisehooks.WindowsCursorManagedRuntimeTarget
	fingerprint      string
}

type windowsManagedHooksLifecyclePending struct {
	SchemaVersion int    `json:"schema_version"`
	Snapshot      string `json:"snapshot"`
	CreatedAt     string `json:"created_at"`
}

type windowsManagedHooksLifecycleSnapshot struct {
	SchemaVersion int                                        `json:"schema_version"`
	ID            string                                     `json:"id"`
	Directory     string                                     `json:"directory"`
	Files         []windowsManagedHooksLifecycleSnapshotFile `json:"files"`
	Recovery      json.RawMessage                            `json:"managed_hooks_lifecycle_recovery"`
}

type windowsManagedHooksLifecycleSnapshotFile struct {
	Path    string `json:"path"`
	Existed bool   `json:"existed"`
	Backup  string `json:"backup"`
}

type windowsManagedHooksLifecycleTransaction struct {
	ID        string
	Directory string
	Snapshot  windowsManagedHooksLifecycleSnapshot
}

type windowsManagedHooksLifecycleRecoveryBinding struct {
	SchemaVersion            int    `json:"schema_version"`
	TransactionID            string `json:"transaction_id"`
	State                    string `json:"state"`
	JournalPath              string `json:"journal_path"`
	JournalSHA256            string `json:"journal_sha256"`
	JournalFileIdentity      string `json:"journal_file_identity"`
	JournalSchemaVersion     int    `json:"journal_schema_version"`
	JournalPhase             string `json:"journal_phase"`
	ManifestSHA256           string `json:"manifest_sha256"`
	OldGatewaySHA256         string `json:"old_gateway_sha256"`
	ReplacementGatewaySHA256 string `json:"replacement_gateway_sha256"`
	QuarantinePath           string `json:"quarantine_path"`
}

type windowsManagedHooksLifecycleFileRenameInfo struct {
	ReplaceIfExists uint32
	RootDirectory   windows.Handle
	FileNameLength  uint32
	FileName        [1]uint16
}

type windowsManagedHooksClaudeLifecycleCapture struct {
	opts     enterprisehooks.WindowsClaudeManagedPolicyTeardownOptions
	snapshot enterprisehooks.WindowsClaudeManagedPolicyTeardownSnapshot
}

func newWindowsManagedHooksLifecycleCommand() *cobra.Command {
	command := &cobra.Command{
		Use:    "managed-hooks-lifecycle-snapshot",
		Short:  "Transactionally snapshot managed machine-hook enrollment",
		Hidden: true,
	}
	for _, action := range []string{
		"capture", "classify-activation", "collect", "prune-orphaned-selectors",
		"restore", "retire", "retire-committed",
	} {
		action := action
		var jsonOutput bool
		var stagedRetire bool
		child := &cobra.Command{
			Use:          action,
			Short:        action + " the managed machine-hook lifecycle snapshot",
			Hidden:       true,
			Args:         cobra.NoArgs,
			SilenceUsage: true,
			RunE: func(cmd *cobra.Command, _ []string) error {
				report, err := runWindowsManagedHooksLifecycleWithStagedRetire(action, stagedRetire)
				if jsonOutput {
					if encodeErr := json.NewEncoder(cmd.OutOrStdout()).Encode(report); encodeErr != nil {
						if err == nil {
							return encodeErr
						}
						return fmt.Errorf(
							"managed-hook lifecycle snapshot %s failed and its JSON report could not be encoded",
							action,
						)
					}
				} else if err == nil {
					fmt.Fprintf(
						cmd.OutOrStdout(),
						"Windows managed-hook lifecycle snapshot %s: %s\n",
						action,
						report.Phase,
					)
				}
				if err != nil {
					return fmt.Errorf("managed-hook lifecycle snapshot %s failed", action)
				}
				return nil
			},
		}
		child.Flags().BoolVar(&jsonOutput, "json", false, "emit machine-readable JSON")
		if action == "retire" {
			child.Flags().BoolVar(&stagedRetire, "staged-retire", false, "retire a committed standalone journal with the verified Setup gateway")
		}
		command.AddCommand(child)
	}
	return command
}

func runWindowsManagedHooksLifecycleWithStagedRetire(
	action string,
	stagedRetire bool,
) (windowsManagedHooksLifecycleReport, error) {
	report := windowsManagedHooksLifecycleReport{
		SchemaVersion: windowsManagedHooksLifecycleSchema,
		Action:        action,
	}
	fail := func(err error) (windowsManagedHooksLifecycleReport, error) {
		report.OK = false
		report.Error = err.Error()
		return report, err
	}
	if action != "capture" && action != "restore" && action != "retire" &&
		action != "retire-committed" && action != "classify-activation" && action != "collect" &&
		action != "prune-orphaned-selectors" {
		return fail(fmt.Errorf("unsupported managed-hook lifecycle snapshot action %q", action))
	}
	if err := enterpriseHooksPlatformPreflight(); err != nil {
		return fail(err)
	}
	ctx, err := resolveWindowsManagedHooksLifecycleContext(stagedRetire)
	if err != nil {
		return fail(err)
	}
	report.JournalPath = ctx.journalPath
	pending, err := readWindowsManagedHooksLifecycleTransaction(ctx)
	if err != nil {
		return fail(err)
	}
	pendingExists := pending != nil
	if stagedRetire && (action != "retire" || pendingExists) {
		return fail(errors.New("staged managed-hook retirement requires a committed journal with no pending transaction"))
	}
	if action == "collect" {
		skipped, collected, err := collectWindowsManagedHooksLifecycleGenerations(ctx, pendingExists)
		if err != nil {
			return fail(err)
		}
		report.RetireSkipped = skipped
		report.Collected = collected
		report.Phase = "collected"
		report.OK = true
		return report, nil
	}
	if action != "retire" && !pendingExists {
		return fail(errors.New(
			"managed-hook lifecycle snapshot requires an authenticated pending lifecycle transaction",
		))
	}
	if action == "retire-committed" {
		report, err = retireCommittedWindowsManagedHooksLifecycle(ctx, *pending, report)
		if err != nil {
			return fail(err)
		}
		return report, nil
	}
	if action == "prune-orphaned-selectors" {
		result, err := newWindowsManagedHooksSelectorPrune(ctx, *pending).run()
		report.TransactionID = pending.ID
		report.SelectorPaths = result.SelectorPaths
		report.PrunedSelectors = result.PrunedSelectors
		if err != nil {
			return fail(err)
		}
		report.OK = true
		report.Phase = result.Phase
		report.SkipConnector = result.SkipConnector
		report.SkipReason = result.SkipReason
		return report, nil
	}
	if action == "classify-activation" {
		manifestSHA256, err := hashWindowsManagedHooksLifecycleTrustedFile(
			ctx.manifestPath,
			windowsManagedHooksLifecycleJournalMax,
			"Windows enterprise hook target manifest",
		)
		if err != nil {
			return fail(err)
		}
		state, err := classifyLegacyWindowsManagedHooksActivation(ctx, manifestSHA256)
		if err != nil {
			return fail(err)
		}
		report.OK = true
		report.TransactionID = pending.ID
		report.LegacyActivationState = state
		report.Phase = "classified"
		return report, nil
	}

	transactionID := ""
	if pending != nil {
		transactionID = pending.ID
	} else if action == "retire" {
		if _, statErr := os.Lstat(ctx.journalPath); errors.Is(statErr, os.ErrNotExist) {
			transactionID = ""
		} else if statErr != nil {
			return fail(statErr)
		} else {
			transactionID, err = windowsManagedHooksLifecycleCommittedTransactionID(ctx)
			if err != nil {
				return fail(err)
			}
		}
	}
	report.TransactionID = transactionID

	identity := windowsManagedHooksLifecycleJournal{
		SchemaVersion:       windowsManagedHooksLifecycleSchema,
		TransactionID:       transactionID,
		ManifestPath:        ctx.manifestPath,
		ManifestFingerprint: ctx.fingerprint,
		HookBinary:          ctx.opts.HookBinary,
		GatewayAddr:         ctx.opts.GatewayAddr,
		GatewayServiceName:  ctx.opts.GatewayServiceName,
		Targets:             ctx.targets,
	}
	switch action {
	case "capture":
		if _, err := os.Lstat(ctx.journalPath); err == nil {
			return fail(errors.New("managed-hook lifecycle snapshot journal already exists"))
		} else if !errors.Is(err, os.ErrNotExist) {
			return fail(err)
		}
		if err := windowsManagedHooksRefuseLinkedVendorFolders(); err != nil {
			return fail(err)
		}
		if err := windowsManagedHooksVendorFolderTakeBack(); err != nil {
			return fail(err)
		}
		if enterprisehooks.WindowsStandaloneProcess() {
			// DefenseClaw's own Claude Code drop-in, edited or deleted, is put
			// back from its ownership record before the snapshot reads it:
			// the snapshot refused it as an administrator edit and Setup
			// /repair failed 1603 (GAP-1108). A drop-in it cannot put back is
			// left to the snapshot, which names the refusal. A drop-in or
			// requirements.toml whose access list alone drifted is healed
			// first, so the snapshot does not refuse DefenseClaw's own bytes
			// (GAP-2388); this run owns config.yaml and rewrites it itself.
			_ = healWindowsStandaloneRightsOnlyDrift(windowsRightsOnlyHealScope{actor: windowsRightsOnlyHealBySetup})
			_, _ = enterprisehooks.RestoreWindowsClaudeManagedPolicyDrift()
		}
		current, active, err := enterprisehooks.ReadWindowsClaudeManagedPolicyTargets()
		if err != nil {
			return fail(err)
		}
		prior, err := windowsManagedHooksPartialClaudeTargets(
			ctx.claudeTargets,
			current,
			active,
		)
		if err != nil {
			return fail(err)
		}
		priorOpts := windowsManagedHooksClaudeOptions(ctx.opts, prior)
		snapshot, err := enterprisehooks.CaptureWindowsClaudeManagedPolicySnapshot(priorOpts)
		if err != nil {
			return fail(err)
		}
		// Mirror of the Cursor reclaim invariant: Capture may reclaim an
		// identity-drifted Claude managed policy, in which case the returned
		// snapshot has PolicyExisted=false even though `prior` was computed
		// from the pre-reclaim active state. The journal validator binds target
		// presence to the policy snapshot; align
		// them by zeroing `prior` when the snapshot is empty. The subsequent
		// Claude install re-publishes targets fresh.
		if !snapshot.PolicyExisted {
			prior = prior[:0]
		}
		currentCursor, cursorActive, restored, err := readWindowsManagedHooksLifecycleCursorTargets(ctx.opts.HookBinary)
		report.CursorAdapterRestored = restored
		if err != nil {
			return fail(err)
		}
		priorCursor, err := windowsManagedHooksPartialCursorTargets(
			ctx.cursorTargets,
			currentCursor,
			cursorActive,
		)
		if err != nil {
			return fail(err)
		}
		cursorSnapshot, err := enterprisehooks.CaptureWindowsCursorManagedPolicySnapshot(
			windowsManagedHooksCursorOptions(ctx.opts, priorCursor),
		)
		if err != nil {
			return fail(err)
		}
		// Capture may reclaim an identity-drifted Cursor managed policy, in
		// which case the returned snapshot has PolicyActive=false even though
		// priorCursor was computed from the pre-reclaim active state. The
		// journal validator binds target presence to the policy snapshot, so
		// re-align the two by zeroing priorCursor when the snapshot is
		// inactive. The subsequent Cursor install re-publishes targets fresh.
		if !cursorSnapshot.PolicyActive {
			priorCursor = []enterprisehooks.WindowsCursorManagedRuntimeTarget{}
		}
		runtimeSelectors, err := captureWindowsManagedHooksLifecycleSelectors()
		if err != nil {
			return fail(err)
		}
		journal := identity
		journal.Phase = "captured"
		journal.PriorClaudeTargetSIDs = prior
		journal.Claude = snapshot
		journal.PriorCursorTargets = priorCursor
		journal.Cursor = cursorSnapshot
		journal.RuntimeSelectors = runtimeSelectors
		if err := writeWindowsManagedHooksLifecycleJournal(ctx.journalPath, journal); err != nil {
			return fail(err)
		}
		report.Phase = journal.Phase
	case "restore":
		journal, err := readWindowsManagedHooksLifecycleJournal(ctx.journalPath)
		if err != nil {
			return fail(err)
		}
		if err := validateWindowsManagedHooksLifecycleJournal(journal, identity); err != nil {
			return fail(err)
		}
		if journal.Phase != "captured" && journal.Phase != "restored" {
			return fail(fmt.Errorf(
				"managed-hook lifecycle snapshot phase %q cannot be restored",
				journal.Phase,
			))
		}
		// A link that appeared on a vendor machine folder after the capture is not
		// read or written through: that connector's part of the restore is skipped,
		// named in the report, and the rest of the rollback goes on, so the services
		// come back (GAP-0900). Standalone only; nothing is kept elsewhere.
		kept := windowsManagedHooksKeptVendorFolderLinks()
		report.KeptLinks = windowsManagedHooksKeptLinkList(kept)
		priorClaudeOpts := windowsManagedHooksPriorClaudeOptions(journal)
		currentSelectors, err := captureWindowsManagedHooksLifecycleSelectorsKeeping(kept, journal.RuntimeSelectors)
		if err != nil {
			return fail(err)
		}
		publishedSelectors, err := restoreWindowsManagedHooksLifecycleSelectorsKept(
			journal.RuntimeSelectors,
			currentSelectors,
			kept,
		)
		if err != nil {
			return fail(err)
		}
		var currentClaude windowsManagedHooksClaudeLifecycleCapture
		if kept["claudecode"] == "" {
			currentClaude, err = captureWindowsManagedHooksLifecycleClaude(ctx, journal)
			if err != nil {
				_, selectorErr := restoreWindowsManagedHooksLifecycleSelectorsExpectingKept(
					currentSelectors,
					journal.RuntimeSelectors,
					publishedSelectors,
					kept,
				)
				return fail(errors.Join(err, selectorErr))
			}
		}
		keepStep := func(connectorName string, step func() error) func() error {
			if kept[connectorName] != "" {
				return func() error { return nil }
			}
			return step
		}
		if err := restoreWindowsManagedHooksLifecycleComposite(
			keepStep("claudecode", func() error {
				return enterprisehooks.RestoreWindowsClaudeManagedPolicySnapshot(
					priorClaudeOpts,
					currentClaude.opts,
					journal.Claude,
				)
			}),
			keepStep("cursor", func() error {
				return enterprisehooks.RestoreWindowsCursorManagedPolicySnapshot(
					windowsManagedHooksPriorCursorOptions(journal),
					windowsManagedHooksCursorOptions(ctx.opts, ctx.cursorTargets),
					journal.Cursor,
				)
			}),
			keepStep("claudecode", func() error {
				return enterprisehooks.RestoreWindowsClaudeManagedPolicySnapshot(
					currentClaude.opts,
					priorClaudeOpts,
					currentClaude.snapshot,
				)
			}),
		); err != nil {
			_, selectorErr := restoreWindowsManagedHooksLifecycleSelectorsExpectingKept(
				currentSelectors,
				journal.RuntimeSelectors,
				publishedSelectors,
				kept,
			)
			return fail(errors.Join(err, selectorErr))
		}
		journal.Phase = "restored"
		if err := writeWindowsManagedHooksLifecycleJournal(ctx.journalPath, journal); err != nil {
			return fail(err)
		}
		report.Phase = journal.Phase
	case "retire":
		journal, err := readWindowsManagedHooksLifecycleJournal(ctx.journalPath)
		if errors.Is(err, os.ErrNotExist) {
			skipped, collected, err := retireAbsentWindowsManagedHooksLifecycleJournal(ctx, pendingExists, stagedRetire)
			if err != nil {
				return fail(err)
			}
			report.RetireSkipped, report.Collected = skipped, collected
			report.Phase = "absent"
			break
		}
		if err != nil {
			return fail(err)
		}
		if stagedRetire {
			if err := windowsStagedRetireMutationIdentityPreflight(); err != nil {
				return fail(fmt.Errorf("staged managed-hook retirement: %w", err))
			}
		}
		if err := validateWindowsManagedHooksLifecycleJournal(journal, identity); err != nil {
			return fail(err)
		}
		if err := validateWindowsManagedHooksLifecycleRetirement(
			pendingExists,
			&journal,
		); err != nil {
			return fail(err)
		}
		skipped, _, err := garbageCollectWindowsManagedHooksLifecycleGenerations(
			journal,
			ctx,
		)
		if err != nil {
			return fail(err)
		}
		report.RetireSkipped = skipped
		if err := os.Remove(ctx.journalPath); err != nil {
			return fail(err)
		}
		if _, err := os.Lstat(ctx.journalPath); !errors.Is(err, os.ErrNotExist) {
			if err == nil {
				err = errors.New("journal still exists")
			}
			return fail(fmt.Errorf("verify managed-hook lifecycle journal retirement: %w", err))
		}
		report.Phase = "retired"
		// A pending retirement is a rollback (the journal is restored). A
		// rolled-back first standalone install also takes back what the
		// guardian registered and published for it (FUB-WIN-F76).
		if pendingExists && enterprisehooks.WindowsStandaloneProcess() &&
			windowsManagedHooksLifecycleFirstInstall(ctx, pending) {
			report.Leftovers = windowsFirstInstallRollbackFootprintRemover(ctx)
		} else if pendingExists && windowsManagedHooksLifecycleFirstInstall(ctx, pending) {
			// A rolled-back first Secure Client install takes back the
			// GitHub Copilot enrollment and policy the guardian published.
			report.Leftovers = windowsSecureClientFirstInstallRollbackRemover(ctx)
			for _, leftover := range report.Leftovers {
				fmt.Fprintf(os.Stderr, "warning: the rollback could not remove %s\n", leftover)
			}
		}
	}
	report.OK = true
	return report, nil
}

// retireAbsentWindowsManagedHooksLifecycleJournal is a retire with no
// journal. Run by the replacement (staged) gateway, it is the check an
// upgrade or repair with no committed journal runs before it opens its
// transaction: the classification the retire after its commit applies, over
// the current targets, with nothing deleted or repaired. A bundle that
// classification refuses (unsupported schema, malformed JSON) stops the
// lifecycle before anything changed, instead of after its commit with a
// journal left behind and 1603 (GAP-0822). It changes nothing, so an elevated
// administrator runs it as LocalSystem does. An installed gateway's retire
// with no journal has nothing to do.
func retireAbsentWindowsManagedHooksLifecycleJournal(
	ctx windowsManagedHooksLifecycleContext,
	pendingExists bool,
	staged bool,
) ([]string, int, error) {
	if err := validateWindowsManagedHooksLifecycleRetirement(pendingExists, nil); err != nil {
		return nil, 0, err
	}
	if !staged {
		return nil, 0, nil
	}
	var skipped []string
	for _, target := range ctx.targets {
		err := windowsManagedHooksLifecycleGenerationClassify(
			enterprisehooks.WindowsManagedRuntimeGenerationGCOptions{
				Connector:      target.Connector,
				TargetSID:      target.SID,
				DataDir:        target.DataDir,
				HookExecutable: ctx.opts.HookBinary,
			},
		)
		if err == nil {
			continue
		}
		account := windowsManagedHooksLifecycleAccountSuffix(target.SID)
		if errors.Is(err, enterprisehooks.ErrWindowsManagedRuntimeGenerationDirectoryUntrusted) {
			// The retire after the commit repairs or reports this folder,
			// as it did before this check existed.
			skipped = append(skipped, boundedEnterpriseHookUserCleanupText(fmt.Sprintf(
				"%s generations of SID %s%s: %v", target.Connector, target.SID, account, err,
			)))
			continue
		}
		if !errors.Is(err, enterprisehooks.ErrWindowsManagedRuntimeBundleRefused) {
			// Not a bundle the new release refuses: Setup warns and the
			// retire after the commit classifies, as before this check
			// existed (GAP-1910).
			return nil, 0, fmt.Errorf("%s generations of SID %s%s: %w", target.Connector, target.SID, account, err)
		}
		return nil, 0, fmt.Errorf(
			"classify %s managed runtime generations for SID %s%s: %w",
			target.Connector, target.SID, account, err,
		)
	}
	return skipped, 0, nil
}

// windowsManagedHooksLifecycleAccountSuffix is " (DOMAIN\user)" for a SID
// that resolves to an account name, and empty otherwise.
func windowsManagedHooksLifecycleAccountSuffix(sid string) string {
	if label := enterpriseHookWindowsAccountLabel(enterpriseHookReconcileRow{SID: sid}); label != sid {
		return " (" + strings.TrimSuffix(label, " ("+sid+")") + ")"
	}
	return ""
}

func validateWindowsManagedHooksLifecycleRetirement(
	pending bool,
	journal *windowsManagedHooksLifecycleJournal,
) error {
	if journal == nil {
		if pending {
			return errors.New(
				"pending lifecycle transaction lost its managed-hook lifecycle snapshot",
			)
		}
		return nil
	}
	if journal.Phase != "captured" && journal.Phase != "restored" {
		return fmt.Errorf(
			"refusing to retire managed-hook lifecycle snapshot in invalid phase %q",
			journal.Phase,
		)
	}
	if pending && journal.Phase != "restored" {
		return fmt.Errorf(
			"refusing to retire pending managed-hook lifecycle snapshot in phase %q",
			journal.Phase,
		)
	}
	return nil
}

func resolveWindowsManagedHooksLifecycleContext(stagedRetire bool) (
	windowsManagedHooksLifecycleContext,
	error,
) {
	var ctx windowsManagedHooksLifecycleContext
	// Capture is opened during a fresh Install before deployment metadata has
	// been committed, or while an authenticated uninstall tombstone is being
	// replaced. The lifecycle layout path still authenticates the exact binary,
	// manifest, config, roots, and service environment.
	resolverAction := "lifecycle"
	if stagedRetire {
		resolverAction = "lifecycle-staged-retire"
	}
	opts, err := resolveWindowsCodexRequirementsLayout(resolverAction)
	if err != nil {
		return ctx, err
	}
	// Both lifecycle and teardown publish administrator-owned journals under
	// filepath.Join(stateRoot, "install"). Apply the same canonicalization the
	// teardown path applies before deriving that stateRoot, so a layout the
	// teardown command rejects cannot reach lifecycle journal publication.
	ownershipPath := opts.OwnershipPath
	installDir := filepath.Dir(ownershipPath)
	stateRoot := filepath.Dir(installDir)
	if ownershipPath == "" || !filepath.IsAbs(ownershipPath) ||
		strings.TrimSpace(ownershipPath) != ownershipPath ||
		filepath.Clean(ownershipPath) != ownershipPath ||
		!strings.EqualFold(filepath.Base(ownershipPath), "codex-requirements-ownership.json") ||
		!strings.EqualFold(filepath.Base(installDir), "install") ||
		stateRoot == installDir || stateRoot == filepath.Dir(stateRoot) {
		return ctx, errors.New("managed-hook lifecycle received a noncanonical protected ownership path")
	}
	runtimeDir, err := exactWindowsCodexLayoutEnv("DEFENSECLAW_HOME")
	if err != nil {
		return ctx, err
	}
	if !strings.EqualFold(filepath.Base(runtimeDir), "runtime") ||
		!sameWindowsEnterprisePathCLI(stateRoot, filepath.Dir(runtimeDir)) {
		return ctx, errors.New("managed-hook lifecycle snapshot does not match the protected state root")
	}
	if err := validateWindowsManagedHooksTrustedDir(
		stateRoot,
		managed.ObjectStateDirectory,
		"Windows enterprise managed-hook lifecycle state root",
	); err != nil {
		return ctx, err
	}
	manifestPath := filepath.Join(stateRoot, "hook-guardian", "targets.yaml")
	if err := managed.ValidateTrustedPolicyFilePath(
		manifestPath,
		"Windows enterprise hook target manifest",
	); err != nil {
		return ctx, err
	}
	manifest, err := enterprisehooks.LoadManifest(manifestPath)
	if err != nil {
		return ctx, err
	}
	targets, claudeTargets, _, cursorTargets, err := windowsManagedHooksTeardownTargets(manifest)
	if err != nil {
		return ctx, err
	}
	fingerprint, err := windowsManagedHooksTeardownFingerprint(targets)
	if err != nil {
		return ctx, err
	}
	installState := filepath.Join(stateRoot, "install")
	transactionsPath := filepath.Join(installState, "transactions")
	ctx = windowsManagedHooksLifecycleContext{
		opts:             opts,
		manifestPath:     manifestPath,
		journalPath:      filepath.Join(installState, windowsManagedHooksLifecycleJournalFile),
		pendingPath:      filepath.Join(installState, "pending.json"),
		deploymentPath:   filepath.Join(installState, "deployment.json"),
		transactionsPath: transactionsPath,
		gatewayPath:      filepath.Join(windowsCodexRequirementsBin(opts), "defenseclaw-gateway.exe"),
		runtimePath:      runtimeDir,
		targets:          targets,
		claudeTargets:    claudeTargets,
		cursorTargets:    cursorTargets,
		fingerprint:      fingerprint,
	}
	return ctx, nil
}

func readWindowsManagedHooksLifecycleTransaction(
	ctx windowsManagedHooksLifecycleContext,
) (*windowsManagedHooksLifecycleTransaction, error) {
	var pending windowsManagedHooksLifecyclePending
	exists, err := readWindowsManagedHooksLifecycleJSON(
		ctx.pendingPath,
		128<<10,
		"pending Windows enterprise lifecycle transaction",
		true,
		&pending,
	)
	if err != nil || !exists {
		return nil, err
	}
	_, createdAtErr := time.Parse(time.RFC3339Nano, pending.CreatedAt)
	if pending.SchemaVersion != 1 || createdAtErr != nil ||
		!filepath.IsAbs(pending.Snapshot) ||
		filepath.Clean(pending.Snapshot) != pending.Snapshot {
		return nil, errors.New("pending lifecycle transaction reference is invalid")
	}

	transactionDirectory := filepath.Dir(pending.Snapshot)
	transactionID := filepath.Base(transactionDirectory)
	if !validWindowsManagedHooksLifecycleTransactionID(transactionID) ||
		!sameWindowsEnterprisePathCLI(filepath.Dir(transactionDirectory), ctx.transactionsPath) ||
		!strings.EqualFold(filepath.Base(pending.Snapshot), "snapshot.json") {
		return nil, errors.New("pending lifecycle transaction snapshot path is noncanonical")
	}
	var snapshot windowsManagedHooksLifecycleSnapshot
	exists, err = readWindowsManagedHooksLifecycleJSON(
		pending.Snapshot,
		windowsManagedHooksLifecycleJournalMax,
		"Windows enterprise lifecycle transaction snapshot",
		false,
		&snapshot,
	)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, errors.New("pending lifecycle transaction snapshot is missing")
	}
	if snapshot.SchemaVersion != 1 || snapshot.ID != transactionID ||
		!sameWindowsManagedHooksLifecycleCanonicalPath(
			snapshot.Directory,
			transactionDirectory,
		) {
		return nil, errors.New("pending lifecycle transaction snapshot identity is invalid")
	}
	return &windowsManagedHooksLifecycleTransaction{
		ID:        transactionID,
		Directory: transactionDirectory,
		Snapshot:  snapshot,
	}, nil
}

func readWindowsManagedHooksLifecycleJSON(
	path string,
	limit int64,
	label string,
	disallowUnknown bool,
	destination any,
) (bool, error) {
	info, err := pathidentity.LstatPinned(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 ||
		info.Size() < 0 || info.Size() > limit {
		return false, fmt.Errorf("%s is not a bounded regular non-link file", label)
	}
	if err := validateWindowsManagedHooksTrustedFile(path, windowsManagedHooksObjectKind(path), label); err != nil {
		return false, err
	}
	file, err := os.Open(path)
	if err != nil {
		return false, err
	}
	var before windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(file.Fd()), &before); err != nil {
		_ = file.Close()
		return false, err
	}
	if before.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
		before.NumberOfLinks != 1 {
		_ = file.Close()
		return false, fmt.Errorf("%s is not a single-link no-follow regular file", label)
	}
	opened, statErr := file.Stat()
	body, readErr := io.ReadAll(io.LimitReader(file, limit+1))
	var after windows.ByHandleFileInformation
	handleStatErr := windows.GetFileInformationByHandle(windows.Handle(file.Fd()), &after)
	closeErr := file.Close()
	if statErr != nil {
		return false, statErr
	}
	if readErr != nil {
		return false, readErr
	}
	if handleStatErr != nil {
		return false, handleStatErr
	}
	if closeErr != nil {
		return false, closeErr
	}
	if len(body) > int(limit) || !os.SameFile(info, opened) ||
		before.NumberOfLinks != after.NumberOfLinks || after.NumberOfLinks != 1 ||
		windowsManagedHooksLifecycleFileIdentity(before) !=
			windowsManagedHooksLifecycleFileIdentity(after) ||
		before.FileSizeHigh != after.FileSizeHigh || before.FileSizeLow != after.FileSizeLow {
		return false, fmt.Errorf("%s changed while it was read", label)
	}
	current, err := os.Lstat(path)
	if err != nil || !os.SameFile(opened, current) {
		return false, fmt.Errorf("%s path changed while it was read", label)
	}
	decoder := json.NewDecoder(bytes.NewReader(trimWindowsJSONBOM(body)))
	if disallowUnknown {
		decoder.DisallowUnknownFields()
	}
	if err := decoder.Decode(destination); err != nil {
		return false, fmt.Errorf("parse %s: %w", label, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return false, fmt.Errorf("%s contains trailing JSON", label)
	}
	return true, nil
}

func windowsManagedHooksLifecycleCommittedTransactionID(
	ctx windowsManagedHooksLifecycleContext,
) (string, error) {
	metadata, exists, err := readWindowsCodexDeploymentMetadata(ctx.deploymentPath)
	if err != nil {
		return "", err
	}
	if !exists || metadata.Installed == nil || !*metadata.Installed ||
		metadata.ManagedHooksActivation == nil {
		return "", errors.New(
			"committed managed-hook lifecycle snapshot has no authenticated activation binding",
		)
	}
	activation := metadata.ManagedHooksActivation
	if enterprisehooks.WindowsStandaloneProcess() {
		if err := validateWindowsManagedHooksLifecycleActivationBinding(activation, len(ctx.targets)); err != nil {
			return "", err
		}
	} else if activation.SchemaVersion != 1 ||
		!validWindowsManagedHooksLifecycleTransactionID(activation.DeploymentGenerationID) ||
		(activation.State != "never_activated" && activation.State != "activated") ||
		!validWindowsManagedHooksLifecycleHex(activation.ManifestSHA256, sha256.Size) ||
		activation.TargetCount < 0 {
		return "", errors.New("deployment managed-hook activation binding is invalid")
	}
	manifestSHA256, err := hashWindowsManagedHooksLifecycleTrustedFile(
		ctx.manifestPath,
		windowsManagedHooksLifecycleJournalMax,
		"Windows enterprise hook target manifest",
	)
	if err != nil {
		return "", err
	}
	// Secure Client accepts and logs activation evidence that predates the
	// current manifest (the 26.8.4 drift handling); standalone keeps the
	// refusal and says how to reconcile the roster.
	if !enterprisehooks.WindowsStandaloneProcess() {
		acceptWindowsManagedHooksActivationDrift(*activation, manifestSHA256, len(ctx.targets))
	} else if activation.ManifestSHA256 != manifestSHA256 {
		return "", errors.New(
			"deployment managed-hook activation manifest_sha256 does not match the current protected manifest; run " +
				windowsEnterpriseAdminCommand("ensure") + " from an elevated PowerShell prompt again to reconcile the target roster",
		)
	}
	return activation.DeploymentGenerationID, nil
}

// windowsManagedHooksStandaloneProcess is a seam for the tests: the managed
// hooks lifecycle serves Secure Client too, whose text stays as it was.
var windowsManagedHooksStandaloneProcess = enterprisehooks.WindowsStandaloneProcess

// windowsManagedHooksRepairStep is what an administrator runs to put the
// deployment's records right: on the standalone profile the installed CLI's
// repair by its full path (Setup is not installed there, cowork-1-0-8
// GAP-0095), "Setup /repair" on Secure Client.
func windowsManagedHooksRepairStep() string {
	if windowsManagedHooksStandaloneProcess() {
		return windowsEnterpriseAdminCommand("repair") + " from an elevated PowerShell prompt"
	}
	return "Setup /repair"
}

// windowsManagedHooksEnsureStep is windowsManagedHooksRepairStep for ensure.
func windowsManagedHooksEnsureStep() string {
	if windowsManagedHooksStandaloneProcess() {
		return windowsEnterpriseAdminCommand("ensure") + " from an elevated PowerShell prompt"
	}
	return "Setup /ensure"
}

func validateWindowsManagedHooksLifecycleActivationBinding(activation *windowsManagedHooksActivationRecord, targetCount int) error {
	if activation.SchemaVersion != 1 {
		return fmt.Errorf("deployment managed-hook activation schema_version is %d, expected 1; run %s", activation.SchemaVersion, windowsManagedHooksRepairStep())
	}
	if !validWindowsManagedHooksLifecycleTransactionID(activation.DeploymentGenerationID) {
		return errors.New("deployment managed-hook activation deployment_generation_id is invalid; run " + windowsManagedHooksRepairStep())
	}
	if activation.State != "never_activated" && activation.State != "activated" {
		return fmt.Errorf("deployment managed-hook activation state %q is invalid; run %s", activation.State, windowsManagedHooksRepairStep())
	}
	if !validWindowsManagedHooksLifecycleHex(activation.ManifestSHA256, sha256.Size) {
		return errors.New("deployment managed-hook activation manifest_sha256 is invalid; run " + windowsManagedHooksRepairStep())
	}
	if activation.TargetCount != targetCount {
		return fmt.Errorf("deployment managed-hook activation target_count is %d, current protected manifest has %d; run %s again to reconcile the target roster", activation.TargetCount, targetCount, windowsManagedHooksEnsureStep())
	}
	return nil
}

func retireCommittedWindowsManagedHooksLifecycle(
	ctx windowsManagedHooksLifecycleContext,
	transaction windowsManagedHooksLifecycleTransaction,
	report windowsManagedHooksLifecycleReport,
) (windowsManagedHooksLifecycleReport, error) {
	var binding windowsManagedHooksLifecycleRecoveryBinding
	if len(transaction.Snapshot.Recovery) == 0 ||
		bytes.Equal(bytes.TrimSpace(transaction.Snapshot.Recovery), []byte("null")) {
		return report, errors.New(
			"pending lifecycle transaction has no committed-journal recovery binding",
		)
	}
	decoder := json.NewDecoder(bytes.NewReader(transaction.Snapshot.Recovery))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&binding); err != nil {
		return report, fmt.Errorf("parse committed-journal recovery binding: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return report, errors.New("committed-journal recovery binding contains trailing JSON")
	}
	if err := validateWindowsManagedHooksLifecycleRecoveryBinding(
		binding,
		ctx,
		transaction,
	); err != nil {
		return report, err
	}

	journalExists, err := windowsManagedHooksLifecyclePathExists(ctx.journalPath)
	if err != nil {
		return report, err
	}
	quarantineExists, err := windowsManagedHooksLifecyclePathExists(binding.QuarantinePath)
	if err != nil {
		return report, err
	}
	if journalExists == quarantineExists {
		if journalExists {
			return report, errors.New(
				"committed managed-hook lifecycle journal and its quarantine both exist",
			)
		}
		return report, errors.New(
			"committed managed-hook lifecycle journal and its quarantine are both missing",
		)
	}

	path := ctx.journalPath
	if quarantineExists {
		path = binding.QuarantinePath
	}
	file, body, fileIdentity, err := openWindowsManagedHooksLifecycleRecoveryJournal(path)
	if err != nil {
		return report, err
	}
	defer file.Close()
	if fileIdentity != binding.JournalFileIdentity ||
		windowsManagedHooksLifecycleSHA256(body) != binding.JournalSHA256 {
		return report, errors.New(
			"committed managed-hook lifecycle journal changed after its recovery binding",
		)
	}
	journal, err := decodeWindowsManagedHooksLifecycleJournal(body)
	if err != nil {
		return report, err
	}
	if err := validateLegacyWindowsManagedHooksLifecycleJournal(
		journal,
		ctx,
		transaction.ID,
	); err != nil {
		return report, err
	}
	if err := validateWindowsManagedHooksLifecycleRecoveryHashes(
		binding,
		ctx,
		transaction,
	); err != nil {
		return report, err
	}
	legacyActivationState, err := classifyLegacyWindowsManagedHooksActivation(
		ctx,
		binding.ManifestSHA256,
	)
	if err != nil {
		return report, err
	}
	skipped, err := finalizeRetireCommittedWindowsManagedHooksLifecycle(
		journal,
		ctx,
		journalExists,
		func() error {
			parent, err := openWindowsManagedHooksLifecycleRecoveryDirectory(transaction.Directory)
			if err != nil {
				return err
			}
			defer parent.Close()
			if err := renameWindowsManagedHooksLifecycleRecoveryHandle(
				windows.Handle(file.Fd()),
				windows.Handle(parent.Fd()),
				filepath.Base(binding.QuarantinePath),
			); err != nil {
				return fmt.Errorf("quarantine committed managed-hook lifecycle journal: %w", err)
			}
			return validateWindowsManagedHooksLifecycleRecoveryRename(
				file,
				fileIdentity,
				ctx.journalPath,
				binding.QuarantinePath,
			)
		},
	)
	if err != nil {
		return report, err
	}

	report.RetireSkipped = skipped
	report.OK = true
	report.TransactionID = transaction.ID
	report.QuarantinePath = binding.QuarantinePath
	report.Adopted = true
	report.LegacyActivationState = legacyActivationState
	report.Phase = "adopted"
	return report, nil
}

var (
	windowsManagedHooksLifecycleGenerationGC       = enterprisehooks.GarbageCollectWindowsManagedRuntimeGenerations
	windowsManagedHooksLifecycleGenerationClassify = enterprisehooks.ClassifyWindowsManagedRuntimeGenerations
	windowsStagedRetireMutationIdentityPreflight   = enterpriseHooksNativeMutationIdentityPreflight
)

func finalizeRetireCommittedWindowsManagedHooksLifecycle(
	journal windowsManagedHooksLifecycleJournal,
	ctx windowsManagedHooksLifecycleContext,
	journalExists bool,
	rename func() error,
) ([]string, error) {
	// The legacy journal is recovery authority for generation collection as
	// well as enrollment restoration. Complete the bounded, idempotent GC
	// before moving that authority out of its canonical path. Retrying after
	// either crash edge repeats GC safely before acknowledging adoption.
	skipped, _, err := garbageCollectWindowsManagedHooksLifecycleGenerations(journal, ctx)
	if err != nil {
		return nil, err
	}
	if !journalExists {
		return skipped, nil
	}
	return skipped, rename()
}

func classifyLegacyWindowsManagedHooksActivation(
	ctx windowsManagedHooksLifecycleContext,
	manifestSHA256 string,
) (string, error) {
	activation, exists, err := loadEnterpriseHookGuardianActivation(ctx.runtimePath)
	if err != nil {
		return "", fmt.Errorf("classify legacy managed-hook activation: %w", err)
	}
	authorization, authorizationExists, err := loadEnterpriseHookGuardianAuthorization(
		ctx.runtimePath,
	)
	if err != nil {
		return "", fmt.Errorf("classify legacy managed-hook authorization: %w", err)
	}
	state, stateExists, err := loadEnterpriseHookGuardianState(ctx.runtimePath)
	if err != nil {
		return "", fmt.Errorf("classify legacy managed-hook state: %w", err)
	}
	if exists {
		if !authorizationExists || !stateExists {
			return "", errors.New(
				"protected Guardian activation is present without its exact state and authorization pair",
			)
		}
		if err := validateLegacyWindowsManagedHooksGuardianActivation(
			activation,
			authorization,
			state,
			ctx,
			manifestSHA256,
		); err != nil {
			return "", err
		}
		return windowsManagedHooksActivated, nil
	}
	if authorizationExists || stateExists {
		return "", errors.New(
			"the Guardian state or authorization is present without an exact activation record",
		)
	}

	if err := validateLegacyWindowsManagedHooksMachinePolicyPreactivation(ctx); err != nil {
		return "", err
	}
	codexRegistry, err := connector.ResolveWindowsCodexManagedRuntimeRegistry(
		ctx.opts.HookBinary,
	)
	if err != nil {
		return "", err
	}
	// A pre-1.0.4 standalone install could leave Codex inactive when its
	// enrollment was empty. Accept that exact legacy state so upgrade can
	// publish the configured machine guard during reconciliation.
	if len(codexRegistry.Targets) != 0 ||
		(codexRegistry.Active && !ctx.opts.CodexTargetEnabled) {
		return "", errors.New(
			"legacy deployment has no Guardian activation but Codex enrollment is not the exact preactivation form",
		)
	}
	selectorPaths, err := windowsManagedHooksLifecycleSelectorPaths(ctx)
	if err != nil {
		return "", err
	}
	for connectorName, selectorPath := range selectorPaths {
		if err := validateWindowsManagedHooksLifecycleSelectorAbsent(
			selectorPath,
			connectorName,
		); err == nil {
			continue
		} else if errors.Is(err, errWindowsManagedHooksLifecycleSelectorPresent) {
			return "", fmt.Errorf(
				"legacy deployment has no Guardian activation but %s runtime selector is present",
				connectorName,
			)
		} else {
			return "", err
		}
	}
	return windowsManagedHooksNeverActivated, nil
}

var (
	windowsManagedHooksLifecycleClaudePreactivation = validateLegacyWindowsManagedHooksClaudePreactivation
	windowsManagedHooksLifecycleClaudeTargets       = enterprisehooks.ReadWindowsClaudeManagedPolicyTargets
	windowsManagedHooksLifecycleClaudeIdentity      = enterprisehooks.VerifyWindowsClaudeManagedPolicyIdentity
	windowsManagedHooksPreactivationCursorTargets   = enterprisehooks.ReadWindowsCursorManagedPolicyTargets
	windowsManagedHooksLifecycleCursorIdentity      = enterprisehooks.VerifyWindowsCursorManagedPolicyIdentity
)

func validateLegacyWindowsManagedHooksMachinePolicyPreactivation(
	ctx windowsManagedHooksLifecycleContext,
) error {
	claudeTargets, claudeActive, err := windowsManagedHooksLifecycleClaudeTargets()
	if err != nil {
		return err
	}
	if claudeActive {
		// Reconciliation can publish the configured closed guard before the
		// first Guardian activation. Its authenticated empty enrollment is a
		// preactivation state, provided it belongs to this deployment.
		if ctx.opts.SecureClient || !ctx.opts.ClaudeTargetEnabled ||
			len(ctx.claudeTargets) != 0 || len(claudeTargets) != 0 {
			return errors.New(
				"legacy deployment has no Guardian activation but Claude enrollment is not the exact preactivation form",
			)
		}
		if err := windowsManagedHooksLifecycleClaudeIdentity(
			ctx.opts.HookBinary, ctx.opts.GatewayAddr, ctx.opts.GatewayServiceName,
		); err != nil {
			return fmt.Errorf("verify preactivation Claude machine policy identity: %w", err)
		}
	} else {
		if len(claudeTargets) != 0 {
			return errors.New("inactive Claude machine policy reported target SIDs")
		}
		if err := windowsManagedHooksLifecycleClaudePreactivation(); err != nil {
			return err
		}
	}
	cursorTargets, cursorActive, err := windowsManagedHooksPreactivationCursorTargets()
	if err != nil {
		return err
	}
	if cursorActive {
		if ctx.opts.SecureClient || !ctx.opts.CursorTargetEnabled ||
			len(ctx.cursorTargets) != 0 || len(cursorTargets) != 0 {
			return errors.New(
				"legacy deployment has no Guardian activation but Cursor enrollment is not the exact preactivation form",
			)
		}
		if err := windowsManagedHooksLifecycleCursorIdentity(
			ctx.opts.HookBinary, ctx.opts.GatewayAddr, ctx.opts.GatewayServiceName,
		); err != nil {
			return fmt.Errorf("verify preactivation Cursor machine policy identity: %w", err)
		}
	} else if len(cursorTargets) != 0 {
		return errors.New(
			"inactive Cursor machine policy reported targets",
		)
	}
	return nil
}

// newWindowsManagedHooksSelectorPrune binds orphaned-selector pruning to the
// live Guardian records, lifecycle recovery paths, machine policies and
// selector primitives of this deployment layout.
func newWindowsManagedHooksSelectorPrune(
	ctx windowsManagedHooksLifecycleContext,
	pending windowsManagedHooksLifecycleTransaction,
) windowsManagedHooksSelectorPrune {
	return windowsManagedHooksSelectorPrune{
		transactionID: pending.ID,
		journalPath:   ctx.journalPath,
		quarantinePath: filepath.Join(
			pending.Directory,
			windowsManagedHooksLifecycleRecoveryLeaf,
		),
		guardianRecords: func() (bool, bool, bool, error) {
			_, activation, err := loadEnterpriseHookGuardianActivation(ctx.runtimePath)
			if err != nil {
				return false, false, false, fmt.Errorf("inspect Guardian activation: %w", err)
			}
			_, authorization, err := loadEnterpriseHookGuardianAuthorization(ctx.runtimePath)
			if err != nil {
				return false, false, false, fmt.Errorf("inspect Guardian authorization: %w", err)
			}
			_, state, err := loadEnterpriseHookGuardianState(ctx.runtimePath)
			if err != nil {
				return false, false, false, fmt.Errorf("inspect Guardian state: %w", err)
			}
			return activation, authorization, state, nil
		},
		machinePolicyEnrollment: func() (string, string, error) {
			return windowsManagedHooksMachinePolicyEnrollment(ctx)
		},
		selectorPaths: func() (map[string]string, error) {
			return windowsManagedHooksLifecycleSelectorPaths(ctx)
		},
		pathExists: windowsManagedHooksLifecyclePathExists,
		capture:    windowsManagedHooksLifecycleSelectorCapture,
		restore: func(opts enterprisehooks.WindowsManagedRuntimeSelectorFullRestoreOptions) error {
			_, err := windowsManagedHooksLifecycleSelectorRestore(opts)
			return err
		},
		verifyAbsent: validateWindowsManagedHooksLifecycleSelectorAbsent,
	}
}

// windowsManagedHooksMachinePolicyEnrollment reports the first connector
// whose machine policy could still route a hook to a selector entry. A policy
// that cannot be read is an error, never "not enrolled".
func windowsManagedHooksMachinePolicyEnrollment(
	ctx windowsManagedHooksLifecycleContext,
) (string, string, error) {
	programFiles, err := winpath.TrustedProgramFiles()
	if err != nil {
		return "", "", fmt.Errorf("resolve trusted Program Files for Claude policy: %w", err)
	}
	directory := filepath.Join(programFiles, "ClaudeCode", "managed-settings.d")
	for _, leaf := range []string{"90-defenseclaw.json", ".defenseclaw-managed-hooks.state"} {
		path := filepath.Join(directory, leaf)
		err := validateWindowsManagedHooksLifecycleSelectorAbsent(path, "Claude "+leaf)
		if errors.Is(err, errWindowsManagedHooksLifecycleSelectorPresent) {
			return "claudecode", "Claude managed policy " + path + " is present", nil
		}
		if err != nil {
			return "", "", err
		}
	}
	codexRegistry, err := connector.ResolveWindowsCodexManagedRuntimeRegistry(ctx.opts.HookBinary)
	if err != nil {
		return "", "", err
	}
	if codexRegistry.Active || len(codexRegistry.Targets) != 0 {
		return "codex", fmt.Sprintf(
			"Codex managed runtime registry is active with %d targets",
			len(codexRegistry.Targets),
		), nil
	}
	cursorTargets, cursorActive, err := enterprisehooks.ReadWindowsCursorManagedPolicyTargets()
	if err != nil {
		return "", "", err
	}
	if cursorActive || len(cursorTargets) != 0 {
		return "cursor", fmt.Sprintf(
			"Cursor managed policy is active with %d targets",
			len(cursorTargets),
		), nil
	}
	return "", "", nil
}

func validateLegacyWindowsManagedHooksClaudePreactivation() error {
	programFiles, err := winpath.TrustedProgramFiles()
	if err != nil {
		return fmt.Errorf("resolve trusted Program Files for Claude classification: %w", err)
	}
	directory := filepath.Join(programFiles, "ClaudeCode", "managed-settings.d")
	for _, leaf := range []string{
		"90-defenseclaw.json",
		".defenseclaw-managed-hooks.state",
	} {
		path := filepath.Join(directory, leaf)
		if err := validateWindowsManagedHooksLifecycleSelectorAbsent(
			path,
			"Claude preactivation "+leaf,
		); err == nil {
			continue
		} else if errors.Is(err, errWindowsManagedHooksLifecycleSelectorPresent) {
			return errors.New(
				"legacy deployment has no Guardian activation but Claude enrollment is not the exact preactivation form",
			)
		} else {
			return err
		}
	}
	return nil
}

func windowsManagedHooksLifecycleSelectorPaths(
	ctx windowsManagedHooksLifecycleContext,
) (map[string]string, error) {
	programFiles, err := winpath.TrustedProgramFiles()
	if err != nil {
		return nil, fmt.Errorf("resolve trusted Program Files for selector classification: %w", err)
	}
	programData, err := winpath.TrustedProgramData()
	if err != nil {
		return nil, fmt.Errorf("resolve trusted ProgramData for selector classification: %w", err)
	}
	paths := map[string]string{
		"claudecode": filepath.Join(
			programFiles,
			"ClaudeCode",
			"managed-settings.d",
			windowsManagedHooksLifecycleSelectorLeaf,
		),
		"codex": filepath.Join(
			filepath.Dir(ctx.opts.RequirementsPath),
			windowsManagedHooksLifecycleSelectorLeaf,
		),
		"cursor": filepath.Join(
			programData,
			"Cursor",
			windowsManagedHooksLifecycleSelectorLeaf,
		),
	}
	for connectorName, path := range paths {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path ||
			filepath.Base(path) != windowsManagedHooksLifecycleSelectorLeaf {
			return nil, fmt.Errorf(
				"%s managed runtime selector classification path is noncanonical",
				connectorName,
			)
		}
	}
	return paths, nil
}

var errWindowsManagedHooksLifecycleSelectorPresent = errors.New(
	"managed runtime selector is present",
)

func validateWindowsManagedHooksLifecycleSelectorAbsent(path, connectorName string) error {
	if _, err := os.Lstat(path); err == nil {
		return errWindowsManagedHooksLifecycleSelectorPresent
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect %s managed runtime selector: %w", connectorName, err)
	}
	for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
		info, err := os.Lstat(parent)
		if errors.Is(err, os.ErrNotExist) {
			if parent == filepath.Dir(parent) {
				return fmt.Errorf("%s managed runtime selector has no existing trusted ancestor", connectorName)
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect %s managed runtime selector parent: %w", connectorName, err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s managed runtime selector parent is not a no-link directory", connectorName)
		}
		return managed.ValidateTrustedDirectoryAncestor(
			parent,
			connectorName+" managed runtime selector ancestor",
		)
	}
}

// errWindowsManagedHooksDeletedLocalAccount is the teardown refusal of a
// target whose local account was deleted after the last enumerator pass.
// The lifecycle module recognizes its text: it has the enumerator run a pass
// and checks again, and otherwise says to wait for that pass.
var errWindowsManagedHooksDeletedLocalAccount = errors.New(
	"protected Guardian state still lists an enrolled local account that no longer exists; " +
		"the hook enumerator revokes its rows on its next pass",
)

// errWindowsManagedHooksGuardianNotBound is the refusal when the Guardian's
// activation, authorization and state records do not bind the deployment
// manifest exactly. The lifecycle module recognizes its text.
var errWindowsManagedHooksGuardianNotBound = errors.New(
	"protected Guardian activation does not exactly bind the legacy deployment manifest and authorization",
)

// windowsManagedHooksLifecycleDeletedLocalAccount is replaceable in tests.
var windowsManagedHooksLifecycleDeletedLocalAccount = enterprisehooks.WindowsDeletedLocalAccount

func validateLegacyWindowsManagedHooksGuardianActivation(
	activation enterpriseHookGuardianActivation,
	authorization enterpriseHookGuardianAuthorization,
	state enterpriseHookGuardianState,
	ctx windowsManagedHooksLifecycleContext,
	manifestSHA256 string,
) error {
	_, _, err := validateWindowsManagedHooksGuardianActivation(
		activation,
		authorization,
		state,
		ctx,
		manifestSHA256,
	)
	return err
}

func validateWindowsManagedHooksGuardianActivation(
	activation enterpriseHookGuardianActivation,
	authorization enterpriseHookGuardianAuthorization,
	state enterpriseHookGuardianState,
	ctx windowsManagedHooksLifecycleContext,
	manifestSHA256 string,
) (pending, failed []windowsManagedHooksTeardownTarget, err error) {
	_, activationTimeErr := time.Parse(time.RFC3339Nano, activation.UpdatedAt)
	targetsByKey := make(map[string]windowsManagedHooksTeardownTarget, len(ctx.targets))
	active := make([]enterpriseHookReconcileRow, 0, len(ctx.targets))
	pendingTargets := make([]windowsManagedHooksTeardownTarget, 0, len(ctx.targets))
	// awaitingSignIn counts the failed rows of deferred targets an earlier
	// release protected that wait for their signed-out account's next
	// sign-in (enterpriseHookAwaitingSignInPrefix, GAP-0644), and of those
	// whose signed-out account's DefenseClaw folder is untrusted (GAP-0211).
	awaitingSignIn := 0
	failedTargets := make([]windowsManagedHooksTeardownTarget, 0, len(ctx.targets))
	failedRows := make([]enterpriseHookReconcileRow, 0, len(ctx.targets))
	for _, target := range ctx.targets {
		key := strings.ToLower(target.Connector) + "\x00" + strings.ToUpper(target.SID)
		if _, exists := targetsByKey[key]; exists {
			return nil, nil, errors.New("protected teardown manifest contains a duplicate target")
		}
		targetsByKey[key] = target
	}
	seen := make(map[string]struct{}, len(state.Results))
	for _, row := range state.Results {
		key := strings.ToLower(strings.TrimSpace(row.Connector)) + "\x00" +
			strings.ToUpper(strings.TrimSpace(row.SID))
		target, ok := targetsByKey[key]
		if !ok {
			return nil, nil, errors.New("protected Guardian state contains a target outside the deployment manifest")
		}
		if _, duplicate := seen[key]; duplicate {
			return nil, nil, errors.New("protected Guardian state contains a duplicate target")
		}
		seen[key] = struct{}{}
		// The guardian keeps such a waiting row protected: its last protected
		// row is carried forward and its SID stays enrolled, so teardown
		// revokes it as an active target of a signed-out account. So does
		// the row of a signed-out account whose only failure is its
		// DefenseClaw folder's owner or permissions: the guardian repairs it
		// at that account's next sign-in, and a 1.0.2 guardian records it
		// that way (#1105, GAP-0211).
		_, untrustedFolder := enterpriseHookSignedOutUntrustedFolder(row, target.DataDir)
		waiting := (target.Deferred && (enterpriseHookAwaitingSignInError(row) || untrustedFolder)) ||
			(enterprisehooks.WindowsStandaloneProcess() && enterpriseHookAccountLinkRowStandalone(row))
		// Any other row is one of three dispositions: active (OK), pending
		// (deferred, no evidence) or failed (neither, with the reconcile error
		// recorded). A row marked both, or a non-OK row with no error, is
		// ambiguous. The refusal names the row so it says what to repair
		// (GAP-0571).
		failedRow := !row.OK && !row.Pending
		if row.Error == enterpriseHookAccountLinkFailure && !waiting {
			return nil, nil, fmt.Errorf(
				"protected Guardian account link for %s target %s cannot be verified for teardown",
				target.Connector,
				target.SID,
			)
		}
		if row.OK && row.Pending {
			return nil, nil, fmt.Errorf(
				"protected Guardian state contains an ambiguous target disposition: %s target %s is both protected and pending",
				target.Connector,
				target.SID,
			)
		}
		if failedRow && !waiting && windowsManagedHooksLifecycleDeletedLocalAccount(target.SID) {
			// The account was deleted after the last enumerator pass: no
			// repair applies, and the next pass revokes its rows
			// (rel-1-0-6:GAP-0319).
			detail := strings.TrimSpace(row.Error)
			if len(detail) > 300 {
				detail = detail[:300] + "..."
			}
			if detail == "" {
				detail = "no error recorded"
			}
			return nil, nil, fmt.Errorf(
				"%w: %s target %s (%s)",
				errWindowsManagedHooksDeletedLocalAccount,
				target.Connector,
				target.SID,
				detail,
			)
		}
		if failedRow && strings.TrimSpace(row.Error) == "" {
			return nil, nil, fmt.Errorf(
				"protected Guardian state contains an ambiguous target disposition: %s target %s failed with no error recorded",
				target.Connector,
				target.SID,
			)
		}
		if home := strings.TrimSpace(row.UserHome); home != "" &&
			!sameWindowsEnterprisePathCLI(home, filepath.Dir(target.DataDir)) {
			return nil, nil, errors.New("protected Guardian state target home does not match the deployment manifest")
		}
		if row.Pending {
			if row.Result != nil || strings.TrimSpace(row.Error) != "" {
				return nil, nil, errors.New("protected Guardian pending target contains contradictory runtime evidence")
			}
			if !target.Deferred {
				return nil, nil, errors.New("protected Guardian state defers a target not authorized for deferred enrollment")
			}
			pendingTargets = append(pendingTargets, target)
			continue
		}
		if waiting {
			if row.Result != nil {
				return nil, nil, errors.New("protected Guardian target with an excused account condition contains contradictory runtime evidence")
			}
			awaitingSignIn++
		} else if failedRow {
			// A failed target may still have hooks wired from an earlier
			// successful reconcile, so teardown treats it as possibly wired.
			failedTargets = append(failedTargets, target)
			failedRows = append(failedRows, enterpriseHookReconcileRow{
				SID:       target.SID,
				Connector: target.Connector,
				OK:        true,
			})
			continue
		}
		active = append(active, enterpriseHookReconcileRow{
			SID:       target.SID,
			Connector: target.Connector,
			OK:        true,
		})
	}
	// The enumerator may have added a user to the manifest after the last
	// Guardian reconcile wrote these records. Such a row has no recorded
	// disposition yet; treat it as possibly wired so teardown still removes
	// whatever an interrupted reconcile may have installed, and bind the
	// records only to the rows they actually report.
	reported := make([]enterpriseHookReconcileRow, 0, len(seen))
	unreported := make([]windowsManagedHooksTeardownTarget, 0)
	for _, target := range ctx.targets {
		key := strings.ToLower(target.Connector) + "\x00" + strings.ToUpper(target.SID)
		if _, ok := seen[key]; ok {
			reported = append(reported, enterpriseHookReconcileRow{
				SID:       target.SID,
				Connector: target.Connector,
			})
			continue
		}
		unreported = append(unreported, target)
	}
	if err := validateWindowsManagedHooksGuardianProtectedRows(
		activation.ProtectedTargets,
		targetsByKey,
		"activation",
	); err != nil {
		return nil, nil, err
	}
	if err := validateWindowsManagedHooksGuardianProtectedRows(
		authorization.ProtectedTargets,
		targetsByKey,
		"authorization",
	); err != nil {
		return nil, nil, err
	}
	// writeEnterpriseHookGuardianState publishes all three records together,
	// failures included, with the same counts and timestamp, and
	// OK=false whenever a target failed. Its ProtectedTargets is every active
	// target (waiting rows included) plus each failed target that was
	// protected before (the prior successful row is kept, see
	// mergeProtectedEnterpriseHookTargets). So the protected set must cover
	// the active set, may also hold failed targets, and nothing else.
	activationIssues := compareEnterpriseHookProtectedTargetCoverage(
		active,
		failedRows,
		activation.ProtectedTargets,
		"activation",
	)
	authorizationIssues := compareEnterpriseHookProtectedTargetCoverage(
		active,
		failedRows,
		authorization.ProtectedTargets,
		"authorization",
	)
	stateIssues := compareEnterpriseHookProtectedTargetSets(reported, state.Results, "guardian state")
	// A waiting row counts as a failure but stays in the active set; a failed
	// row counts as a failure and may stay protected.
	failures := awaitingSignIn + len(failedTargets)
	healthy := failures == 0
	maxProtected := len(active) + len(failedTargets)
	reportedCount := len(reported)
	// rel-1-0-6:GAP-0994: the refusal says which input disagreed. The three
	// records are published one after the other, so a reader can meet them
	// from two generations; the bare refusal gave no way to tell that from a
	// record that does not match its rows.
	var mismatch []string
	note := func(bad bool, reason string) {
		if bad {
			mismatch = append(mismatch, reason)
		}
	}
	note(activation.Version != enterpriseHookGuardianActivationVersion, "activation version")
	note(!validEnterpriseHookHex(activation.ReconcileID, 16), "activation reconcile ID")
	note(authorization.Version != 1 || state.Version != 1, "authorization or state version")
	note(activationTimeErr != nil, "activation time")
	note(activation.OK != healthy, fmt.Sprintf("activation ok=%t, its rows say ok=%t", activation.OK, healthy))
	note(activation.FailureCount != failures, "activation failure count")
	note(activation.SuccessCount != len(active)-awaitingSignIn, "activation success count")
	note(activation.PendingCount != len(pendingTargets), "activation pending count")
	note(activation.TargetCount != reportedCount, "activation target count")
	note(len(activation.ProtectedTargets) < len(active) || len(activation.ProtectedTargets) > maxProtected,
		"activation protected target count")
	note(authorization.OK != healthy, fmt.Sprintf("authorization ok=%t, the rows say ok=%t", authorization.OK, healthy))
	note(authorization.FailureCount != failures, "authorization failure count")
	note(authorization.SuccessCount != len(active)-awaitingSignIn, "authorization success count")
	note(authorization.PendingCount != len(pendingTargets), "authorization pending count")
	note(authorization.TargetCount != reportedCount, "authorization target count")
	note(len(authorization.ProtectedTargets) < len(active) || len(authorization.ProtectedTargets) > maxProtected,
		"authorization protected target count")
	note(state.OK != healthy, fmt.Sprintf("state ok=%t, its rows say ok=%t", state.OK, healthy))
	note(state.FailureCount != failures, "state failure count")
	note(state.SuccessCount != len(active)-awaitingSignIn, "state success count")
	note(state.PendingCount != len(pendingTargets), "state pending count")
	note(state.TargetCount != reportedCount, "state target count")
	note(len(state.Results) != reportedCount, "state row count")
	note(activation.UpdatedAt == "" || activation.UpdatedAt != authorization.UpdatedAt ||
		activation.UpdatedAt != state.UpdatedAt,
		fmt.Sprintf("the records are from different publications (activation %q, authorization %q, state %q)",
			activation.UpdatedAt, authorization.UpdatedAt, state.UpdatedAt))
	note(!sameEnterpriseHookPath(activation.Manifest, ctx.manifestPath) ||
		!sameEnterpriseHookPath(state.Manifest, ctx.manifestPath), "manifest path")
	note(!validEnterpriseHookHex(activation.ManifestSHA256, sha256.Size), "activation manifest digest")
	note(len(activationIssues) != 0, "activation protected targets: "+strings.Join(activationIssues, "; "))
	note(len(authorizationIssues) != 0, "authorization protected targets: "+strings.Join(authorizationIssues, "; "))
	note(len(stateIssues) != 0, "state rows: "+strings.Join(stateIssues, "; "))
	if len(mismatch) != 0 {
		return nil, nil, fmt.Errorf(
			"%w (%s)", errWindowsManagedHooksGuardianNotBound, strings.Join(mismatch, "; "),
		)
	}
	// The manifest digest is advisory. The enumerator republishes the
	// manifest for an agent version bump or a new user, and the Guardian
	// re-pins on its next reconcile; the row-level binding above is what
	// authorizes teardown.
	if activation.ManifestSHA256 != manifestSHA256 {
		managed.EmitResilienceEvent(managed.MarkerAccept, map[string]string{
			"path":            ctx.manifestPath,
			"reason":          "Guardian activation predates the current manifest; the Guardian re-pins it on its next reconcile",
			"pinned_sha256":   activation.ManifestSHA256,
			"manifest_sha256": manifestSHA256,
		})
	}
	for _, target := range unreported {
		managed.EmitResilienceEvent(managed.MarkerAccept, map[string]string{
			"path":      target.DataDir,
			"sid":       target.SID,
			"connector": target.Connector,
			"reason":    "manifest row added after the last Guardian reconcile; treated as possibly wired",
		})
	}
	failedTargets = append(failedTargets, unreported...)
	sortWindowsManagedHooksTeardownTargets(pendingTargets)
	sortWindowsManagedHooksTeardownTargets(failedTargets)
	return pendingTargets, failedTargets, nil
}

func sortWindowsManagedHooksTeardownTargets(targets []windowsManagedHooksTeardownTarget) {
	sort.Slice(targets, func(i, j int) bool {
		if targets[i].Connector == targets[j].Connector {
			return targets[i].SID < targets[j].SID
		}
		return targets[i].Connector < targets[j].Connector
	})
}

// compareEnterpriseHookProtectedTargetCoverage checks a protected target set
// that must contain every row in required and may contain rows in optional,
// and nothing else.
func compareEnterpriseHookProtectedTargetCoverage(
	required, optional, actual []enterpriseHookReconcileRow,
	record string,
) []string {
	if len(optional) == 0 {
		return compareEnterpriseHookProtectedTargetSets(required, actual, record)
	}
	optionalKeys := make(map[string]struct{}, len(optional))
	for _, row := range optional {
		optionalKeys[enterpriseHookProtectedTargetKey(row)] = struct{}{}
	}
	present := make([]enterpriseHookReconcileRow, 0, len(required)+len(optional))
	present = append(present, required...)
	for _, row := range actual {
		if _, ok := optionalKeys[enterpriseHookProtectedTargetKey(row)]; ok {
			present = append(present, row)
		}
	}
	return compareEnterpriseHookProtectedTargetSets(present, actual, record)
}

func validateWindowsManagedHooksGuardianProtectedRows(
	rows []enterpriseHookReconcileRow,
	targetsByKey map[string]windowsManagedHooksTeardownTarget,
	record string,
) error {
	seen := make(map[string]struct{}, len(rows))
	for _, row := range rows {
		key := strings.ToLower(strings.TrimSpace(row.Connector)) + "\x00" +
			strings.ToUpper(strings.TrimSpace(row.SID))
		target, ok := targetsByKey[key]
		if !ok {
			return fmt.Errorf("protected Guardian %s contains a target outside the deployment manifest", record)
		}
		if _, duplicate := seen[key]; duplicate {
			return fmt.Errorf("protected Guardian %s contains a duplicate target", record)
		}
		seen[key] = struct{}{}
		if !row.OK || row.Pending {
			return fmt.Errorf("protected Guardian %s contains a non-active runtime target", record)
		}
		if home := strings.TrimSpace(row.UserHome); home != "" &&
			!sameWindowsEnterprisePathCLI(home, filepath.Dir(target.DataDir)) {
			return fmt.Errorf("protected Guardian %s target home does not match the deployment manifest", record)
		}
	}
	return nil
}

// windowsManagedHooksTargetsFromGuardian returns the deferred (pending) and
// failed targets of the last authenticated Guardian reconcile. Teardown treats
// a pending target as never wired and a failed one as possibly wired.
func windowsManagedHooksTargetsFromGuardian(
	runtimePath string,
	manifestPath string,
	manifestSHA256 string,
	targets []windowsManagedHooksTeardownTarget,
) (pending, failed []windowsManagedHooksTeardownTarget, err error) {
	activation, activationExists, err := loadEnterpriseHookGuardianActivation(runtimePath)
	if err != nil {
		return nil, nil, fmt.Errorf("load protected Guardian activation for teardown: %w", err)
	}
	authorization, authorizationExists, err := loadEnterpriseHookGuardianAuthorization(runtimePath)
	if err != nil {
		return nil, nil, fmt.Errorf("load protected Guardian authorization for teardown: %w", err)
	}
	state, stateExists, err := loadEnterpriseHookGuardianState(runtimePath)
	if err != nil {
		return nil, nil, fmt.Errorf("load protected Guardian state for teardown: %w", err)
	}
	if !activationExists || !authorizationExists || !stateExists {
		return nil, nil, errors.New("activated deployment is missing its protected Guardian activation evidence")
	}
	return validateWindowsManagedHooksGuardianActivation(
		activation,
		authorization,
		state,
		windowsManagedHooksLifecycleContext{
			manifestPath: manifestPath,
			targets:      targets,
		},
		manifestSHA256,
	)
}

func validateWindowsManagedHooksLifecycleRecoveryBinding(
	binding windowsManagedHooksLifecycleRecoveryBinding,
	ctx windowsManagedHooksLifecycleContext,
	transaction windowsManagedHooksLifecycleTransaction,
) error {
	expectedQuarantine := filepath.Join(
		transaction.Directory,
		windowsManagedHooksLifecycleRecoveryLeaf,
	)
	if binding.SchemaVersion != windowsManagedHooksLifecycleRecoverySchema ||
		binding.TransactionID != transaction.ID || binding.State != "recorded" ||
		binding.JournalSchemaVersion != windowsManagedHooksLifecycleLegacySchema ||
		binding.JournalPhase != "captured" ||
		!sameWindowsManagedHooksLifecycleCanonicalPath(binding.JournalPath, ctx.journalPath) ||
		!sameWindowsManagedHooksLifecycleCanonicalPath(binding.QuarantinePath, expectedQuarantine) ||
		!validWindowsManagedHooksLifecycleHex(binding.JournalSHA256, sha256.Size) ||
		!validWindowsManagedHooksLifecycleFileIdentity(binding.JournalFileIdentity) ||
		!validWindowsManagedHooksLifecycleHex(binding.ManifestSHA256, sha256.Size) ||
		!validWindowsManagedHooksLifecycleHex(binding.OldGatewaySHA256, sha256.Size) ||
		!validWindowsManagedHooksLifecycleHex(binding.ReplacementGatewaySHA256, sha256.Size) {
		return errors.New("committed-journal recovery binding is invalid")
	}
	return nil
}

func validateWindowsManagedHooksLifecycleRecoveryHashes(
	binding windowsManagedHooksLifecycleRecoveryBinding,
	ctx windowsManagedHooksLifecycleContext,
	transaction windowsManagedHooksLifecycleTransaction,
) error {
	manifestSHA256, err := hashWindowsManagedHooksLifecycleTrustedFile(
		ctx.manifestPath,
		windowsManagedHooksLifecycleJournalMax,
		"Windows enterprise hook target manifest",
	)
	if err != nil {
		return err
	}
	if manifestSHA256 != binding.ManifestSHA256 {
		return errors.New(
			"committed-journal recovery manifest changed after transaction binding",
		)
	}
	replacementSHA256, err := hashWindowsManagedHooksLifecycleTrustedFile(
		ctx.gatewayPath,
		1<<30,
		"replacement Windows enterprise gateway executable",
	)
	if err != nil {
		return err
	}
	if replacementSHA256 != binding.ReplacementGatewaySHA256 {
		return errors.New(
			"running gateway does not match the transaction-bound replacement helper",
		)
	}

	var gatewayPreimage *windowsManagedHooksLifecycleSnapshotFile
	for index := range transaction.Snapshot.Files {
		entry := &transaction.Snapshot.Files[index]
		if sameWindowsEnterprisePathCLI(entry.Path, ctx.gatewayPath) {
			if gatewayPreimage != nil {
				return errors.New("transaction snapshot contains duplicate gateway preimages")
			}
			gatewayPreimage = entry
		}
	}
	if gatewayPreimage == nil || !gatewayPreimage.Existed ||
		!sameWindowsManagedHooksLifecycleTransactionBackup(
			gatewayPreimage.Backup,
			transaction.Directory,
		) {
		return errors.New("transaction snapshot has no canonical prior gateway preimage")
	}
	oldSHA256, err := hashWindowsManagedHooksLifecycleTrustedFile(
		gatewayPreimage.Backup,
		1<<30,
		"prior Windows enterprise gateway transaction preimage",
	)
	if err != nil {
		return err
	}
	if oldSHA256 != binding.OldGatewaySHA256 {
		return errors.New("prior gateway preimage changed after transaction binding")
	}
	return nil
}

func validateLegacyWindowsManagedHooksLifecycleJournal(
	journal windowsManagedHooksLifecycleJournal,
	ctx windowsManagedHooksLifecycleContext,
	transactionID string,
) error {
	if journal.SchemaVersion != windowsManagedHooksLifecycleLegacySchema ||
		journal.TransactionID != "" || journal.Phase != "captured" {
		return errors.New("committed lifecycle recovery requires an exact captured schema-3 journal")
	}
	identity := windowsManagedHooksLifecycleJournal{
		SchemaVersion:       windowsManagedHooksLifecycleSchema,
		TransactionID:       transactionID,
		ManifestPath:        ctx.manifestPath,
		ManifestFingerprint: ctx.fingerprint,
		HookBinary:          ctx.opts.HookBinary,
		GatewayAddr:         ctx.opts.GatewayAddr,
		GatewayServiceName:  ctx.opts.GatewayServiceName,
		Targets:             ctx.targets,
	}
	upgraded := journal
	upgraded.SchemaVersion = windowsManagedHooksLifecycleSchema
	upgraded.TransactionID = transactionID
	// Schema-3 predates runtime_selectors; decoding leaves the field
	// empty. Synthesize the three absent snapshots so the shared
	// validator's selector count check passes for the legacy journal.
	// Newer schemas already carry authentic snapshots and hit the
	// stricter absent/existed invariants unchanged.
	if len(upgraded.RuntimeSelectors) == 0 {
		upgraded.RuntimeSelectors = absentWindowsManagedHooksLifecycleSelectorSnapshots()
	}
	if err := validateWindowsManagedHooksLifecycleJournal(upgraded, identity); err != nil {
		return fmt.Errorf("validate legacy committed managed-hook lifecycle journal: %w", err)
	}
	if journal.GatewayAddr != ctx.opts.GatewayAddr ||
		journal.ManifestFingerprint != ctx.fingerprint ||
		len(journal.Targets) != len(ctx.targets) {
		return errors.New(
			"legacy committed managed-hook lifecycle journal does not match the current protected manifest",
		)
	}
	for index := range ctx.targets {
		if journal.Targets[index] != ctx.targets[index] {
			return errors.New(
				"legacy committed managed-hook lifecycle journal target identity changed",
			)
		}
	}
	return nil
}

func openWindowsManagedHooksLifecycleRecoveryJournal(
	path string,
) (*os.File, []byte, string, error) {
	pathPtr, err := winpath.UTF16Ptr(path)
	if err != nil {
		return nil, nil, "", err
	}
	handle, err := windows.CreateFile(
		pathPtr,
		windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT|
			windows.FILE_FLAG_WRITE_THROUGH,
		0,
	)
	if err != nil {
		return nil, nil, "", err
	}
	file := os.NewFile(uintptr(handle), path)
	if file == nil {
		_ = windows.CloseHandle(handle)
		return nil, nil, "", errors.New("wrap committed lifecycle journal handle")
	}
	fail := func(err error) (*os.File, []byte, string, error) {
		_ = file.Close()
		return nil, nil, "", err
	}
	var before windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &before); err != nil {
		return fail(err)
	}
	if before.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
		before.NumberOfLinks != 1 ||
		before.FileSizeHigh != 0 || before.FileSizeLow > windowsManagedHooksLifecycleJournalMax {
		return fail(errors.New(
			"committed lifecycle journal is not a bounded single-link no-follow regular file",
		))
	}
	if err := validateWindowsManagedHooksTrustedFile(
		path, managed.ObjectAdminFile, "committed managed-hook lifecycle journal",
	); err != nil {
		return fail(err)
	}
	body, err := io.ReadAll(io.LimitReader(file, windowsManagedHooksLifecycleJournalMax+1))
	if err != nil {
		return fail(err)
	}
	if len(body) > windowsManagedHooksLifecycleJournalMax {
		return fail(errors.New("committed managed-hook lifecycle journal exceeds its bound"))
	}
	var after windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &after); err != nil {
		return fail(err)
	}
	if windowsManagedHooksLifecycleFileIdentity(before) !=
		windowsManagedHooksLifecycleFileIdentity(after) ||
		after.NumberOfLinks != 1 || before.FileSizeHigh != after.FileSizeHigh ||
		before.FileSizeLow != after.FileSizeLow {
		return fail(errors.New("committed lifecycle journal changed while it was read"))
	}
	return file, body, windowsManagedHooksLifecycleFileIdentity(after), nil
}

func openWindowsManagedHooksLifecycleRecoveryDirectory(path string) (*os.File, error) {
	// A transaction directory has no canonical form of its own; its drift is
	// accepted and logged, and the journal moved into it is hash-bound.
	if err := validateWindowsManagedHooksTrustedDir(
		path,
		"",
		"committed lifecycle recovery transaction directory",
	); err != nil {
		return nil, err
	}
	pathPtr, err := winpath.UTF16Ptr(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(
		pathPtr,
		// FILE_WRITE_DATA is FILE_ADD_FILE when the handle names a directory.
		windows.FILE_LIST_DIRECTORY|windows.FILE_WRITE_DATA|windows.FILE_READ_ATTRIBUTES|
			windows.READ_CONTROL|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(handle)
		return nil, errors.New("committed lifecycle recovery parent is not a no-follow directory")
	}
	file := os.NewFile(uintptr(handle), path)
	if file == nil {
		_ = windows.CloseHandle(handle)
		return nil, errors.New("wrap committed lifecycle recovery directory handle")
	}
	return file, nil
}

func renameWindowsManagedHooksLifecycleRecoveryHandle(
	handle windows.Handle,
	parent windows.Handle,
	leaf string,
) error {
	name, err := windows.UTF16FromString(leaf)
	if err != nil || len(name) < 2 {
		return windows.ERROR_INVALID_NAME
	}
	name = name[:len(name)-1]
	var layout windowsManagedHooksLifecycleFileRenameInfo
	buffer := make([]byte, int(unsafe.Offsetof(layout.FileName))+len(name)*2)
	info := (*windowsManagedHooksLifecycleFileRenameInfo)(unsafe.Pointer(&buffer[0]))
	info.RootDirectory = parent
	info.FileNameLength = uint32(len(name) * 2)
	copy(unsafe.Slice(&info.FileName[0], len(name)), name)
	var status windows.IO_STATUS_BLOCK
	err = windows.NtSetInformationFile(
		handle,
		&status,
		&buffer[0],
		uint32(len(buffer)),
		windows.FileRenameInformation,
	)
	runtime.KeepAlive(buffer)
	if err != nil {
		if errors.Is(err, windows.STATUS_OBJECT_NAME_COLLISION) ||
			errors.Is(err, windows.STATUS_OBJECT_NAME_EXISTS) {
			return windows.ERROR_ALREADY_EXISTS
		}
		var statusErr windows.NTStatus
		if errors.As(err, &statusErr) {
			return statusErr.Errno()
		}
		return err
	}
	// The source handle is write-through. Flush after the handle-bound rename
	// so NTFS has a durability barrier for the namespace update before
	// PowerShell persists the adopted recovery receipt.
	return windows.FlushFileBuffers(handle)
}

func validateWindowsManagedHooksLifecycleRecoveryRename(
	file *os.File,
	expectedIdentity string,
	sourcePath string,
	quarantinePath string,
) error {
	if _, err := os.Lstat(sourcePath); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			err = errors.New("source still exists")
		}
		return fmt.Errorf("verify committed lifecycle journal source retirement: %w", err)
	}
	opened, err := file.Stat()
	if err != nil {
		return err
	}
	quarantined, err := os.Lstat(quarantinePath)
	if err != nil {
		return err
	}
	if !quarantined.Mode().IsRegular() || quarantined.Mode()&os.ModeSymlink != 0 ||
		!os.SameFile(opened, quarantined) {
		return errors.New("committed lifecycle quarantine path changed file identity")
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(file.Fd()), &info); err != nil {
		return err
	}
	if info.NumberOfLinks != 1 || windowsManagedHooksLifecycleFileIdentity(info) != expectedIdentity {
		return errors.New("committed lifecycle journal identity changed during quarantine")
	}
	return validateWindowsManagedHooksTrustedFile(
		quarantinePath,
		"",
		"quarantined committed managed-hook lifecycle journal",
	)
}

func windowsManagedHooksLifecyclePathExists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func hashWindowsManagedHooksLifecycleTrustedFile(
	path string,
	limit int64,
	label string,
) (string, error) {
	info, err := pathidentity.LstatPinned(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 ||
		info.Size() < 0 || info.Size() > limit {
		return "", fmt.Errorf("%s is not a bounded regular non-link file", label)
	}
	// The caller compares the content hash with the transaction binding, so
	// residual permission drift is accepted and logged.
	if err := validateWindowsManagedHooksTrustedFile(path, windowsManagedHooksObjectKind(path), label); err != nil {
		return "", err
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	var before windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(file.Fd()), &before); err != nil {
		_ = file.Close()
		return "", err
	}
	if before.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
		before.NumberOfLinks != 1 {
		_ = file.Close()
		return "", fmt.Errorf("%s is not a single-link no-follow regular file", label)
	}
	opened, statErr := file.Stat()
	hash := sha256.New()
	_, hashErr := io.Copy(hash, io.LimitReader(file, limit+1))
	var after windows.ByHandleFileInformation
	handleStatErr := windows.GetFileInformationByHandle(windows.Handle(file.Fd()), &after)
	closeErr := file.Close()
	if statErr != nil {
		return "", statErr
	}
	if hashErr != nil {
		return "", hashErr
	}
	if handleStatErr != nil {
		return "", handleStatErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	if !os.SameFile(info, opened) || opened.Size() > limit ||
		before.NumberOfLinks != after.NumberOfLinks || after.NumberOfLinks != 1 ||
		windowsManagedHooksLifecycleFileIdentity(before) !=
			windowsManagedHooksLifecycleFileIdentity(after) ||
		before.FileSizeHigh != after.FileSizeHigh || before.FileSizeLow != after.FileSizeLow {
		return "", fmt.Errorf("%s changed while it was hashed", label)
	}
	current, err := os.Lstat(path)
	if err != nil || !os.SameFile(opened, current) {
		return "", fmt.Errorf("%s path changed while it was hashed", label)
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}

func decodeWindowsManagedHooksLifecycleJournal(
	body []byte,
) (windowsManagedHooksLifecycleJournal, error) {
	var journal windowsManagedHooksLifecycleJournal
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&journal); err != nil {
		return journal, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return journal, errors.New("managed-hook lifecycle journal contains trailing JSON")
		}
		return journal, err
	}
	return journal, nil
}

func windowsManagedHooksLifecycleSHA256(body []byte) string {
	digest := sha256.Sum256(body)
	return fmt.Sprintf("%x", digest[:])
}

func validWindowsManagedHooksLifecycleHex(value string, bytes int) bool {
	if len(value) != bytes*2 {
		return false
	}
	for _, char := range value {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}
	return true
}

func validWindowsManagedHooksLifecycleFileIdentity(value string) bool {
	if len(value) != 25 || value[8] != ':' {
		return false
	}
	return validWindowsManagedHooksLifecycleHex(value[:8], 4) &&
		validWindowsManagedHooksLifecycleHex(value[9:], 8)
}

func windowsManagedHooksLifecycleFileIdentity(
	info windows.ByHandleFileInformation,
) string {
	return fmt.Sprintf(
		"%08x:%08x%08x",
		info.VolumeSerialNumber,
		info.FileIndexHigh,
		info.FileIndexLow,
	)
}

func sameWindowsManagedHooksLifecycleCanonicalPath(value, expected string) bool {
	return value != "" && filepath.IsAbs(value) && filepath.Clean(value) == value &&
		sameWindowsEnterprisePathCLI(value, expected)
}

func sameWindowsManagedHooksLifecycleTransactionBackup(path, directory string) bool {
	if !sameWindowsManagedHooksLifecycleCanonicalPath(
		filepath.Dir(path),
		directory,
	) {
		return false
	}
	leaf := filepath.Base(path)
	if !strings.HasPrefix(leaf, "file-") || !strings.HasSuffix(leaf, ".bak") {
		return false
	}
	digits := strings.TrimSuffix(strings.TrimPrefix(leaf, "file-"), ".bak")
	if len(digits) < 2 || len(digits) > 6 {
		return false
	}
	for _, char := range digits {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

// absentWindowsManagedHooksLifecycleSelectorSnapshots returns the canonical
// absent runtime-selector snapshot set for schema-3 legacy journal upgrades.
// The shared validator accepts these because Existed=false and every string
// field is empty; the CAS zero value's SHA256 is likewise the empty string.
func absentWindowsManagedHooksLifecycleSelectorSnapshots() []enterprisehooks.WindowsManagedRuntimeSelectorSnapshot {
	snapshots := make(
		[]enterprisehooks.WindowsManagedRuntimeSelectorSnapshot,
		0,
		len(windowsManagedHooksLifecycleSelectorConnectors),
	)
	for _, connectorName := range windowsManagedHooksLifecycleSelectorConnectors {
		snapshots = append(snapshots, enterprisehooks.WindowsManagedRuntimeSelectorSnapshot{
			SchemaVersion: 1,
			Connector:     connectorName,
			Existed:       false,
		})
	}
	return snapshots
}

var (
	windowsManagedHooksLifecycleSelectorCapture = enterprisehooks.CaptureWindowsManagedRuntimeSelector
	windowsManagedHooksLifecycleSelectorRestore = enterprisehooks.RestoreWindowsManagedRuntimeSelectorCAS
)

// windowsManagedHooksVendorFolderTakeBack takes back, before the snapshot,
// the ProgramData vendor folders that hold the Codex and Cursor runtime
// selectors when a standard user created them first. The capture checks
// their owner, so such a folder failed the first delivery with 1603 before
// the takeover machine-policy.mdx describes could run, and every retry
// failed the same way (GAP-0565). Standalone only; replaceable in tests.
var windowsManagedHooksVendorFolderTakeBack = func() error {
	if !enterprisehooks.WindowsStandaloneProcess() {
		return nil
	}
	layout, programFiles, programData, err := hookcli.StandaloneEnterprisePolicyLayout()
	if err != nil {
		return err
	}
	opts := enterprisepolicy.LayoutOptions(layout, programFiles, programData)
	for _, dir := range []string{
		filepath.Join(programData, "OpenAI", "Codex"),
		filepath.Join(programData, "Cursor"),
	} {
		if _, err := enterprisepolicy.TakeBackVendorPolicyFolder(opts, dir); err != nil {
			return fmt.Errorf(
				"%s or a folder above it was created by a standard user before DefenseClaw and could not be taken back (rename it aside as an administrator and run the same command again): %w",
				dir, err,
			)
		}
	}
	return nil
}

// windowsManagedHooksRefuseLinkedVendorFolders refuses a capture while a link
// sits on the path of the machine folder of Codex, Cursor or Claude Code. Setup
// refuses the same links before it stops anything (the module's
// Assert-DefenseClawVendorMachineFoldersNotLinked); this is the snapshot's own
// answer for a link that appears after that, so the run fails on a named link
// with the command that removes it and not on a trust error about the folder
// (GAP-0900). Nothing is opened or followed. Standalone only; replaceable in
// tests.
var windowsManagedHooksRefuseLinkedVendorFolders = func() error {
	if !windowsManagedHooksStandaloneProcess() {
		return nil
	}
	var found, fixes []string
	for _, connectorName := range windowsManagedHooksLifecycleSelectorConnectors {
		link := enterpriseHookVendorFolderLink(connectorName)
		if link == "" {
			continue
		}
		label := enterpriseHookConnectorLabels[connectorName]
		if label == "" {
			label = connectorName
		}
		found = append(found, fmt.Sprintf("%s: %s", label, link))
		fixes = append(fixes, fmt.Sprintf("cmd /c rmdir \"%s\"", link))
	}
	if len(found) == 0 {
		return nil
	}
	return fmt.Errorf(
		"DefenseClaw does not follow a link in the machine-policy folder of an agent. A link sits on the path of: %s. "+
			"As an administrator, remove only the link (the folder it points to is not changed) with: %s, then run the same command again",
		strings.Join(found, "; "), strings.Join(fixes, "; "),
	)
}

// windowsManagedHooksKeptVendorFolderLinks maps each connector whose machine
// folder a link keeps now (found without opening or following anything) to the
// link. Empty off the standalone profile and when nothing is linked.
var windowsManagedHooksKeptVendorFolderLinks = func() map[string]string {
	kept := map[string]string{}
	if !windowsManagedHooksStandaloneProcess() {
		return kept
	}
	for _, connectorName := range windowsManagedHooksLifecycleSelectorConnectors {
		if link := enterpriseHookVendorFolderLink(connectorName); link != "" {
			kept[connectorName] = link
		}
	}
	return kept
}

// windowsManagedHooksKeptLinkList is the sorted, distinct list of kept links.
func windowsManagedHooksKeptLinkList(kept map[string]string) []string {
	var links []string
	for _, connectorName := range windowsManagedHooksLifecycleSelectorConnectors {
		link := kept[connectorName]
		if link == "" || slices.Contains(links, link) {
			continue
		}
		links = append(links, link)
	}
	return links
}

// captureWindowsManagedHooksLifecycleSelectorsKeeping is the capture of the
// restore: a connector whose folder a link keeps is not read, and its journaled
// snapshot stands in for it, so the restore finds nothing to change there.
func captureWindowsManagedHooksLifecycleSelectorsKeeping(
	kept map[string]string,
	journaled []enterprisehooks.WindowsManagedRuntimeSelectorSnapshot,
) ([]enterprisehooks.WindowsManagedRuntimeSelectorSnapshot, error) {
	if len(kept) == 0 {
		return captureWindowsManagedHooksLifecycleSelectors()
	}
	snapshots := make(
		[]enterprisehooks.WindowsManagedRuntimeSelectorSnapshot,
		0,
		len(windowsManagedHooksLifecycleSelectorConnectors),
	)
	for index, connectorName := range windowsManagedHooksLifecycleSelectorConnectors {
		if kept[connectorName] != "" && index < len(journaled) {
			snapshots = append(snapshots, journaled[index])
			continue
		}
		snapshot, err := windowsManagedHooksLifecycleSelectorCapture(connectorName)
		if err != nil {
			return nil, fmt.Errorf("capture %s managed runtime selector: %w", connectorName, err)
		}
		snapshots = append(snapshots, snapshot)
	}
	return snapshots, nil
}

func captureWindowsManagedHooksLifecycleSelectors() (
	[]enterprisehooks.WindowsManagedRuntimeSelectorSnapshot,
	error,
) {
	snapshots := make(
		[]enterprisehooks.WindowsManagedRuntimeSelectorSnapshot,
		0,
		len(windowsManagedHooksLifecycleSelectorConnectors),
	)
	for _, connectorName := range windowsManagedHooksLifecycleSelectorConnectors {
		snapshot, err := windowsManagedHooksLifecycleSelectorCapture(
			connectorName,
		)
		if err != nil {
			return nil, fmt.Errorf(
				"capture %s managed runtime selector: %w",
				connectorName,
				err,
			)
		}
		snapshots = append(snapshots, snapshot)
	}
	return snapshots, nil
}

func validateWindowsManagedHooksLifecycleSelectors(
	snapshots []enterprisehooks.WindowsManagedRuntimeSelectorSnapshot,
) error {
	if len(snapshots) != len(windowsManagedHooksLifecycleSelectorConnectors) {
		return fmt.Errorf(
			"managed-hook lifecycle journal contains %d runtime selectors; expected %d",
			len(snapshots),
			len(windowsManagedHooksLifecycleSelectorConnectors),
		)
	}
	for index, connectorName := range windowsManagedHooksLifecycleSelectorConnectors {
		snapshot := snapshots[index]
		if snapshot.SchemaVersion != 1 || snapshot.Connector != connectorName ||
			snapshot.Existed != snapshot.CAS.Exists ||
			len(snapshot.Selector) > windowsManagedHooksLifecycleJournalMax {
			return fmt.Errorf(
				"managed-hook lifecycle journal contains an invalid %s runtime selector snapshot",
				connectorName,
			)
		}
		if snapshot.Existed {
			if len(snapshot.Selector) == 0 || snapshot.SelectorSHA256 == "" ||
				snapshot.CAS.SHA256 != snapshot.SelectorSHA256 {
				return fmt.Errorf(
					"managed-hook lifecycle journal contains an incomplete %s runtime selector snapshot",
					connectorName,
				)
			}
		} else if len(snapshot.Selector) != 0 || snapshot.SelectorSHA256 != "" ||
			snapshot.CAS.SHA256 != "" {
			return fmt.Errorf(
				"managed-hook lifecycle journal contains contradictory absent %s runtime selector state",
				connectorName,
			)
		}
	}
	return nil
}

// restoreWindowsManagedHooksLifecycleSelectors publishes desired over the
// selectors captured in current and returns the CAS of each selector it
// actually published.
func restoreWindowsManagedHooksLifecycleSelectorsKept(
	desired []enterprisehooks.WindowsManagedRuntimeSelectorSnapshot,
	current []enterprisehooks.WindowsManagedRuntimeSelectorSnapshot,
	kept map[string]string,
) ([]enterprisehooks.WindowsManagedRuntimeSelectorCAS, error) {
	if err := validateWindowsManagedHooksLifecycleSelectors(current); err != nil {
		return nil, err
	}
	expected := make([]enterprisehooks.WindowsManagedRuntimeSelectorCAS, len(current))
	for index := range current {
		expected[index] = current[index].CAS
	}
	return restoreWindowsManagedHooksLifecycleSelectorsExpectingKept(desired, current, expected, kept)
}

// restoreWindowsManagedHooksLifecycleSelectorsExpecting publishes desired over
// live selectors whose CAS is expected. A restore that dropped an entry
// publishes a selector that differs from its snapshot, so a compensating
// restore passes the CAS that restore returned, not the snapshot's. If one
// connector fails, the connectors already restored are put back to current.
func restoreWindowsManagedHooksLifecycleSelectorsExpectingKept(
	desired []enterprisehooks.WindowsManagedRuntimeSelectorSnapshot,
	current []enterprisehooks.WindowsManagedRuntimeSelectorSnapshot,
	expected []enterprisehooks.WindowsManagedRuntimeSelectorCAS,
	kept map[string]string,
) ([]enterprisehooks.WindowsManagedRuntimeSelectorCAS, error) {
	if err := validateWindowsManagedHooksLifecycleSelectors(desired); err != nil {
		return nil, err
	}
	if err := validateWindowsManagedHooksLifecycleSelectors(current); err != nil {
		return nil, err
	}
	if len(expected) != len(desired) {
		return nil, fmt.Errorf(
			"managed-hook lifecycle selector restore has %d expected selector states; expected %d",
			len(expected),
			len(desired),
		)
	}
	published := make([]enterprisehooks.WindowsManagedRuntimeSelectorCAS, len(desired))
	restored := 0
	for index := range desired {
		if kept[desired[index].Connector] != "" {
			// A link keeps this folder: nothing is read or published through it.
			published[index] = expected[index]
			restored++
			continue
		}
		cas, err := windowsManagedHooksLifecycleSelectorRestore(
			enterprisehooks.WindowsManagedRuntimeSelectorFullRestoreOptions{
				Snapshot:        desired[index],
				ExpectedCurrent: expected[index],
			},
		)
		if err == nil {
			published[index] = cas
			restored++
			continue
		}
		failures := []error{fmt.Errorf(
			"restore %s managed runtime selector: %w",
			desired[index].Connector,
			err,
		)}
		for rollbackIndex := restored - 1; rollbackIndex >= 0; rollbackIndex-- {
			if kept[current[rollbackIndex].Connector] != "" {
				continue
			}
			_, rollbackErr := windowsManagedHooksLifecycleSelectorRestore(
				enterprisehooks.WindowsManagedRuntimeSelectorFullRestoreOptions{
					Snapshot:        current[rollbackIndex],
					ExpectedCurrent: published[rollbackIndex],
				},
			)
			if rollbackErr != nil {
				failures = append(failures, fmt.Errorf(
					"restore current %s selector after composite failure: %w",
					current[rollbackIndex].Connector,
					rollbackErr,
				))
			}
		}
		return nil, errors.Join(failures...)
	}
	return published, nil
}

// garbageCollectWindowsManagedHooksLifecycleGenerations collects the old
// managed runtime generations of every account the journal and the current
// targets name. An account whose DefenseClaw folder has permissions
// DefenseClaw cannot verify or apply is skipped and returned, and the others
// are still collected: nothing in that folder can be trusted, so nothing in
// it is removed, and its leftover generations are inert (the protected
// selector names the one in force). One such profile, often a stale or
// foreign one, used to fail the retire and roll back the whole upgrade with
// 1603 (#1105, GAP-0781). Every other failure still fails the retire. It
// also returns how many generations it removed.
func restoreWindowsManagedHooksLifecycleSelectors(
	desired []enterprisehooks.WindowsManagedRuntimeSelectorSnapshot,
	current []enterprisehooks.WindowsManagedRuntimeSelectorSnapshot,
) ([]enterprisehooks.WindowsManagedRuntimeSelectorCAS, error) {
	return restoreWindowsManagedHooksLifecycleSelectorsKept(desired, current, nil)
}

func restoreWindowsManagedHooksLifecycleSelectorsExpecting(
	desired []enterprisehooks.WindowsManagedRuntimeSelectorSnapshot,
	current []enterprisehooks.WindowsManagedRuntimeSelectorSnapshot,
	expected []enterprisehooks.WindowsManagedRuntimeSelectorCAS,
) ([]enterprisehooks.WindowsManagedRuntimeSelectorCAS, error) {
	return restoreWindowsManagedHooksLifecycleSelectorsExpectingKept(desired, current, expected, nil)
}

func garbageCollectWindowsManagedHooksLifecycleGenerations(
	journal windowsManagedHooksLifecycleJournal,
	ctx windowsManagedHooksLifecycleContext,
) ([]string, int, error) {
	type cleanupTarget struct {
		connector      string
		sid            string
		dataDir        string
		hookExecutable string
	}
	targets := make(map[string]cleanupTarget, len(journal.Targets)+len(ctx.targets))
	add := func(target windowsManagedHooksTeardownTarget, hookExecutable string) {
		key := target.Connector + "\x00" + strings.ToUpper(target.SID)
		targets[key] = cleanupTarget{
			connector:      target.Connector,
			sid:            target.SID,
			dataDir:        target.DataDir,
			hookExecutable: hookExecutable,
		}
	}
	if journal.Phase == "restored" {
		for _, target := range ctx.targets {
			add(target, ctx.opts.HookBinary)
		}
		for _, target := range journal.Targets {
			add(target, journal.HookBinary)
		}
	} else {
		for _, target := range journal.Targets {
			add(target, journal.HookBinary)
		}
		for _, target := range ctx.targets {
			add(target, ctx.opts.HookBinary)
		}
	}
	keys := make([]string, 0, len(targets))
	for key := range targets {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var skipped []string
	removed := 0
	for _, key := range keys {
		target := targets[key]
		count, err := windowsManagedHooksLifecycleGenerationGC(
			enterprisehooks.WindowsManagedRuntimeGenerationGCOptions{
				Connector:      target.connector,
				TargetSID:      target.sid,
				DataDir:        target.dataDir,
				HookExecutable: target.hookExecutable,
			},
		)
		removed += count
		if err != nil {
			account := windowsManagedHooksLifecycleAccountSuffix(target.sid)
			if errors.Is(err, enterprisehooks.ErrWindowsManagedRuntimeGenerationDirectoryUntrusted) {
				skipped = append(skipped, boundedEnterpriseHookUserCleanupText(fmt.Sprintf(
					"%s generations of SID %s%s: %v",
					target.connector,
					target.sid,
					account,
					err,
				)))
				continue
			}
			return nil, removed, fmt.Errorf(
				"retire %s managed runtime generations for SID %s%s: %w",
				target.connector,
				target.sid,
				account,
				err,
			)
		}
	}
	return skipped, removed, nil
}

// collectWindowsManagedHooksLifecycleGenerations is the collect action: the
// generation collection of a retire, for the accounts the protected manifest
// names now, run by an ensure that found the deployment compliant. Without
// it the old copies a retire left in a folder it could not trust stayed
// after the folder was fixed, and that ensure no longer named the folder
// (#1105, GAP-0211). It runs only between transactions: a pending
// transaction or a committed journal belongs to the lifecycle, whose retire
// collects them.
func collectWindowsManagedHooksLifecycleGenerations(
	ctx windowsManagedHooksLifecycleContext,
	pendingExists bool,
) ([]string, int, error) {
	if pendingExists {
		return nil, 0, errors.New(
			"managed-hook lifecycle collect refused: a lifecycle transaction is pending; " + windowsManagedHooksEnsureStep() + " finishes it and collects the old runtime copies",
		)
	}
	if _, err := os.Lstat(ctx.journalPath); err == nil {
		return nil, 0, errors.New(
			"managed-hook lifecycle collect refused: a committed lifecycle journal is waiting for its retire; " + windowsManagedHooksEnsureStep() + " retires it and collects the old runtime copies",
		)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, 0, err
	}
	return garbageCollectWindowsManagedHooksLifecycleGenerations(
		windowsManagedHooksLifecycleJournal{},
		ctx,
	)
}

func windowsManagedHooksClaudeOptions(
	opts connector.WindowsCodexMachineRequirementsOptions,
	targets []string,
) enterprisehooks.WindowsClaudeManagedPolicyTeardownOptions {
	return enterprisehooks.WindowsClaudeManagedPolicyTeardownOptions{
		HookExecutable:     opts.HookBinary,
		GatewayAddr:        opts.GatewayAddr,
		GatewayServiceName: opts.GatewayServiceName,
		TargetSIDs:         append([]string(nil), targets...),
	}
}

func windowsManagedHooksPriorClaudeOptions(
	journal windowsManagedHooksLifecycleJournal,
) enterprisehooks.WindowsClaudeManagedPolicyTeardownOptions {
	return enterprisehooks.WindowsClaudeManagedPolicyTeardownOptions{
		HookExecutable:     journal.HookBinary,
		GatewayAddr:        journal.GatewayAddr,
		GatewayServiceName: journal.GatewayServiceName,
		TargetSIDs:         append([]string(nil), journal.PriorClaudeTargetSIDs...),
	}
}

func captureWindowsManagedHooksLifecycleClaude(
	ctx windowsManagedHooksLifecycleContext,
	journal windowsManagedHooksLifecycleJournal,
) (windowsManagedHooksClaudeLifecycleCapture, error) {
	var result windowsManagedHooksClaudeLifecycleCapture
	current, active, err := enterprisehooks.ReadWindowsClaudeManagedPolicyTargets()
	if err != nil {
		return result, fmt.Errorf("capture current Claude lifecycle enrollment: %w", err)
	}
	type captureCandidate struct {
		opts    enterprisehooks.WindowsClaudeManagedPolicyTeardownOptions
		allowed []string
	}
	candidates := []captureCandidate{
		{opts: enterprisehooks.WindowsClaudeManagedPolicyTeardownOptions{
			HookExecutable:     journal.HookBinary,
			GatewayAddr:        journal.GatewayAddr,
			GatewayServiceName: journal.GatewayServiceName,
			TargetSIDs:         append([]string(nil), current...),
		}, allowed: journal.PriorClaudeTargetSIDs},
		{opts: windowsManagedHooksClaudeOptions(ctx.opts, current), allowed: ctx.claudeTargets},
	}
	var failures []error
	for _, candidate := range candidates {
		if _, subsetErr := windowsManagedHooksPartialClaudeTargets(
			candidate.allowed,
			current,
			active,
		); subsetErr != nil {
			failures = append(failures, subsetErr)
			continue
		}
		snapshot, captureErr := enterprisehooks.CaptureWindowsClaudeManagedPolicySnapshot(candidate.opts)
		if captureErr == nil {
			result.opts = candidate.opts
			result.snapshot = snapshot
			return result, nil
		}
		failures = append(failures, captureErr)
	}
	return result, fmt.Errorf(
		"capture current Claude lifecycle policy under journaled or staged identity: %w",
		errors.Join(failures...),
	)
}

func restoreWindowsManagedHooksLifecycleComposite(
	restoreClaude func() error,
	restoreCursor func() error,
	compensateClaude func() error,
) error {
	if err := restoreClaude(); err != nil {
		return err
	}
	if err := restoreCursor(); err != nil {
		if compensateErr := compensateClaude(); compensateErr != nil {
			return errors.Join(
				err,
				fmt.Errorf("restore current Claude policy after Cursor restore failure: %w", compensateErr),
			)
		}
		return err
	}
	return nil
}

// These are replaceable in tests.
var (
	windowsManagedHooksLifecycleCursorTargets     = enterprisehooks.ReadWindowsCursorManagedPolicyTargets
	windowsManagedHooksLifecycleCursorRestore     = enterprisehooks.RestoreWindowsCursorManagedAdapter
	windowsManagedHooksLifecycleStandaloneProcess = enterprisehooks.WindowsStandaloneProcess
)

// readWindowsManagedHooksLifecycleCursorTargets reads the protected Cursor
// target registry for a lifecycle capture. When a standalone deployment's
// adapter was changed in place or deleted, it first writes this build's
// adapter back, so a repair or Setup /ensure can capture its snapshot instead
// of failing with the services stopped (GAP-2474, GAP-2479), and reports
// that it did (GAP-2480). Any other failure is returned as is.
func readWindowsManagedHooksLifecycleCursorTargets(
	hookBinary string,
) ([]enterprisehooks.WindowsCursorManagedRuntimeTarget, bool, bool, error) {
	targets, active, err := windowsManagedHooksLifecycleCursorTargets()
	if err == nil || !windowsManagedHooksLifecycleStandaloneProcess() {
		return targets, active, false, err
	}
	restored, restoreErr := windowsManagedHooksLifecycleCursorRestore(hookBinary)
	if restoreErr != nil || !restored {
		return targets, active, false, err
	}
	targets, active, err = windowsManagedHooksLifecycleCursorTargets()
	return targets, active, true, err
}

func windowsManagedHooksCursorOptions(
	opts connector.WindowsCodexMachineRequirementsOptions,
	targets []enterprisehooks.WindowsCursorManagedRuntimeTarget,
) enterprisehooks.WindowsCursorManagedPolicyTeardownOptions {
	return enterprisehooks.WindowsCursorManagedPolicyTeardownOptions{
		HookExecutable:     opts.HookBinary,
		GatewayAddr:        opts.GatewayAddr,
		GatewayServiceName: opts.GatewayServiceName,
		Targets:            append([]enterprisehooks.WindowsCursorManagedRuntimeTarget(nil), targets...),
	}
}

func windowsManagedHooksPriorCursorOptions(
	journal windowsManagedHooksLifecycleJournal,
) enterprisehooks.WindowsCursorManagedPolicyTeardownOptions {
	return enterprisehooks.WindowsCursorManagedPolicyTeardownOptions{
		HookExecutable:     journal.HookBinary,
		GatewayAddr:        journal.GatewayAddr,
		GatewayServiceName: journal.GatewayServiceName,
		Targets:            append([]enterprisehooks.WindowsCursorManagedRuntimeTarget(nil), journal.PriorCursorTargets...),
	}
}

func windowsManagedHooksPartialClaudeTargets(
	manifestTargets []string,
	currentTargets []string,
	active bool,
) ([]string, error) {
	if !active {
		if len(currentTargets) != 0 {
			return nil, errors.New("inactive Claude machine enrollment reported target SIDs")
		}
		return []string{}, nil
	}
	if !sort.StringsAreSorted(currentTargets) {
		return nil, errors.New("active Claude machine enrollment has a noncanonical target set")
	}
	allowed := make(map[string]struct{}, len(manifestTargets))
	for _, sid := range manifestTargets {
		allowed[sid] = struct{}{}
	}
	prior := make([]string, 0, len(currentTargets))
	for index, sid := range currentTargets {
		if index > 0 && currentTargets[index-1] == sid {
			return nil, errors.New("active Claude machine enrollment contains a duplicate target SID")
		}
		if _, ok := allowed[sid]; !ok {
			return nil, fmt.Errorf(
				"the Claude machine enrollment contains SID %s outside the protected teardown manifest",
				sid,
			)
		}
		prior = append(prior, sid)
	}
	return prior, nil
}

func windowsManagedHooksPartialCursorTargets(
	manifestTargets []enterprisehooks.WindowsCursorManagedRuntimeTarget,
	currentTargets []enterprisehooks.WindowsCursorManagedRuntimeTarget,
	active bool,
) ([]enterprisehooks.WindowsCursorManagedRuntimeTarget, error) {
	if !active {
		if len(currentTargets) != 0 {
			return nil, errors.New("inactive Cursor machine enrollment reported targets")
		}
		return []enterprisehooks.WindowsCursorManagedRuntimeTarget{}, nil
	}
	if !sort.SliceIsSorted(currentTargets, func(i, j int) bool {
		return currentTargets[i].SID < currentTargets[j].SID
	}) {
		return nil, errors.New("active Cursor machine enrollment has a noncanonical target set")
	}
	allowed := make(map[string]string, len(manifestTargets))
	for _, target := range manifestTargets {
		allowed[strings.ToUpper(target.SID)] = target.DataDir
	}
	prior := make([]enterprisehooks.WindowsCursorManagedRuntimeTarget, 0, len(currentTargets))
	for index, target := range currentTargets {
		if index > 0 && strings.EqualFold(currentTargets[index-1].SID, target.SID) {
			return nil, errors.New("active Cursor machine enrollment contains a duplicate target SID")
		}
		dataDir, ok := allowed[strings.ToUpper(target.SID)]
		if !ok || !sameWindowsEnterprisePathCLI(dataDir, target.DataDir) {
			return nil, fmt.Errorf(
				"the Cursor machine enrollment contains target %s outside the protected lifecycle manifest",
				target.SID,
			)
		}
		prior = append(prior, target)
	}
	return prior, nil
}

func validateWindowsManagedHooksLifecycleJournal(
	journal windowsManagedHooksLifecycleJournal,
	identity windowsManagedHooksLifecycleJournal,
) error {
	if journal.SchemaVersion != windowsManagedHooksLifecycleSchema ||
		!validWindowsManagedHooksLifecycleTransactionID(journal.TransactionID) ||
		journal.TransactionID != identity.TransactionID ||
		journal.ManifestPath != identity.ManifestPath ||
		!sameWindowsManagedHookImage(journal.HookBinary, identity.HookBinary) ||
		journal.GatewayServiceName != identity.GatewayServiceName {
		return errors.New("managed-hook lifecycle snapshot does not match the protected deployment")
	}
	canonicalGateway, err := connector.NormalizeWindowsManagedGatewayAddr(
		journal.GatewayAddr,
	)
	if err != nil || canonicalGateway != journal.GatewayAddr {
		return errors.New("managed-hook lifecycle snapshot gateway identity changed")
	}
	fingerprint, err := windowsManagedHooksTeardownFingerprint(journal.Targets)
	if err != nil || fingerprint != journal.ManifestFingerprint {
		return errors.New("managed-hook lifecycle snapshot manifest identity changed")
	}
	priorAllowedClaudeTargets := make([]string, 0, len(journal.Targets))
	for _, target := range journal.Targets {
		if target.Connector == "claudecode" {
			priorAllowedClaudeTargets = append(priorAllowedClaudeTargets, target.SID)
		}
	}
	if _, err := windowsManagedHooksPartialClaudeTargets(
		priorAllowedClaudeTargets,
		journal.PriorClaudeTargetSIDs,
		journal.Claude.PolicyExisted,
	); err != nil {
		return err
	}
	if journal.Claude.PolicyExisted != journal.Claude.StateExisted ||
		len(journal.Claude.Policy) > windowsManagedHooksLifecycleJournalMax ||
		len(journal.Claude.State) > windowsManagedHooksLifecycleJournalMax ||
		(len(journal.PriorClaudeTargetSIDs) != 0 && !journal.Claude.PolicyExisted) {
		return errors.New("managed-hook lifecycle journal contains an invalid Claude snapshot")
	}
	priorAllowedCursorTargets := make([]enterprisehooks.WindowsCursorManagedRuntimeTarget, 0, len(journal.Targets))
	for _, target := range journal.Targets {
		if target.Connector == "cursor" {
			priorAllowedCursorTargets = append(priorAllowedCursorTargets, enterprisehooks.WindowsCursorManagedRuntimeTarget{
				SID: target.SID, DataDir: target.DataDir,
			})
		}
	}
	if _, err := windowsManagedHooksPartialCursorTargets(
		priorAllowedCursorTargets,
		journal.PriorCursorTargets,
		journal.Cursor.PolicyActive,
	); err != nil {
		return err
	}
	cursorActive := journal.Cursor.PolicyActive
	if journal.Cursor.StateExisted != cursorActive ||
		journal.Cursor.ReceiptExisted != cursorActive ||
		(cursorActive && (!journal.Cursor.HooksExisted || !journal.Cursor.AdapterExisted)) ||
		len(journal.Cursor.Hooks) > windowsManagedHooksLifecycleJournalMax ||
		len(journal.Cursor.Adapter) > windowsManagedHooksLifecycleJournalMax ||
		len(journal.Cursor.State) > windowsManagedHooksLifecycleJournalMax ||
		len(journal.Cursor.Receipt) > windowsManagedHooksLifecycleJournalMax ||
		(journal.Cursor.HooksExisted != (journal.Cursor.HooksSecurityDescriptor != "" && journal.Cursor.HooksAttributes != 0)) ||
		(journal.Cursor.AdapterExisted != (journal.Cursor.AdapterSecurityDescriptor != "" && journal.Cursor.AdapterAttributes != 0)) ||
		(journal.Cursor.StateExisted != (journal.Cursor.StateSecurityDescriptor != "" && journal.Cursor.StateAttributes != 0)) ||
		(journal.Cursor.ReceiptExisted != (journal.Cursor.ReceiptSecurityDescriptor != "" && journal.Cursor.ReceiptAttributes != 0)) ||
		(len(journal.PriorCursorTargets) != 0 && !cursorActive) {
		return errors.New("managed-hook lifecycle journal contains an invalid Cursor snapshot")
	}
	if err := validateWindowsManagedHooksLifecycleSelectors(
		journal.RuntimeSelectors,
	); err != nil {
		return err
	}
	return nil
}

func validWindowsManagedHooksLifecycleTransactionID(value string) bool {
	if len(value) != 32 {
		return false
	}
	for _, char := range value {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}
	return true
}

func readWindowsManagedHooksLifecycleJournal(
	path string,
) (windowsManagedHooksLifecycleJournal, error) {
	var journal windowsManagedHooksLifecycleJournal
	info, err := os.Lstat(path)
	if err != nil {
		return journal, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 ||
		info.Size() > windowsManagedHooksLifecycleJournalMax {
		return journal, errors.New(
			"managed-hook lifecycle journal is not a bounded regular non-link file",
		)
	}
	if err := validateWindowsManagedHooksTrustedFile(
		path, managed.ObjectAdminFile, "managed-hook lifecycle journal",
	); err != nil {
		return journal, err
	}
	file, err := os.Open(path)
	if err != nil {
		return journal, err
	}
	decoder := json.NewDecoder(io.LimitReader(
		file,
		windowsManagedHooksLifecycleJournalMax+1,
	))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&journal); err != nil {
		_ = file.Close()
		return journal, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		_ = file.Close()
		if err == nil {
			return journal, errors.New("managed-hook lifecycle journal contains trailing JSON")
		}
		return journal, err
	}
	if err := file.Close(); err != nil {
		return journal, err
	}
	return journal, nil
}

func writeWindowsManagedHooksLifecycleJournal(
	path string,
	journal windowsManagedHooksLifecycleJournal,
) error {
	body, err := json.MarshalIndent(journal, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	if len(body) > windowsManagedHooksLifecycleJournalMax {
		return fmt.Errorf(
			"managed-hook lifecycle journal exceeds %d-byte limit",
			windowsManagedHooksLifecycleJournalMax,
		)
	}
	parent := filepath.Dir(path)
	if err := validateWindowsManagedHooksTrustedDir(
		parent,
		managed.ObjectAdminDirectory,
		"managed-hook lifecycle journal parent",
	); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("managed-hook lifecycle journal is not a regular non-link file")
		}
		if err := validateWindowsManagedHooksTrustedFile(
			path, managed.ObjectAdminFile, "managed-hook lifecycle journal",
		); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp, err := os.CreateTemp(parent, ".managed-hooks-lifecycle-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	administrators, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	if err := setEnterpriseWindowsManagedProtection(
		tmpPath,
		administrators,
		nil,
		0,
		false,
	); err != nil {
		return err
	}
	if err := safefile.ReplaceFile(tmpPath, path); err != nil {
		return err
	}
	if err := setEnterpriseWindowsManagedProtection(
		path,
		administrators,
		nil,
		0,
		false,
	); err != nil {
		return err
	}
	persisted, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(persisted, body) {
		return errors.New("managed-hook lifecycle journal changed during publication")
	}
	return validateWindowsManagedHooksTrustedFile(
		path, managed.ObjectAdminFile, "managed-hook lifecycle journal",
	)
}
