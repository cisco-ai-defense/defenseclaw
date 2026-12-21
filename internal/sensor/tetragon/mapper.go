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

package tetragon

import (
	"fmt"
	"net"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/redaction"
	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
	kernel "github.com/defenseclaw/defenseclaw/policies/kernel"
	pb "github.com/defenseclaw/defenseclaw/third_party/tetragon/api/v1/tetragon"
)

// MaxCmdlineBytes bounds a forwarded command line.
const MaxCmdlineBytes = 1024

// unsetAUID is the kernel's "no login uid" (4294967295).
const unsetAUID = ^uint32(0)

// Control ids of the controls policy.
const (
	ControlSSHPrivateKeyRead = "kernel.ssh_private_key_read"
	ControlPersistenceWrite  = "kernel.persistence_write"
	// ControlSSHAuthorizedKeysWrite is the authorized keys control: write
	// opens, hard links and renames of the files and renames of .ssh.
	ControlSSHAuthorizedKeysWrite = "kernel.ssh_authorized_keys_write"
	// ControlEmergencyStopExec is the Emergency Stop's kernel layer: an exec
	// its emergency policy (defenseclaw-emergency-<8 hex>, one
	// bprm_check_security hook) refused. The gateway attributes it to the
	// emergency_stop layer "kernel" and rule EMERGENCY-STOP.
	ControlEmergencyStopExec = "kernel.emergency_stop_exec"
)

// emergencyPolicyName is the shape of the Emergency Stop's policy name. Like
// every DefenseClaw name it is only a candidate: MapperConfig.Owns decides.
var emergencyPolicyName = lazyregexp.New(`^defenseclaw-emergency-[0-9a-f]{8}$`)

// IsEmergencyPolicy reports a name in the shape of the Emergency Stop's
// kernel policy.
func IsEmergencyPolicy(name string) bool { return emergencyPolicyName.MatchString(name) }

// MapperConfig configures a Mapper.
type MapperConfig struct {
	// Homes are the enrolled homes. A per-user hook script is recognized
	// only under one of them.
	Homes []string
	// BinDir is the managed install's binary directory: the native hook
	// and DefenseClaw's own executables live there, root-owned.
	BinDir string
	// PolicyMode is the current mode of a loaded policy (enforce, monitor,
	// monitor_only, unknown; "" when not listed). It decides whether a
	// controls event, or an enforcing action of a customer policy, was
	// blocked or only would have been.
	PolicyMode func(name string) string
	// Owns reports whether this helper recorded loading a policy
	// (kernelpolicy.Controller.Owns). Ownership is the record, never the
	// name: every other policy, one named in DefenseClaw's pattern
	// included, is the customer's. nil owns nothing.
	Owns func(name string) bool
	// Customer counts the events of customer policies (nil: not counted).
	Customer *CustomerLedger
	// CustomerEvents is AgentEvents (the default when empty) or OffEvents,
	// which forwards no event of a customer policy and keeps the counts.
	CustomerEvents string
	// Now is the clock (tests).
	Now func() time.Time
}

// Mapper turns Tetragon responses into plane events. It keeps a bounded
// table of the processes it has seen, keyed by exec id, which is what the
// self-filter (verified hooks) and the parent lookup need. Raw arguments
// live only in that table, in the helper's memory; everything emitted is
// redacted. Safe for one goroutine.
type Mapper struct {
	config     MapperConfig
	hookBinary string
	self       map[string]bool
	table      processTable
	gate       *customerGate
}

// NewMapper returns a mapper.
func NewMapper(config MapperConfig) *Mapper {
	if config.BinDir == "" {
		config.BinDir = "/opt/defenseclaw/bin"
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	homes := make([]string, 0, len(config.Homes))
	for _, home := range config.Homes {
		if home = strings.TrimRight(path.Clean(strings.TrimSpace(home)), "/"); home != "" && home != "." {
			homes = append(homes, home)
		}
	}
	config.Homes = homes
	return &Mapper{
		config:     config,
		hookBinary: path.Join(config.BinDir, "defenseclaw-hook"),
		self: map[string]bool{
			path.Join(config.BinDir, "defenseclaw-gateway"):       true,
			path.Join(config.BinDir, "defenseclaw-sensor-helper"): true,
			path.Join(config.BinDir, "defenseclaw-acp"):           true,
		},
		table: processTable{entries: map[string]*procInfo{}},
		gate:  newCustomerGate(),
	}
}

// Map maps one response.
func (m *Mapper) Map(response *pb.GetEventsResponse) plane.KernelBatch {
	at := m.config.Now()
	if ts := response.GetTime(); ts != nil && ts.IsValid() {
		at = ts.AsTime()
	}
	var batch plane.KernelBatch
	switch event := response.GetEvent().(type) {
	case *pb.GetEventsResponse_ProcessExec:
		batch.Events = m.mapExec(event.ProcessExec, at)
	case *pb.GetEventsResponse_ProcessExit:
		batch.Events = m.mapExit(event.ProcessExit, at)
	case *pb.GetEventsResponse_ProcessKprobe:
		k := event.ProcessKprobe
		batch.Events = m.mapHook(hookEvent{
			hookType: HookKprobe, process: k.GetProcess(), parent: k.GetParent(), policy: k.GetPolicyName(),
			function: k.GetFunctionName(), args: k.GetArgs(), action: k.GetAction(), tags: k.GetTags(), message: k.GetMessage(),
		}, at)
	case *pb.GetEventsResponse_ProcessLsm:
		l := event.ProcessLsm
		batch.Events = m.mapHook(hookEvent{
			hookType: HookLSM, process: l.GetProcess(), parent: l.GetParent(), policy: l.GetPolicyName(),
			function: l.GetFunctionName(), args: l.GetArgs(), action: l.GetAction(), tags: l.GetTags(), message: l.GetMessage(),
		}, at)
	case *pb.GetEventsResponse_ProcessThrottle:
		switch event.ProcessThrottle.GetType() {
		case pb.ThrottleType_THROTTLE_START:
			batch.ThrottleStart = true
		case pb.ThrottleType_THROTTLE_STOP:
			batch.ThrottleStop = true
		}
	case *pb.GetEventsResponse_RateLimitInfo:
		batch.Dropped = int64(event.RateLimitInfo.GetNumberOfDroppedProcessEvents())
	}
	// Repeats of a customer policy's event whose fold window closed.
	if folded := m.gate.sweep(at, false); len(folded) > 0 {
		batch.Events = append(batch.Events, m.forwardCustomer(folded, at)...)
	}
	return batch
}

// base fills the process fields every event carries.
func (m *Mapper) base(kind plane.Kind, process, parent *pb.Process, at time.Time) plane.Event {
	event := plane.Event{
		Kind:         kind,
		PID:          int(process.GetPid().GetValue()),
		Name:         path.Base(process.GetBinary()),
		Exe:          process.GetBinary(),
		ExecID:       process.GetExecId(),
		ParentExecID: process.GetParentExecId(),
		ContainerID:  containerID(process),
		Source:       plane.SourceTetragon,
		User:         process.GetUser().GetName(),
		At:           at,
		Self:         m.self[process.GetBinary()],
	}
	if event.Exe == "" {
		event.Name = ""
	}
	if uid := process.GetUid(); uid != nil {
		value := int(uid.GetValue())
		event.UID = &value
	}
	if auid := process.GetAuid(); auid != nil && auid.GetValue() != unsetAUID {
		value := int(auid.GetValue())
		event.AUID = &value
	}
	if start := process.GetStartTime(); start != nil && start.IsValid() {
		event.StartNS = start.AsTime().UnixNano()
	}
	if parent != nil && parent.GetPid() != nil {
		event.PPID = int(parent.GetPid().GetValue())
	} else if info := m.table.get(event.ParentExecID); info != nil {
		event.PPID = info.pid
	}
	event.ResponsiblePID = event.PPID
	return event
}

// containerID is the container a process runs in: Tetragon's cgroup-derived
// id, or the pod's container id on Kubernetes.
func containerID(process *pb.Process) string {
	if id := strings.TrimSpace(process.GetDocker()); id != "" {
		return id
	}
	return strings.TrimSpace(process.GetPod().GetContainer().GetId())
}

func (m *Mapper) mapExec(exec *pb.ProcessExec, at time.Time) []plane.Event {
	process, parent := exec.GetProcess(), exec.GetParent()
	if process == nil {
		return nil
	}
	if parent != nil && parent.GetExecId() != "" && m.table.get(parent.GetExecId()) == nil {
		m.table.put(infoOf(parent, at))
	}
	info := m.table.put(infoOf(process, at))
	if info.role == roleNone {
		m.classify(info)
	}

	event := m.base(plane.KindExec, process, parent, at)
	switch info.role {
	case roleHookTool:
		// Summarized: the hook's exit carries the count (HookTools).
		return nil
	case roleVerifiedHook:
		event.Hook = plane.HookVerified
		event.Cmdline = redaction.CommandLine(info.argv, MaxCmdlineBytes)
	case roleUnexpected:
		event.Hook = plane.HookUnexpected
		event.Cmdline = commandLine(process)
	default:
		event.Cmdline = commandLine(process)
	}
	events := []plane.Event{event}
	if detail := privilegeAtExec(process.GetBinaryProperties()); detail != "" {
		privilege := event
		privilege.Kind, privilege.Detail = plane.KindPrivilege, detail
		privilege.Hook = ""
		events = append(events, privilege)
	}
	return events
}

func (m *Mapper) mapExit(exit *pb.ProcessExit, at time.Time) []plane.Event {
	process := exit.GetProcess()
	if process == nil {
		return nil
	}
	event := m.base(plane.KindExit, process, exit.GetParent(), at)
	info := m.table.get(process.GetExecId())
	if info != nil {
		info.exitedAt = at
		switch info.role {
		case roleHookTool:
			return nil
		case roleVerifiedHook:
			event.Hook, event.HookTools = plane.HookVerified, info.tools
		case roleUnexpected:
			event.Hook = plane.HookUnexpected
		}
	}
	return []plane.Event{event}
}

// commandLine is the forwarded command line of a process: its binary and
// arguments, redacted, or the program and the withheld marker for a Codex
// notify program (redaction.CommandLine).
//
// Tetragon renders the arguments with spaces, wrapping the ones that contain
// a space in double quotes; they are split on white space here, as the
// sandbox process tree splits OpenShell's command lines, so every word is
// checked by the redaction rules. redaction.CommandLine sets aside the quotes
// a word starts or ends with (Tetragon's, or the shell's inside
// `-c "... eval '...'"`) while it checks the word, so a quoted secret
// (`-c "--token=..."`) is caught and the line keeps its shape.
func commandLine(process *pb.Process) string {
	fields := strings.Fields(process.GetArguments())
	argv := make([]string, 0, len(fields)+1)
	if binary := process.GetBinary(); binary != "" {
		argv = append(argv, binary)
	}
	return redaction.CommandLine(append(argv, fields...), MaxCmdlineBytes)
}

// privilegeAtExec describes a privilege change Tetragon saw at exec: a
// setuid or setgid binary, or file capabilities raising the process's set.
// This is how the Tetragon backend reports what cn_proc's uid and gid change
// events report on the native one.
func privilegeAtExec(properties *pb.BinaryProperties) string {
	if properties == nil {
		return ""
	}
	var parts []string
	if setuid := properties.GetSetuid(); setuid != nil {
		parts = append(parts, fmt.Sprintf("uid change at exec: euid=%d", setuid.GetValue()))
	}
	if setgid := properties.GetSetgid(); setgid != nil {
		parts = append(parts, fmt.Sprintf("gid change at exec: egid=%d", setgid.GetValue()))
	}
	for _, change := range properties.GetPrivilegesChanged() {
		if change != pb.ProcessPrivilegesChanged_PRIVILEGES_CHANGED_UNSET {
			parts = append(parts, "privileges raised at exec: "+strings.ToLower(strings.TrimPrefix(change.String(), "PRIVILEGES_")))
		}
	}
	return strings.Join(parts, "; ")
}

// Hook types of a kprobe or LSM event.
const (
	HookKprobe = "kprobe"
	HookLSM    = "lsm"
)

// hookEvent is a kprobe or LSM event as the mapper reads it.
type hookEvent struct {
	hookType         string
	process, parent  *pb.Process
	policy, function string
	args             []*pb.KprobeArgument
	action           pb.KprobeAction
	tags             []string
	message          string
}

// mapHook maps a kprobe or LSM event. A policy is DefenseClaw's only when
// this helper recorded loading it (MapperConfig.Owns): its events are the
// observe, connect and controls events below. Every other policy is the
// customer's, and its events are mapped by mapCustomer.
func (m *Mapper) mapHook(hook hookEvent, at time.Time) []plane.Event {
	if hook.process == nil {
		return nil
	}
	if m.config.Owns == nil || !m.config.Owns(hook.policy) {
		return m.mapCustomer(hook, at)
	}
	family, _ := OwnPolicyFamily(hook.policy)
	process := hook.process
	event := m.base(plane.KindFileRead, process, hook.parent, at)
	event.Cmdline = commandLine(process)
	event.Policy, event.PolicyOwner = hook.policy, plane.PolicyOwnerDefenseClaw
	if info := m.table.get(process.GetExecId()); info != nil {
		switch info.role {
		case roleVerifiedHook:
			event.Hook = plane.HookVerified
			event.Cmdline = redaction.CommandLine(info.argv, MaxCmdlineBytes)
		case roleUnexpected:
			event.Hook = plane.HookUnexpected
		}
	}

	if IsEmergencyPolicy(hook.policy) {
		return m.mapEmergency(hook, event)
	}
	if remote, ok := connectPeer(hook.args); ok {
		event.Kind, event.Remote, event.Outcome = plane.KindConnect, remote, plane.OutcomeObserved
		return []plane.Event{event}
	}
	file, write := fileArgument(hook.function, hook.args)
	if file == "" {
		return nil
	}
	if nameChange(hook.function) {
		// A link or rename names two paths; the event is about the
		// protected one, and changing a name is a write.
		file, write = protectedName(hook.args, file), true
	}
	if removesOrTruncates(hook.function) {
		write = true
	}
	event.Path = file
	switch family {
	case "controls", "controls-burnin":
		event.Control = controlFor(file)
		if event.Control == ControlPersistenceWrite || event.Control == ControlSSHAuthorizedKeysWrite {
			write = true
		}
		event.Outcome = plane.OutcomeWouldBlock
		if family == "controls" && m.config.PolicyMode != nil && m.config.PolicyMode(hook.policy) == "enforce" {
			event.Outcome = plane.OutcomeBlocked
		}
	case "descendants", "descendants-burnin":
		// The opt-in controls, for the agent's descendants only.
		// A rename onto a hook file names the new file first: the event
		// is about the path an opt-in control names.
		if named, control, ok := optInPath(hook.args, file); ok {
			event.Path, event.Control = named, control.ID
			write = write || control.Access == kernel.AccessWrite
		}
		event.Outcome = plane.OutcomeWouldBlock
		if family == "descendants" && m.config.PolicyMode != nil && m.config.PolicyMode(hook.policy) == "enforce" {
			event.Outcome = plane.OutcomeBlocked
		}
	default:
		event.Outcome = plane.OutcomeObserved
	}
	if write {
		event.Kind = plane.KindFileWrite
	}
	return []plane.Event{event}
}

// mapEmergency maps an exec the Emergency Stop's policy refused. Path is the
// binary that was to run (the binprm); Control is ControlEmergencyStopExec.
// The kind stays a file kind, as for every DefenseClaw control: the program
// never ran, so it is no exec of the process. The outcome is blocked unless
// the helper's own record or listing has the policy in monitor (an
// operator's set-mode), or the event says no override happened.
func (m *Mapper) mapEmergency(hook hookEvent, event plane.Event) []plane.Event {
	binary := ""
	for _, arg := range hook.args {
		if binprm := arg.GetLinuxBinprmArg(); binprm != nil && binprm.GetPath() != "" {
			binary = binprm.GetPath()
			break
		}
	}
	if binary == "" {
		binary, _ = fileArgument(hook.function, hook.args)
	}
	event.Kind = plane.KindFileRead
	event.Path = binary
	event.Control = ControlEmergencyStopExec
	mode := ""
	if m.config.PolicyMode != nil {
		mode = m.config.PolicyMode(hook.policy)
	}
	switch {
	case mode == "monitor" || mode == "monitor_only":
		event.Outcome = plane.OutcomeWouldBlock
	case mode == "enforce" || hook.action == pb.KprobeAction_KPROBE_ACTION_OVERRIDE:
		event.Outcome = plane.OutcomeBlocked
	default:
		event.Outcome = plane.OutcomeWouldBlock
	}
	return []plane.Event{event}
}

// mapCustomer maps an event of a customer policy (customer.go): a container
// process's or one of DefenseClaw's own is counted and dropped, the rest is
// typed and bounded, folded and budgeted. Only the target, the policy's tags
// and message and the process facts are read from the event.
func (m *Mapper) mapCustomer(hook hookEvent, at time.Time) []plane.Event {
	policy := boundedText(hook.policy, MaxPolicyNameBytes)
	ledger := m.config.Customer
	action := customerAction(hook.action)
	listed := ""
	if m.config.PolicyMode != nil {
		listed = m.config.PolicyMode(hook.policy)
	}
	mode := customerMode(listed)
	outcome := customerOutcome(action, mode)
	// Every event counts, also those never forwarded: Tetragon denied or
	// killed for the policy whichever process it was.
	ledger.seen(policy, at, outcome == plane.OutcomeBlocked)
	if containerID(hook.process) != "" {
		// Never forwarded: a container's processes are not a host agent's.
		ledger.count(policy, fateContainer, 1, at)
		return nil
	}
	event := m.base(plane.KindPolicyEvent, hook.process, hook.parent, at)
	if event.Self {
		ledger.count(policy, fateSelf, 1, at)
		return nil
	}
	if info := m.table.get(hook.process.GetExecId()); info != nil {
		switch info.role {
		case roleVerifiedHook, roleHookTool:
			ledger.count(policy, fateSelf, 1, at)
			return nil
		case roleUnexpected:
			event.Hook = plane.HookUnexpected
		}
	}
	if m.config.CustomerEvents == OffEvents {
		ledger.count(policy, fateWithheld, 1, at)
		return nil
	}
	event.Cmdline = commandLine(hook.process)
	event.Policy, event.PolicyOwner = policy, plane.PolicyOwnerCustomer
	event.KernelHookType = hook.hookType
	event.KernelFunction = boundedText(hook.function, MaxKernelFunctionByte)
	event.KernelAction, event.PolicyMode, event.Outcome = action, mode, outcome
	event.Target = customerTarget(hook.args)
	event.PolicyTags = customerTags(hook.tags)
	event.PolicyMessage = boundedText(hook.message, MaxPolicyMessageBytes)
	return m.forwardCustomer(m.gate.fold(event, at), at)
}

// forwardCustomer applies the volume budget to records of customer policies
// and counts them, forwarded or capped, by the events they stand for.
func (m *Mapper) forwardCustomer(records []plane.Event, at time.Time) []plane.Event {
	out := records[:0]
	for _, record := range records {
		n := int64(max(record.Count, 1))
		if !m.gate.allow(record.Policy, at) {
			m.config.Customer.count(record.Policy, fateCapped, n, at)
			continue
		}
		m.config.Customer.count(record.Policy, fateForwarded, n, at)
		out = append(out, record)
	}
	return out
}

// connectPeer is the peer of a tcp_connect (sock) or socket_connect
// (sockaddr) argument, as host:port. Unix sockets and unparsable addresses
// are not peers.
func connectPeer(args []*pb.KprobeArgument) (string, bool) {
	for _, arg := range args {
		if sock := arg.GetSockArg(); sock != nil {
			if ip := net.ParseIP(sock.GetDaddr()); ip != nil {
				return net.JoinHostPort(ip.String(), strconv.Itoa(int(sock.GetDport()))), true
			}
		}
		if addr := arg.GetSockaddrArg(); addr != nil {
			if ip := net.ParseIP(addr.GetAddr()); ip != nil {
				return net.JoinHostPort(ip.String(), strconv.Itoa(int(addr.GetPort()))), true
			}
		}
	}
	return "", false
}

// FModeWrite is FMODE_WRITE in struct file's f_mode; the observe and
// controls policies label that argument "f_mode".
const FModeWrite = 0x2

// mayWrite is MAY_WRITE|MAY_APPEND in security_file_permission's mask.
const mayWrite = 0x2 | 0x8

// fileArgument is the file an event concerns and whether it was opened for
// writing.
func fileArgument(function string, args []*pb.KprobeArgument) (string, bool) {
	file, write := "", false
	for _, arg := range args {
		switch {
		case arg.GetFileArg() != nil && file == "":
			file = arg.GetFileArg().GetPath()
			write = write || writeFlags(arg.GetFileArg().GetFlags())
		case arg.GetPathArg() != nil && file == "":
			file = arg.GetPathArg().GetPath()
			write = write || writeFlags(arg.GetPathArg().GetFlags())
		case arg.GetLabel() == "f_mode":
			if value, ok := intArgument(arg); ok && value&FModeWrite != 0 {
				write = true
			}
		case strings.HasSuffix(function, "file_permission"):
			if value, ok := intArgument(arg); ok && value&mayWrite != 0 {
				write = true
			}
		}
	}
	return file, write
}

func intArgument(arg *pb.KprobeArgument) (int64, bool) {
	switch value := arg.GetArg().(type) {
	case *pb.KprobeArgument_UintArg:
		return int64(value.UintArg), true
	case *pb.KprobeArgument_IntArg:
		return int64(value.IntArg), true
	case *pb.KprobeArgument_LongArg:
		return value.LongArg, true
	case *pb.KprobeArgument_SizeArg:
		return int64(value.SizeArg), true
	}
	return 0, false
}

func writeFlags(flags string) bool {
	for _, flag := range []string{"O_WRONLY", "O_RDWR", "O_TRUNC", "O_APPEND", "O_CREAT"} {
		if strings.Contains(flags, flag) {
			return true
		}
	}
	return false
}

// nameChange reports whether an LSM function makes or changes a name
// (path_link, path_rename, path_symlink), whose events name more than one
// path.
func nameChange(function string) bool {
	return strings.HasSuffix(function, "path_link") || strings.HasSuffix(function, "path_rename") ||
		strings.HasSuffix(function, "path_symlink")
}

// removesOrTruncates reports whether an LSM function removes a name or
// shortens a file (path_unlink, path_truncate): both are writes.
func removesOrTruncates(function string) bool {
	return strings.HasSuffix(function, "path_unlink") || strings.HasSuffix(function, "path_truncate")
}

// optInPath is the first path of an event an opt-in control names, and that
// control; first when none does.
func optInPath(args []*pb.KprobeArgument, first string) (string, kernel.Control, bool) {
	if control, ok := kernel.OptInControlOf(first); ok {
		return first, control, true
	}
	for _, arg := range args {
		if p := arg.GetPathArg(); p != nil {
			if control, ok := kernel.OptInControlOf(p.GetPath()); ok {
				return p.GetPath(), control, true
			}
		}
	}
	return first, kernel.Control{}, false
}

// protectedName is the path of a link or rename event the authorized keys
// control names: an authorized keys file or the .ssh directory, else first.
func protectedName(args []*pb.KprobeArgument, first string) string {
	for _, arg := range args {
		if p := arg.GetPathArg(); p != nil && authorizedKeysPath(p.GetPath()) {
			return p.GetPath()
		}
	}
	return first
}

// authorizedKeysPath reports whether file is an authorized keys file or the
// .ssh directory itself.
func authorizedKeysPath(file string) bool {
	switch path.Base(file) {
	case "authorized_keys", "authorized_keys2":
		return path.Base(path.Dir(file)) == ".ssh"
	case ".ssh":
		return true
	}
	return false
}

// controlFor names the control a controls-policy path belongs to: the SSH
// private key names, the authorized keys files (and .ssh), or the
// persistence paths.
func controlFor(file string) string {
	switch path.Base(file) {
	case "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa":
		if path.Base(path.Dir(file)) == ".ssh" {
			return ControlSSHPrivateKeyRead
		}
	}
	if authorizedKeysPath(file) {
		return ControlSSHAuthorizedKeysWrite
	}
	return ControlPersistenceWrite
}
