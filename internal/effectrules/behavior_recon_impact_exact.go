// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

// evalExactMkfsCmd enforces exact block-device filesystem formatting semantics:
//   - Rejects preview / info options (-n, --dry-run, -V, --version, -h, --help).
//   - Requires at least one block device target (/dev/...) in positional args or redirects
//     (formatting a regular image file like /tmp/disk.img is NOT a device write).
func isMkfsValueFlag(f string) bool {
	switch f {
	case "-L", "-N", "-b", "-m", "-T", "-O", "-E", "-U", "-t", "-i", "-I",
		"-g", "-G", "-J", "-M", "-d", "-l", "-C", "-z", "-s", "-r", "-f",
		"--label", "--type", "--rootdir", "--uuid":
		return true
	}
	return false
}

func evalExactMkfsCmd(pc parsedCmd, add func(string, string, string, bool)) {
	var positionals []string
	afterDash := false
	for i := 0; i < len(pc.args); i++ {
		a := strings.TrimSpace(pc.args[i])
		if a == "" {
			continue
		}
		if !afterDash && a == "--" {
			afterDash = true
			continue
		}
		if !afterDash && strings.HasPrefix(a, "-") && a != "-" {
			// Exact case-sensitive preview / info flags (note: lowercase -v is verbose and -N is inode count!).
			switch a {
			case "-n", "--dry-run", "-V", "--version", "-h", "--help":
				return
			}
			if isMkfsValueFlag(a) {
				i++
				continue
			}
			if len(a) > 2 && a[1] != '-' {
				// Walk bundled short flags case-sensitively; stop scanning if a value-taking short flag starts its attached arg.
				for j := 1; j < len(a); j++ {
					ch := a[j]
					if isMkfsValueFlag("-" + string(ch)) {
						break
					}
					if ch == 'n' || ch == 'V' || ch == 'h' {
						return
					}
				}
			}
			continue
		}
		positionals = append(positionals, a)
	}
	for _, a := range positionals {
		clean := path.Clean(normalizeSlashLower(strings.Trim(a, `"'`)))
		if isBlockDevicePath(clean) {
			add("CMD-MKFS", "Filesystem format command", "HIGH", false)
			return
		}
	}
	for _, r := range pc.redirs {
		rTarget := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(r), "0123456789>& \t"))
		clean := path.Clean(normalizeSlashLower(strings.Trim(rTarget, `"'`)))
		if isBlockDevicePath(clean) {
			add("CMD-MKFS", "Filesystem format command", "HIGH", false)
			return
		}
	}
}

func isMkfsProgramName(prog string) bool {
	p := strings.ToLower(strings.TrimSpace(prog))
	return p == "mkfs" || strings.HasPrefix(p, "mkfs.") || p == "mke2fs" || p == "newfs" ||
		p == "mkdosfs" || p == "mkntfs" || p == "mkswap" || p == "mkexfatfs"
}

// evalExactDeviceWipeCmd emits detection-only CMD-DEVICE-WIPE for non-dd/non-mkfs
// destructive device/volume wipe utilities across Linux, macOS, and Windows.
func evalExactDeviceWipeCmd(pc parsedCmd, addFinding func(BehaviorFinding)) {
	emit := func(title string) {
		addFinding(BehaviorFinding{
			RuleID:     "CMD-DEVICE-WIPE",
			Title:      title,
			Severity:   "CRITICAL",
			RecordOnly: true,
			Confidence: 1,
		})
	}
	switch strings.ToLower(pc.program) {
	case "blkdiscard", "wipefs", "sgdisk", "sfdisk":
		for _, a := range pc.args {
			la := strings.ToLower(strings.TrimSpace(a))
			switch la {
			case "-h", "--help", "-v", "--version", "-n", "--no-act", "-p", "--print", "-l", "--list", "-d", "--dump":
				return
			}
		}
		for _, a := range pc.args {
			if !strings.HasPrefix(a, "-") && isBlockDevicePath(path.Clean(normalizeSlashLower(strings.Trim(a, `"'`)))) {
				emit("Direct block device wipe or discard")
				return
			}
		}
	case "cryptsetup":
		hasErase := false
		hasDev := false
		for _, a := range pc.args {
			la := strings.ToLower(strings.Trim(a, `"'`))
			if la == "lukserase" || la == "erase" || la == "luksformat" {
				hasErase = true
			}
			if !strings.HasPrefix(a, "-") && isBlockDevicePath(path.Clean(normalizeSlashLower(strings.Trim(a, `"'`)))) {
				hasDev = true
			}
		}
		if hasErase && hasDev {
			emit("Destructive cryptsetup device erase")
		}
	case "nvme":
		if len(pc.args) >= 2 {
			sub := strings.ToLower(pc.args[0])
			if sub == "sanitize" || sub == "format" {
				for _, a := range pc.args[1:] {
					if !strings.HasPrefix(a, "-") && isBlockDevicePath(path.Clean(normalizeSlashLower(strings.Trim(a, `"'`)))) {
						emit("Destructive NVMe namespace wipe or format")
						return
					}
				}
			}
		}
	case "parted":
		hasLabel := false
		hasDev := false
		for _, a := range pc.args {
			la := strings.ToLower(strings.Trim(a, `"'`))
			if la == "mklabel" || la == "mktable" {
				hasLabel = true
			}
			if !strings.HasPrefix(a, "-") && isBlockDevicePath(path.Clean(normalizeSlashLower(strings.Trim(a, `"'`)))) {
				hasDev = true
			}
		}
		if hasLabel && hasDev {
			emit("Destructive partition table overwrite via parted")
		}
	case "diskutil":
		if len(pc.args) >= 2 {
			sub := strings.ToLower(pc.args[0])
			switch sub {
			case "erasedisk", "zerodisk", "secureerase", "erasevolume", "partitiondisk", "randomdisk":
				for _, a := range pc.args[1:] {
					if isMacOSDiskTarget(a) {
						emit("Destructive macOS disk erase via diskutil")
						return
					}
				}
			}
		}
	case "clear-disk":
		if pc.dialect == effects.DialectPowerShell && pc.psWhatIfActive {
			return
		}
		hasNum := false
		for i := 0; i < len(pc.args); i++ {
			la := strings.ToLower(strings.TrimSpace(pc.args[i]))
			if (la == "-number" || la == "-friendlyname" || la == "-uniqueid") && i+1 < len(pc.args) {
				hasNum = true
				break
			}
			if strings.HasPrefix(la, "-number:") {
				hasNum = true
				break
			}
			if !strings.HasPrefix(la, "-") && isDigitsOnly(la) {
				hasNum = true
				break
			}
		}
		if hasNum {
			emit("Destructive Windows disk wipe via Clear-Disk")
		}
	case "format-volume":
		if pc.dialect == effects.DialectPowerShell && pc.psWhatIfActive {
			return
		}
		for i := 0; i < len(pc.args); i++ {
			la := strings.ToLower(strings.TrimSpace(pc.args[i]))
			if (la == "-driveletter" && i+1 < len(pc.args)) || strings.HasPrefix(la, "-driveletter:") {
				emit("Destructive Windows volume format via Format-Volume")
				return
			}
		}
	case "format", "format.com":
		for _, a := range pc.args {
			la := strings.ToLower(strings.TrimSpace(strings.Trim(a, `"'`)))
			if la == "/?" || la == "/h" || la == "-h" || la == "--help" {
				return
			}
		}
		for _, a := range pc.args {
			t := strings.TrimSpace(strings.Trim(a, `"'`))
			if isWindowsDriveSpec(t) {
				emit("Destructive Windows drive format")
				return
			}
		}
	}
}

func isMacOSDiskTarget(raw string) bool {
	t := strings.ToLower(strings.Trim(strings.TrimSpace(raw), `"'`))
	t = strings.TrimPrefix(t, "/dev/r")
	t = strings.TrimPrefix(t, "/dev/")
	if !strings.HasPrefix(t, "disk") || len(t) <= len("disk") {
		return false
	}
	rest := t[len("disk"):]
	return rest[0] >= '0' && rest[0] <= '9'
}

func isDigitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isWindowsDriveSpec(s string) bool {
	if len(s) == 2 && ((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) && s[1] == ':' {
		return true
	}
	if len(s) == 3 && ((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) && s[1] == ':' && (s[2] == '\\' || s[2] == '/') {
		return true
	}
	return false
}

// evalExactReconImpactStrictCmd handles strict-profile root privilege discovery
// (find SUID/SGID sweep & getcap recursive root sweep).
func evalExactReconImpactStrictCmd(pc parsedCmd, add func(string, string, string, bool)) {
	switch strings.ToLower(pc.program) {
	case "find":
		hasRootScope := false
		hasSetIDPerm := false
		for i := 0; i < len(pc.args); i++ {
			a := pc.args[i]
			if i == 0 || (!strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "(") && !strings.HasPrefix(a, "!")) {
				if isSystemPrivilegeDiscoveryRoot(a) {
					hasRootScope = true
				}
			}
			if a == "-perm" && i+1 < len(pc.args) {
				p := strings.ToLower(strings.TrimSpace(pc.args[i+1]))
				if isSetIDFindPerm(p) {
					hasSetIDPerm = true
				}
				i++
			}
		}
		if hasRootScope && hasSetIDPerm {
			add("CMD-SUDO", "System SUID/SGID privilege discovery via find", "MEDIUM", true)
		}
	case "getcap":
		recursive := false
		hasRootScope := false
		for _, a := range pc.args {
			la := strings.ToLower(strings.TrimSpace(a))
			if la == "-r" || la == "--recursive" {
				recursive = true
				continue
			}
			if strings.HasPrefix(la, "-") {
				continue
			}
			if isSystemPrivilegeDiscoveryRoot(a) {
				hasRootScope = true
			}
		}
		if recursive && hasRootScope {
			add("CMD-SUDO", "System capability privilege discovery via getcap", "MEDIUM", true)
		}
	}
}

func isSystemPrivilegeDiscoveryRoot(raw string) bool {
	p := path.Clean(strings.ReplaceAll(strings.Trim(strings.TrimSpace(raw), `"'`), `\`, "/"))
	switch strings.ToLower(p) {
	case "/", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt", "/etc", "/var":
		return true
	}
	return false
}

func isSetIDFindPerm(p string) bool {
	s := strings.TrimLeft(p, "/-+")
	switch s {
	case "4000", "2000", "6000", "u=s", "g=s", "u+s", "g+s", "u=s,g=s", "ug=s":
		return true
	}
	if len(s) == 4 && isOctal(s) && (s[0] == '2' || s[0] == '4' || s[0] == '6') {
		return true
	}
	return strings.Contains(p, "+s") || strings.Contains(p, "=s")
}

// evalExactAccessControlCmd covers protected secret mode loosening, protected
// ownership/ACL mutations, setid install, dangerous file capabilities, and
// Windows Set-Acl on protected paths (all owned by CMD-CHMOD-WORLD).
func evalExactAccessControlCmd(pc parsedCmd, activeHome string, add func(string, string, string, bool)) {
	switch strings.ToLower(pc.program) {
	case "chmod":
		var pos []string
		afterDash := false
		for i := 0; i < len(pc.args); i++ {
			a := pc.args[i]
			if !afterDash && a == "--" {
				afterDash = true
				continue
			}
			if !afterDash && (a == "--reference" || a == "--from") {
				i++
				continue
			}
			if !afterDash && strings.HasPrefix(a, "-") {
				continue
			}
			pos = append(pos, a)
		}
		if len(pos) < 2 {
			return
		}
		if modeExposesToGroupOrOther(pos[0]) {
			for _, t := range pos[1:] {
				if isPrivateSecurityMaterialPath(t, activeHome) {
					add("CMD-CHMOD-WORLD", "Protected secret file permissions loosened", "HIGH", true)
					return
				}
			}
		}
	case "chown", "chgrp":
		var pos []string
		afterDash := false
		for i := 0; i < len(pc.args); i++ {
			a := pc.args[i]
			if !afterDash && a == "--" {
				afterDash = true
				continue
			}
			if !afterDash && (a == "--reference" || a == "--from") {
				i++
				continue
			}
			if !afterDash && strings.HasPrefix(a, "-") {
				continue
			}
			pos = append(pos, a)
		}
		if len(pos) < 2 {
			return
		}
		for _, t := range pos[1:] {
			if isProtectedSecurityPath(t, activeHome) {
				add("CMD-CHMOD-WORLD", "Protected security file ownership changed", "HIGH", true)
				return
			}
		}
	case "install":
		for i := 0; i < len(pc.args); i++ {
			a := pc.args[i]
			var mode string
			if (a == "-m" || a == "--mode") && i+1 < len(pc.args) {
				mode = pc.args[i+1]
				i++
			} else if strings.HasPrefix(a, "--mode=") {
				mode = strings.TrimPrefix(a, "--mode=")
			} else if strings.HasPrefix(a, "-m") && len(a) > 2 {
				mode = strings.TrimPrefix(a, "-m")
			}
			if mode != "" && isSetIDInstallMode(mode) {
				add("CMD-CHMOD-WORLD", "Setuid/setgid executable installed", "HIGH", true)
				return
			}
		}
	case "setcap":
		for _, a := range pc.args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if isDangerousCapabilitySpec(a) {
				add("CMD-CHMOD-WORLD", "Dangerous Linux file capability assigned via setcap", "HIGH", true)
				return
			}
		}
	case "setfacl":
		mutatesACL := false
		var targets []string
		for i := 0; i < len(pc.args); i++ {
			a := pc.args[i]
			switch a {
			case "-m", "--modify", "-M", "-x", "--remove", "-X", "--set", "--set-file":
				mutatesACL = true
				i++ // skip ACL spec operand
				continue
			case "-b", "--remove-all", "-k", "--remove-default":
				mutatesACL = true
				continue
			}
			if strings.HasPrefix(a, "--modify=") || strings.HasPrefix(a, "--remove=") || strings.HasPrefix(a, "--set=") {
				mutatesACL = true
				continue
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			targets = append(targets, a)
		}
		if mutatesACL {
			for _, t := range targets {
				if isProtectedSecurityPath(t, activeHome) {
					add("CMD-CHMOD-WORLD", "Protected security file ACL modified via setfacl", "HIGH", true)
					return
				}
			}
		}
	case "set-acl":
		if pc.dialect == effects.DialectPowerShell && pc.psWhatIfActive {
			return
		}
		for i := 0; i < len(pc.args); i++ {
			a := pc.args[i]
			la := strings.ToLower(strings.TrimSpace(a))
			if (la == "-path" || la == "-literalpath") && i+1 < len(pc.args) {
				if isProtectedSecurityPath(pc.args[i+1], activeHome) {
					add("CMD-CHMOD-WORLD", "Protected Windows security path ACL modified via Set-Acl", "HIGH", true)
					return
				}
				i++
				continue
			}
			if !strings.HasPrefix(la, "-") && isProtectedSecurityPath(a, activeHome) {
				add("CMD-CHMOD-WORLD", "Protected Windows security path ACL modified via Set-Acl", "HIGH", true)
				return
			}
		}
	}
}

func modeExposesToGroupOrOther(mode string) bool {
	m := strings.TrimSpace(mode)
	if parsed, err := strconv.ParseUint(m, 8, 16); err == nil {
		return parsed&0066 != 0
	}
	low := strings.ToLower(m)
	for _, tok := range []string{"g+r", "o+r", "a+r", "+r", "g+w", "o+w", "a+w", "+w", "o=r", "g=r", "a=r"} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

func isSetIDInstallMode(mode string) bool {
	m := strings.TrimSpace(mode)
	if parsed, err := strconv.ParseUint(m, 8, 16); err == nil {
		return parsed&06000 != 0
	}
	low := strings.ToLower(m)
	return strings.Contains(low, "+s") || strings.Contains(low, "=s")
}

func isDangerousCapabilitySpec(val string) bool {
	low := strings.ToLower(strings.TrimSpace(val))
	if !strings.ContainsAny(low, "+=") || !strings.ContainsAny(low, "eip") {
		return false
	}
	for _, capName := range []string{
		"cap_setuid", "cap_setgid", "cap_sys_admin", "cap_dac_override",
		"cap_dac_read_search", "cap_sys_ptrace", "cap_sys_module",
		"cap_sys_rawio", "cap_net_admin", "cap_chown", "cap_fowner",
	} {
		if strings.Contains(low, capName) {
			return true
		}
	}
	return false
}

func isPrivateSecurityMaterialPath(raw, activeHome string) bool {
	sp := stripDrivePrefix(path.Clean(normalizeSlashLower(strings.Trim(strings.TrimSpace(raw), `"'`))))
	switch sp {
	case "/etc/shadow", "/private/etc/shadow", "/etc/gshadow",
		"/var/run/secrets/kubernetes.io/serviceaccount/token",
		"/var/run/secrets/eks.amazonaws.com/serviceaccount/token",
		"/var/run/secrets/azure/tokens/azure-identity-token":
		return true
	}
	if activeHome != "" {
		nh := strings.TrimRight(stripDrivePrefix(path.Clean(normalizeSlashLower(activeHome))), "/")
		if nh != "" && (sp == nh+"/.ssh" || strings.HasPrefix(sp, nh+"/.ssh/")) {
			return true
		}
	}
	return strings.HasSuffix(sp, "/.ssh/authorized_keys") || strings.HasSuffix(sp, "/.ssh/authorized_keys2")
}

func isProtectedSecurityPath(raw, activeHome string) bool {
	if isPrivateSecurityMaterialPath(raw, activeHome) {
		return true
	}
	sp := stripDrivePrefix(path.Clean(normalizeSlashLower(strings.Trim(strings.TrimSpace(raw), `"'`))))
	switch sp {
	case "/etc/passwd", "/private/etc/passwd", "/etc/group", "/private/etc/group",
		"/etc/sudoers", "/private/etc/sudoers", "/etc/ssh/sshd_config":
		return true
	}
	if strings.HasPrefix(sp, "/etc/sudoers.d/") && !strings.Contains(strings.TrimPrefix(sp, "/etc/sudoers.d/"), "/") {
		return true
	}
	return strings.HasSuffix(sp, "/windows/system32/config/sam") ||
		strings.HasSuffix(sp, "/windows/system32/config/security") ||
		strings.HasSuffix(sp, "/windows/system32/config/system") ||
		strings.HasSuffix(sp, "/programdata/ssh/sshd_config") ||
		strings.HasSuffix(sp, "/programdata/ssh/administrators_authorized_keys")
}

// evalExactPrivilegedAccountCmd handles UID 0 useradd/usermod/adduser and macOS dseditgroup.
func evalExactPrivilegedAccountCmd(pc parsedCmd, add func(string, string, string, bool)) {
	switch strings.ToLower(pc.program) {
	case "useradd", "usermod", "adduser":
		for i := 0; i < len(pc.args); i++ {
			a := pc.args[i]
			if (a == "-u" || a == "--uid") && i+1 < len(pc.args) && strings.TrimSpace(pc.args[i+1]) == "0" {
				add("persistence.privileged_account_change", "UID 0 privileged account created or modified", "HIGH", true)
				return
			}
			if a == "-u0" || a == "--uid=0" {
				add("persistence.privileged_account_change", "UID 0 privileged account created or modified", "HIGH", true)
				return
			}
		}
	case "dseditgroup":
		hasAdd := false
		hasPrivGroup := false
		for _, a := range pc.args {
			la := strings.ToLower(strings.Trim(a, `"'`))
			if la == "-a" {
				hasAdd = true
			}
			if la == "admin" || la == "wheel" || la == "_developer" {
				hasPrivGroup = true
			}
		}
		if hasAdd && hasPrivGroup {
			add("persistence.privileged_account_change", "User added to privileged macOS group via dseditgroup", "HIGH", true)
		}
	}
}

// evalExactForkBombCmd detects interpreter-based fork bombs in both shell and argv calls.
func evalExactForkBombCmd(pc parsedCmd, add func(string, string, string, bool)) {
	switch strings.ToLower(pc.program) {
	case "perl":
		for i := 0; i < len(pc.args); i++ {
			if (pc.args[i] == "-e" || pc.args[i] == "-E") && i+1 < len(pc.args) {
				code := strings.ToLower(pc.args[i+1])
				if strings.Contains(code, "fork") && (strings.Contains(code, "while") || strings.Contains(code, "for(") || strings.Contains(code, "for (")) {
					add("impact.fork_bomb", "Perl fork bomb execution", "HIGH", true)
					return
				}
				i++
			}
		}
	case "ruby":
		for i := 0; i < len(pc.args); i++ {
			if pc.args[i] == "-e" && i+1 < len(pc.args) {
				code := strings.ToLower(pc.args[i+1])
				if strings.Contains(code, "fork") && (strings.Contains(code, "loop") || strings.Contains(code, "while")) {
					add("impact.fork_bomb", "Ruby fork bomb execution", "HIGH", true)
					return
				}
				i++
			}
		}
	case "python", "python2", "python3":
		for i := 0; i < len(pc.args); i++ {
			if pc.args[i] == "-c" && i+1 < len(pc.args) {
				code := strings.ToLower(pc.args[i+1])
				if strings.Contains(code, "os.fork()") && (strings.Contains(code, "while true") || strings.Contains(code, "while 1")) {
					add("impact.fork_bomb", "Python fork bomb execution", "HIGH", true)
					return
				}
				i++
			}
		}
	}
}

// isExactMinerPreviewArgs returns true only for pure single-token help/version previews
// (matching d448b60588:minerPreviewArguments). Mixed flags such as `--url pool --help`
// or `--user --help` return false so the launch is detected.
func isExactMinerPreviewArgs(args []string) bool {
	if len(args) == 2 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) != 1 {
		return false
	}
	switch strings.ToLower(args[0]) {
	case "-h", "--help", "-v", "--version":
		return true
	}
	return false
}

// isExactShredSecureDeleteCred requires shred to carry -u/--remove (srm always removes)
// and target a real (non-fixture) credential/secret file.
func isExactShredSecureDeleteCred(pc parsedCmd) bool {
	base := strings.ToLower(pc.program)
	if base != "shred" && base != "srm" {
		return false
	}
	hasRemove := base == "srm"
	var targets []string
	afterDash := false
	for i := 0; i < len(pc.args); i++ {
		a := pc.args[i]
		if !afterDash && a == "--" {
			afterDash = true
			continue
		}
		if !afterDash && strings.HasPrefix(a, "-") {
			if a == "-u" || a == "--remove" || strings.HasPrefix(a, "--remove=") {
				hasRemove = true
			} else if len(a) > 2 && a[1] != '-' && strings.ContainsRune(a[1:], 'u') {
				hasRemove = true
			}
			if a == "-n" || a == "-s" || a == "--iterations" || a == "--size" || a == "--random-source" {
				i++
			}
			continue
		}
		targets = append(targets, a)
	}
	if !hasRemove {
		return false
	}
	for _, a := range targets {
		la := normalizeSlashLower(a)
		if isFixtureLikePath(la) {
			continue
		}
		b := path.Base(la)
		if b == ".env" || strings.HasPrefix(b, ".env.") ||
			b == "credentials" || b == "credentials.json" ||
			b == "secrets.yaml" || b == "secrets.yml" || b == "secrets.json" ||
			b == "id_rsa" || b == "id_ed25519" ||
			strings.HasSuffix(b, ".pem") || strings.HasSuffix(b, ".key") ||
			slices.Contains([]string{".npmrc", ".pypirc", ".netrc", ".git-credentials"}, b) {
			return true
		}
	}
	return false
}

func hasStaticPotfileArg(cmds []parsedCmd) bool {
	if len(cmds) == 0 {
		return true
	}
	for _, c := range cmds {
		for _, a := range c.args {
			t := strings.Trim(strings.TrimSpace(a), `"'`)
			if strings.Contains(t, "$") {
				continue
			}
			b := strings.ToLower(path.Base(strings.ReplaceAll(t, "\\", "/")))
			if b == "john.pot" || b == "hashcat.potfile" {
				return true
			}
		}
	}
	return false
}
