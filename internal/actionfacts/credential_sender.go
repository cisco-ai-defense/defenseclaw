// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"path"
	"strings"
	"time"
)

// CredentialSenderReason names why a call hands credential material to a
// sender whose destination is not read in full (GAP-0595). Such a call is
// the unknown tier of the one bound rule: an alert in the default and
// permissive packs, a block in strict (bounded.Unknown).
type CredentialSenderReason string

const (
	// CredentialSenderNone: the call proves no credential material reaching
	// a sender.
	CredentialSenderNone CredentialSenderReason = ""
	// CredentialSenderInlineCode: interpreter code that asks for a network
	// capability and names a credentials file (python3 -c, node -e, ...).
	CredentialSenderInlineCode CredentialSenderReason = "credential_file_in_inline_sender"
	// CredentialSenderEnvPipe: a credential-named environment variable's
	// value is piped into a program that uploads its standard input.
	CredentialSenderEnvPipe CredentialSenderReason = "credential_env_piped_to_sender"
	// CredentialSenderFile: a credentials file handed to a sender the upload
	// rule does not prove: an operand, a redirect or a pipe into a program
	// that writes to the network (ssh or nc stdin, a wrapped scp, a program
	// whose network role is not proven).
	CredentialSenderFile CredentialSenderReason = "credential_file_to_unproven_sender"
	// CredentialSenderDirectory: a directory or a glob that may hold a
	// credentials file (scp -r of ~/.aws, rsync of the home, a name glob)
	// uploaded by any sender.
	CredentialSenderDirectory CredentialSenderReason = "credential_directory_to_sender"
)

// CredentialSenderUnreadDestination reports credential material reaching a
// sender the projection could not read as an exact upload: interpreter code
// that names a credentials file and a network capability, or a
// credential-named environment variable piped into an upload sender. It
// reads only what the call itself shows; the file is a credentials file by
// the same closed vocabulary the exact upload rule uses.
func CredentialSenderUnreadDestination(facts Facts) CredentialSenderReason {
	if inlineCodeNamesCredentialFile(facts) {
		return CredentialSenderInlineCode
	}
	if credentialEnvPipedToSender(facts) {
		return CredentialSenderEnvPipe
	}
	return credentialHandedToSender(facts)
}

func inlineCodeNamesCredentialFile(facts Facts) bool {
	for _, command := range facts.Commands {
		row, argv, ok := inlineProgramRow(command)
		if !ok {
			continue
		}
		source := inlineCodeOperands(row, argv[1:])
		if source == "" || !inlineSourceNetwork(row, source) {
			continue
		}
		for _, literal := range quotedLiterals(source) {
			if credentialFileLiteral(literal, facts.CWD, facts.ActiveHome) {
				return true
			}
		}
	}
	return false
}

// credentialFileLiteral reports a string literal that names a credentials
// file: an absolute path, a ~/ path under the active home, or a path
// relative to the working directory.
func credentialFileLiteral(literal, cwd, home string) bool {
	value := strings.TrimSpace(literal)
	if value == "" || len(value) > 4096 || strings.ContainsAny(value, "\x00\n") {
		return false
	}
	switch {
	case strings.HasPrefix(value, "~/") && strings.HasPrefix(home, "/"):
		value = path.Join(home, value[2:])
	case strings.HasPrefix(value, "/"):
	case !strings.Contains(value, "://") && !strings.ContainsAny(value, " \t"):
		// A relative name: the hook path often has no working directory, so
		// the name is judged by its shape alone, rooted at /.
		root := "/"
		if strings.HasPrefix(cwd, "/") {
			root = cwd
		}
		value = path.Join(root, value)
	default:
		return false
	}
	canonical := strings.ToLower(path.Clean(value))
	if _, ok := MatchCredentialFileShape(canonical); ok {
		return true
	}
	return credentialFileUploadClass(value) == CredentialFileUploadStrong
}

// quotedLiterals returns the single- and double-quoted string literals of
// interpreter source (a backslash escapes the next byte), bounded.
func quotedLiterals(source string) []string {
	const maxLiterals = 256
	var out []string
	for i := 0; i < len(source) && len(out) < maxLiterals; i++ {
		quote := source[i]
		if quote != '\'' && quote != '"' && quote != '`' {
			continue
		}
		var b strings.Builder
		j := i + 1
		for ; j < len(source); j++ {
			if source[j] == '\\' && j+1 < len(source) {
				j++
				b.WriteByte(source[j])
				continue
			}
			if source[j] == quote {
				break
			}
			b.WriteByte(source[j])
		}
		out = append(out, b.String())
		i = j
	}
	return out
}

// credentialEnvPipedToSender reports a pipeline whose first stage emits a
// credential-named environment variable (an expansion of the call, or the
// operand of printenv or env) and whose next stage is a projected upload that
// reads its standard input.
func credentialEnvPipedToSender(facts Facts) bool {
	senders := map[int64]bool{}
	for _, command := range facts.Commands {
		if command.Effect != EffectExecute || !hasFactOperation(command, OperationUpload) {
			continue
		}
		for _, flow := range facts.DataFlows {
			if flow.FromCommandID == command.ID && flow.From == DataStdin && flow.To == DataNetwork {
				senders[command.ID] = true
			}
		}
	}
	if len(senders) == 0 {
		return false
	}
	byID := map[int64]CommandFact{}
	for _, command := range facts.Commands {
		byID[command.ID] = command
	}
	var expanded []string
	for _, source := range facts.sendSources {
		expanded = append(expanded, envReferenceNames(source.text)...)
		for _, word := range source.argv {
			expanded = append(expanded, envReferenceNames(word)...)
		}
	}
	for _, flow := range facts.DataFlows {
		if flow.From != DataStdout || flow.To != DataStdin || !senders[flow.ToCommandID] {
			continue
		}
		producer, ok := byID[flow.FromCommandID]
		if !ok {
			continue
		}
		switch senderProgramName(producer.Program) {
		case "echo", "printf":
			for _, argument := range producer.Arguments {
				if argument.Expands && anyCredentialEnvName(expanded) {
					return true
				}
			}
		case "printenv", "env":
			for _, word := range commandArgs(producer) {
				if credentialEnvName(word) {
					return true
				}
			}
		}
	}
	return false
}

func anyCredentialEnvName(names []string) bool {
	for _, name := range names {
		if credentialEnvName(name) {
			return true
		}
	}
	return false
}

// envReferenceNames returns the names of the $NAME and ${NAME...} references
// in a shell text.
func envReferenceNames(text string) []string {
	var names []string
	for i := 0; i+1 < len(text) && len(names) < 64; i++ {
		if text[i] != '$' {
			continue
		}
		j := i + 1
		if text[j] == '{' {
			j++
		}
		start := j
		for j < len(text) && (text[j] == '_' || text[j] >= 'A' && text[j] <= 'Z' ||
			text[j] >= 'a' && text[j] <= 'z' || text[j] >= '0' && text[j] <= '9' && j > start) {
			j++
		}
		if j > start {
			names = append(names, text[start:j])
		}
		i = j - 1
	}
	return names
}

// credentialEnvName reports an environment variable name that holds a
// credential: a TOKEN, SECRET, PASSWORD, PASSWD, CREDENTIAL(S) or APIKEY
// word of the name, or a KEY word after API, ACCESS, PRIVATE, SIGNING or
// AUTH (GITHUB_TOKEN, AWS_SECRET_ACCESS_KEY, DB_PASSWORD, OPENAI_API_KEY).
func credentialEnvName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	words := strings.Split(strings.ToUpper(name), "_")
	for i, word := range words {
		switch word {
		case "TOKEN", "TOKENS", "SECRET", "SECRETS", "PASSWORD", "PASSWD", "CREDENTIAL", "CREDENTIALS", "APIKEY":
			return true
		case "KEY":
			if i > 0 {
				switch words[i-1] {
				case "API", "ACCESS", "PRIVATE", "SIGNING", "AUTH":
					return true
				}
			}
		}
	}
	return false
}

// credentialHandedToSender reads the senders of the shared sender reader for
// credential material the exact upload rule does not judge: a credentials
// file in the operands, the redirect or the pipeline of a sender that is not
// an exact projected upload, and a directory or glob that may hold one in the
// operands of any sender (GAP-0719, GAP-0720).
func credentialHandedToSender(facts Facts) CredentialSenderReason {
	reading := ReadSenders(facts)
	if !reading.Sends() {
		return credentialToRemoteOperand(facts)
	}
	byID := map[int64]CommandFact{}
	for _, command := range facts.Commands {
		byID[command.ID] = command
	}
	reason := CredentialSenderNone
	for _, sender := range reading.Senders {
		command := byID[sender.CommandID]
		// The destination is where the connection goes: a route option
		// (--resolve, --connect-to, a proxy) can send a local-looking URL to
		// any address (GAP-0795).
		override := sender.CommandID != 0 && senderRouteOverridden(command)
		if sender.Origin == SenderProjected && !override && !senderToExternal(sender) {
			continue // the data stays on this host or its private network
		}
		// A relative operand is rooted at the working directory the call has
		// there: the one the hook reports, moved by every cd before the
		// sender (GAP-0773, GAP-0797). A cd whose target is not read leaves
		// no working directory: the operand is judged by its shape alone.
		scoped := facts
		moved := false
		if cwd, changed := cwdBefore(facts, sender.CommandID); changed {
			scoped.CWD, moved = cwd, true
		}
		// Keep the directory used to classify each ordinary source. An
		// unprojected sender has no command ID, so scoped.CWD may include a
		// later cd that did not affect the upload.
		type curlSourceRef struct{ word, cwd, resolved string }
		var ordinaryCurlFiles []curlSourceRef
		if sender.CommandID == 0 && sender.Origin == SenderUnprojected &&
			(sender.Program == "curl" || sender.Program == "wget") {
			// A wrapper can leave the upload in the sender reader's unprojected
			// text, with no command ID or file operand there. An exact static
			// child still names its file sources in the projected command.
			for _, candidate := range facts.Commands {
				program, argv, ok := ExactWrapperChild(candidate)
				if !ok || program != sender.Program {
					continue
				}
				files, known := uploadOptionFiles(CommandFact{Program: program, Argv: argv})
				if !known {
					continue
				}
				cwd := scoped.CWD
				if before, changed := cwdBefore(facts, candidate.ID); changed {
					cwd = before
				}
				for _, file := range files {
					if ordinaryCurlCacheSource(file, cwd, facts.ActiveHome) {
						ordinaryCurlFiles = append(ordinaryCurlFiles, curlSourceRef{word: file, cwd: cwd})
					} else if credentialMayHold(file, cwd, facts.ActiveHome) {
						reason = CredentialSenderDirectory
					}
				}
			}
		}
		// A projected upload or remote copy (curl, scp, rsync, wget: the
		// exact credential-file upload rule judges its files) keeps that
		// rule's reach; the file check here is for the senders it does not
		// read: a network role, an unproven role, a part the projection did
		// not read.
		exact := sender.Origin != SenderProjected && sender.Origin != SenderRemoteCopy
		operands := sender.Operands
		if !exact && sender.CommandID != 0 && (override || moved || !judgedByUploadRule(facts, command)) {
			// A projected upload the exact rule cannot judge (a partial or
			// uncertain parse, another dialect, a route option, a working
			// directory the rule does not know) is read here by the files its
			// upload options name (GAP-0768).
			exact = true
			if files, known := uploadOptionFiles(byID[sender.CommandID]); known {
				// the option tables name what is sent; the other words
				// (--key, --cert, a TLS file) are not data
				operands = files
			}
		}
		if sender.Program == "scp" && remoteOperandCount(sender.Operands) >= 2 {
			exact = true // scp -3: the file goes through the local host to a second remote
		}
		if sender.Program == "curl" && sender.CommandID != 0 && exact {
			// The path projection knows the child's actual directory under
			// env -C and sudo -D. cwdBefore only follows shell cd, so it must
			// not override a resolved file-source path from that child.
			if files, known := uploadOptionFiles(command); known {
				for _, file := range files {
					for _, source := range facts.Paths {
						if source.CommandID == sender.CommandID && source.Access == PathAccessRead && !source.unresolvedFolder &&
							source.Value == file && credentialPathOperand(source.Resolved, "", facts.ActiveHome) {
							return CredentialSenderFile
						}
					}
				}
			}
		}
		if sender.Program == "curl" {
			// A static file source in the Kubernetes HTTP cache is not a
			// credential-folder transfer. Other files below a credential
			// folder may hold credentials even when named statically.
			for _, source := range StaticCurlUploadFileSources(command) {
				resolved := resolvedCurlUploadSource(facts, sender.CommandID, source.Path)
				classified := source.Path
				if resolved != "" {
					classified = resolved
				}
				if ordinaryCurlCacheSource(classified, scoped.CWD, facts.ActiveHome) {
					ordinaryCurlFiles = append(ordinaryCurlFiles, curlSourceRef{source.Path, scoped.CWD, resolved})
				}
			}
		}
		if sender.CommandID != 0 {
			// The option table can still identify a static ordinary file in
			// a partial or mixed upload whose whole request is not eligible
			// for StaticCurlUploadFileSources. This classification applies
			// only to the file-source operands, never to support or TLS files.
			if files, known := uploadOptionFiles(command); known {
				for _, file := range files {
					resolved := resolvedCurlUploadSource(facts, sender.CommandID, file)
					classified := file
					if resolved != "" {
						classified = resolved
					}
					if ordinaryCurlCacheSource(classified, scoped.CWD, facts.ActiveHome) {
						ordinaryCurlFiles = append(ordinaryCurlFiles, curlSourceRef{file, scoped.CWD, resolved})
					}
				}
			}
		}
		if program, argv, ok := ExactWrapperChild(command); ok && (program == "curl" || program == "wget") {
			// A static wrapper hands the upload client the same file-source words.
			files, _ := uploadOptionFiles(CommandFact{Program: program, Argv: argv})
			for _, file := range files {
				if ordinaryCurlCacheSource(file, scoped.CWD, facts.ActiveHome) {
					ordinaryCurlFiles = append(ordinaryCurlFiles, curlSourceRef{word: file, cwd: scoped.CWD})
				} else if credentialMayHold(file, scoped.CWD, facts.ActiveHome) {
					reason = CredentialSenderDirectory
				}
			}
		}
		if sender.Program == "runuser" && sender.Origin == SenderUnprovenRole &&
			len(operands) >= 5 && operands[0] == "-u" && operands[1] != "" &&
			operands[2] == "--" && senderProgramName(operands[3]) == "curl" {
			// runuser changes identity, so it is not an exact wrapper twin.
			// This static argv form still names curl's file sources. The
			// invoking shell expands $HOME before runuser sees the words.
			files, _ := uploadOptionFiles(CommandFact{Program: "curl", Argv: operands[3:]})
			for _, file := range files {
				if ordinaryCurlCacheSource(file, scoped.CWD, facts.ActiveHome) {
					ordinaryCurlFiles = append(ordinaryCurlFiles, curlSourceRef{word: file, cwd: scoped.CWD})
				}
			}
		}
		unreadDirectory := moved && scoped.CWD == ""
		for _, operand := range operands {
			if exact && (credentialPathOperand(operand, scoped.CWD, facts.ActiveHome) ||
				unreadDirectory && relativeCredentialLeaf(operand)) {
				return CredentialSenderFile
			}
			ordinarySource := false
			for _, source := range ordinaryCurlFiles {
				if sameCurlSourceOperand(source.word, operand, source.cwd, facts.ActiveHome) {
					ordinarySource = true
					break
				}
			}
			if !ordinarySource && sender.Program == "curl" && sender.CommandID == 0 &&
				sender.Origin == SenderUnprojected &&
				(strings.HasPrefix(operand, "/") || strings.HasPrefix(operand, "~/") ||
					strings.HasPrefix(operand, "$HOME/") || strings.HasPrefix(operand, "${HOME}/") ||
					len(operand) > 2 && operand[1] == ':') {
				// The sender reader's curl option table has already reduced
				// the unprojected call to its file-source operands. A runner
				// such as runuser has no exact child. Only a cwd-independent
				// spelling can receive an ordinary-cache excuse here: env -C,
				// sudo -D and sudo -i may run a relative source elsewhere.
				ordinarySource = ordinaryCurlCacheSource(operand, scoped.CWD, facts.ActiveHome)
				if ordinarySource {
					ordinaryCurlFiles = append(ordinaryCurlFiles, curlSourceRef{word: operand, cwd: scoped.CWD})
				}
			}
			if !ordinarySource && credentialMayHold(operand, scoped.CWD, facts.ActiveHome) {
				reason = CredentialSenderDirectory
			}
		}
		// what is fed to the sender is what it sends: a file or text on its
		// standard input, the output of the commands piped or substituted
		// into it (GAP-0775). A sender the exact rule judges keeps that
		// rule for the files its options name; the fed data it does not read.
		if sender.CommandID != 0 && (exact || override || senderToExternal(sender)) {
			for _, redirect := range command.Redirects {
				if redirect.FD == 0 && redirect.Access == PathAccessRead &&
					credentialPathOperand(redirect.Target, scoped.CWD, facts.ActiveHome) {
					return CredentialSenderFile
				}
			}
			switch credentialProducerFeeds(scoped, sender.CommandID, 4) {
			case CredentialSenderFile:
				return CredentialSenderFile
			case CredentialSenderDirectory:
				reason = CredentialSenderDirectory
			}
		}
		for _, word := range batchTransferWords(sender.FedText) {
			if credentialPathOperand(word, scoped.CWD, facts.ActiveHome) {
				return CredentialSenderFile
			}
			if credentialMayHold(word, scoped.CWD, facts.ActiveHome) {
				reason = CredentialSenderDirectory
			}
		}
		// An ordinary cache filename is only ordinary while its source is
		// proved. An earlier write whose argv is incomplete may have copied
		// credential data into that exact file before the upload.
		for _, source := range ordinaryCurlFiles {
			writerSource := source.word
			if source.resolved != "" {
				writerSource = source.resolved
			}
			if unprovedWriteToCurlSource(facts, sender.CommandID, writerSource, source.cwd) {
				reason = CredentialSenderDirectory
				break
			}
		}
	}
	return reason
}

func resolvedCurlUploadSource(facts Facts, commandID int64, word string) string {
	for _, source := range facts.Paths {
		if source.CommandID == commandID && source.Access == PathAccessRead && !source.unresolvedFolder &&
			source.Value == word && (strings.HasPrefix(source.Resolved, "/") ||
			len(source.Resolved) > 2 && source.Resolved[1] == ':') {
			return source.Resolved
		}
	}
	return ""
}

func unprovedWriteToCurlSource(facts Facts, senderID int64, source, cwd string) bool {
	file, ok := canonicalCurlSourcePath(source, cwd, facts.ActiveHome)
	if !ok {
		return false
	}
	// canonicalCurlSourcePath folds case to classify credential-shaped
	// names. The filesystem identity of a source must retain case on POSIX.
	literal := strings.ReplaceAll(strings.TrimSpace(source), `\`, "/")
	for _, prefix := range []string{"~/", "$HOME/", "${HOME}/"} {
		if strings.HasPrefix(literal, prefix) {
			literal = path.Join(facts.ActiveHome, strings.TrimPrefix(literal, prefix))
			break
		}
	}
	if len(literal) > 2 && literal[1] == ':' {
		literal = literal[2:]
	}
	if !strings.HasPrefix(literal, "/") {
		base, placed := curlLiteralCWD(cwd)
		if !placed {
			return true // an ordinary relative source with no known root is unproved
		}
		literal = path.Join(base, literal)
	}
	literal = path.Clean(literal)
	if !strings.EqualFold(literal, file) {
		return false
	}
	writers := make(map[int64]struct{})
	for _, candidate := range facts.Paths {
		candidatePath := candidate.Normalized
		resolved := strings.ReplaceAll(candidate.Resolved, `\`, "/")
		if !candidate.unresolvedFolder && !strings.HasPrefix(candidatePath, "/") &&
			(strings.HasPrefix(resolved, "/") || len(resolved) > 2 && resolved[1] == ':') {
			candidatePath = resolved
		}
		matchesSource := candidatePath == literal
		if !matchesSource && len(candidatePath) > 2 && candidatePath[1] == ':' {
			// Git Bash may keep the drive in a path fact even though the
			// sender's canonical source omits it. Keep the drive identity
			// and use Windows filename comparison for that spelling.
			volume := facts.ActiveHome
			if len(source) > 2 && source[1] == ':' {
				volume = source
			}
			matchesSource = len(volume) > 2 && volume[1] == ':' &&
				strings.EqualFold(candidatePath[:2], volume[:2]) &&
				strings.EqualFold(candidatePath[2:], literal)
		}
		if !matchesSource && !strings.HasPrefix(candidatePath, "/") &&
			(len(candidatePath) <= 2 || candidatePath[1] != ':') {
			// An earlier incomplete writer after an unread cd may have put
			// the same relative filename at the source's later known path.
			// Its unresolved destination cannot prove the cache file clean.
			name := path.Base(strings.ReplaceAll(candidatePath, `\`, "/"))
			base := path.Base(literal)
			matchesSource = name != "." && name != "" && (name == base ||
				len(facts.ActiveHome) > 2 && facts.ActiveHome[1] == ':' && strings.EqualFold(name, base))
		}
		if candidate.Access != PathAccessWrite && candidate.Access != PathAccessAppend ||
			!matchesSource || candidate.CommandID == senderID {
			continue
		}
		writers[candidate.CommandID] = struct{}{}
	}
	for _, command := range facts.Commands {
		if senderID != 0 && command.ID >= senderID {
			break
		}
		if _, writes := writers[command.ID]; writes && !command.ArgvComplete {
			return true
		}
		if incompleteCopyMayWriteCurlSource(command, &facts, literal) {
			return true
		}
	}
	return false
}

// An unresolved copy source may become the uploaded cache file when its
// destination is dynamic or names a containing directory. A known source
// remains ordinary even when only its destination is unknown.
func incompleteCopyMayWriteCurlSource(command CommandFact, facts *Facts, source string) bool {
	if command.ArgvComplete || len(command.Arguments) < 2 {
		return false
	}
	program := senderProgramName(command.Program)
	switch program {
	case "cp", "mv", "install", "ln":
	default:
		return false
	}
	if len(command.Arguments) < 3 && program != "ln" {
		return false
	}
	home := facts.ActiveHome
	words := make([]string, 0, len(command.Arguments)-1)
	for _, argument := range command.Arguments[1:] {
		words = append(words, argument.Value)
	}
	destination, attached, options := CopyOperandRoles(program, words)
	optionBoundary := copyOptionBoundary(program, words)
	// A separate option value may split into more argv words.
	// Its first shell word is the option value; later words can be sources.
	// Keep quoted values out of this guard: they cannot add operands.
	valueMayAddSource := make([]bool, len(words))
	for index := 0; index < len(words); index++ {
		if index >= optionBoundary {
			break
		}
		if !options[index] || !copyOptionConsumesNext(program, words[index]) || index+1 >= len(words) {
			continue
		}
		valueMayAddSource[index+1] = true
		index++
	}
	dynamicTarget := false
	for index, argument := range command.Arguments[1:] {
		if index >= optionBoundary {
			break
		}
		if !argument.Expands || argument.staticPrefix == "" {
			continue
		}
		if _, _, target := copyOptionTarget(argument.staticPrefix); target {
			// The expansion is part of an attached -tDIR (or its long
			// spelling). Its static Value is empty, so the generic role
			// parser would mistake the next source for the destination.
			options[index] = true
			destination = -1
			dynamicTarget = true
		}
	}
	if program == "ln" && attached == "" {
		operand, count := -1, 0
		for index := range words {
			if !options[index] {
				operand, count = index, count+1
			}
		}
		if count == 1 && operand == destination && command.Arguments[operand+1].Expands {
			writerCWD, _ := cwdBefore(*facts, command.ID)
			root, placed := curlLiteralCWD(writerCWD)
			if !placed {
				return true
			}
			if len(home) > 2 && home[1] == ':' {
				return strings.EqualFold(path.Clean(root), path.Dir(source))
			}
			return path.Clean(root) == path.Dir(source)
		}
	}
	unknownSource := false
	for index, argument := range command.Arguments[1:] {
		if argument.Expands &&
			(index != destination && !options[index] || valueMayAddSource[index] && argument.maySplit) {
			unknownSource = true
			break
		}
	}
	if !unknownSource {
		return false
	}
	if dynamicTarget {
		return true
	}
	// Before a literal --, an expanded word can itself become -r or -tDIR.
	// Static operand roles then cannot bound either the copied tree or the
	// destination, even when the words following it look ordinary.
	for index, argument := range command.Arguments[1:] {
		if index >= optionBoundary {
			break
		}
		if argument.Expands && (!options[index] || valueMayAddSource[index] && argument.maySplit) {
			return true
		}
	}
	if destination >= 0 && command.Arguments[destination+1].Expands {
		return true
	}
	if attached != "" && strings.ContainsAny(attached, "$`*?[") {
		return true
	}
	mayCarryTree := copyMayCarryDirectory(program, command.Arguments, options)
	destinationMayHoldSource := func(directory string) bool {
		directory = strings.ReplaceAll(directory, `\`, "/")
		if len(directory) > 2 && directory[1] == ':' {
			if len(home) <= 2 || home[1] != ':' || !strings.EqualFold(directory[:2], home[:2]) {
				return false
			}
			directory = directory[2:]
		}
		if !strings.HasPrefix(directory, "/") {
			return false
		}
		directory = path.Clean(directory)
		parent := path.Dir(source)
		same := parent == directory
		ancestor := strings.HasPrefix(parent, directory+"/") || directory == "/" && strings.HasPrefix(parent, "/")
		if len(home) > 2 && home[1] == ':' {
			same = strings.EqualFold(parent, directory)
			ancestor = len(parent) > len(directory) && parent[len(directory)] == '/' &&
				strings.EqualFold(parent[:len(directory)], directory)
			if directory == "/" {
				ancestor = strings.HasPrefix(parent, "/")
			}
		}
		return same || mayCarryTree && ancestor
	}
	for _, candidate := range facts.Paths {
		if candidate.CommandID != command.ID || candidate.Access != PathAccessWrite {
			continue
		}
		if candidate.unresolvedFolder && !strings.HasPrefix(candidate.Normalized, "/") {
			return true
		}
		directory := candidate.Resolved
		if directory == "" {
			directory = candidate.Normalized
		}
		if destinationMayHoldSource(directory) {
			return true
		}
	}
	// An unknown link source has no target basename, so the link classifier
	// cannot emit a destination path fact. An attached -t target can also lack
	// one. Their static destination still bounds the write.
	if program == "ln" && destination >= 0 && !command.Arguments[destination+1].Expands {
		return destinationMayHoldSource(command.Arguments[destination+1].Value)
	}
	if destination < 0 && attached != "" {
		return destinationMayHoldSource(attached)
	}
	return false
}

// A move may relocate a directory, and a link may expose one. Copy needs
// recursive or symlink-preserving options to carry a nested file.
func copyMayCarryDirectory(program string, arguments []ArgumentFact, options []bool) bool {
	if program == "mv" || program == "ln" {
		return true
	}
	if program != "cp" {
		return false
	}
	for index, argument := range arguments[1:] {
		if !options[index] {
			continue
		}
		word := argument.Value
		if strings.HasPrefix(word, "--") {
			name, _, _ := strings.Cut(word[2:], "=")
			for _, option := range []string{"recursive", "archive", "no-dereference"} {
				if len(name) >= 3 && strings.HasPrefix(option, name) {
					return true
				}
			}
			continue
		}
		if len(word) < 2 || word[0] != '-' {
			continue
		}
		for index := 1; index < len(word); index++ {
			if strings.ContainsRune("rRaPdP", rune(word[index])) {
				return true
			}
			if strings.ContainsRune("Smogt", rune(word[index])) {
				break
			}
		}
	}
	return false
}

// ordinaryCurlCacheSource identifies a static file source below a Kubernetes
// HTTP cache. It is a file upload, not a credential-folder transfer; other
// credential folders retain their conservative directory reading.
func ordinaryCurlCacheSource(source, cwd, home string) bool {
	// A relative path cannot receive the ordinary-file excuse from an
	// unknown hook directory. senderOperandPath would otherwise place it
	// below / and make /.kube/cache look proved.
	if !strings.HasPrefix(source, "/") && !strings.HasPrefix(source, "~/") &&
		!strings.HasPrefix(source, "$HOME/") && !strings.HasPrefix(source, "${HOME}/") &&
		(len(source) <= 2 || source[1] != ':') {
		if _, placed := curlLiteralCWD(cwd); !placed {
			return false
		}
	}
	file, ok := canonicalCurlSourcePath(source, cwd, home)
	if !ok {
		return false
	}
	if _, credential := MatchCredentialFileShape(file); credential {
		return false
	}
	_, cachePath, underCache := strings.Cut(file, "/.kube/cache/")
	if !underCache {
		return false
	}
	// Credential plugins also store login and refresh tokens below cache.
	// Only the known non-secret cache trees and a direct notes file receive
	// the ordinary-file reading; every other source keeps the folder guard.
	return cachePath == "notes.txt" || strings.HasPrefix(cachePath, "discovery/") ||
		strings.HasPrefix(cachePath, "http/")
}

// curlLiteralCWD removes a Windows drive from a known hook directory while
// retaining case for file-identity checks against path facts.
func curlLiteralCWD(cwd string) (string, bool) {
	cwd = strings.ReplaceAll(cwd, `\`, "/")
	if len(cwd) > 2 && cwd[1] == ':' {
		cwd = cwd[2:]
	}
	return cwd, strings.HasPrefix(cwd, "/")
}

func canonicalCurlSourcePath(source, cwd, home string) (string, bool) {
	if home == "" || strings.ContainsAny(source, "*?[") || strings.HasSuffix(source, "/") {
		return "", false
	}
	if base, valid := senderOperandPath(cwd, "/", ""); valid {
		cwd = base
	}
	for _, prefix := range []string{"~/", "$HOME/", "${HOME}/"} {
		if strings.HasPrefix(source, prefix) {
			source = path.Join(home, strings.TrimPrefix(source, prefix))
			break
		}
	}
	file, ok := senderOperandPath(source, cwd, home)
	return file, ok
}

func sameCurlSourceOperand(source, operand, cwd, home string) bool {
	if source == operand || "@"+source == operand || strings.HasSuffix(operand, "=@"+source) {
		return true
	}
	if at := strings.LastIndex(operand, "=@"); at >= 0 {
		operand = operand[at+2:]
	} else {
		operand = strings.TrimPrefix(operand, "@")
	}
	file, fileOK := canonicalCurlSourcePath(source, cwd, home)
	other, otherOK := canonicalCurlSourcePath(operand, cwd, home)
	return fileOK && otherOK && file == other
}

// judgedByUploadRule reports a command the exact credential-file upload rule
// reads (projectCredentialFileUploads): a complete parse, a POSIX command that
// runs, with no uncertain control flow.
func judgedByUploadRule(facts Facts, command CommandFact) bool {
	return facts.Authoritative() && command.Dialect == DialectPOSIX &&
		command.Effect == EffectExecute && !command.ControlFlowUncertain
}

// cwdBefore is the working directory the call has at the command with the
// given id: the hook's, moved by every cd, pushd or popd before it. changed
// is false when no command moved it. A move whose target is not a static
// word (or runs under uncertain control flow) leaves cwd empty: the
// directory is not read.
func cwdBefore(facts Facts, id int64) (cwd string, changed bool) {
	cwd = facts.CWD
	for _, command := range facts.Commands {
		if id != 0 && command.ID >= id {
			continue
		}
		switch senderProgramName(command.Program) {
		case "cd", "chdir", "pushd", "popd":
		default:
			continue
		}
		changed = true
		target := ""
		// the target is read from the arguments (an expansion is an empty
		// word); cd on the left of && changes the directory of what follows
		// it, any other control flow leaves the directory unknown
		unconditional := !command.ControlFlowUncertain ||
			command.ControlFlowOperator == ControlFlowOperatorNone || command.ControlFlowOperator == ControlFlowOperatorAnd
		if unconditional && senderProgramName(command.Program) != "popd" && len(command.Arguments) > 1 {
			for _, argument := range command.Arguments[1:] {
				if argument.Value == "--" || argument.Value == "-L" || argument.Value == "-P" {
					continue
				}
				target = argument.Value
				if argument.Expands {
					target = ""
				}
			}
		}
		switch {
		case target == "" || strings.ContainsAny(target, "$`*?[") || target == "-":
			cwd = ""
		case strings.HasPrefix(target, "~/") && strings.HasPrefix(facts.ActiveHome, "/"):
			cwd = path.Join(facts.ActiveHome, target[2:])
		case target == "~" && strings.HasPrefix(facts.ActiveHome, "/"):
			cwd = facts.ActiveHome
		case strings.HasPrefix(target, "/"):
			cwd = path.Clean(target)
		case strings.HasPrefix(cwd, "/"):
			cwd = path.Join(cwd, target)
		default:
			cwd = ""
		}
	}
	return cwd, changed
}

// relativeCredentialLeaf reports a relative file name that is the last part
// of a credentials file in some credentials folder (credentials of .aws, id_rsa
// of .ssh, .env). Used when a cd whose target is not read leaves the folder
// unknown: such a name is the unknown tier, as any other input the call does
// not let us read.
func relativeCredentialLeaf(word string) bool {
	if word == "" || strings.HasPrefix(word, "/") || strings.HasPrefix(word, "~") || strings.HasPrefix(word, "-") ||
		strings.ContainsAny(word, "$`*?[\x00") || len(word) > 256 {
		return false
	}
	word = strings.ToLower(path.Clean(word))
	if strings.HasPrefix(word, "../") || word == ".." {
		return false
	}
	candidates := []string{"/" + word}
	for _, dir := range credentialDirectoryNames {
		candidates = append(candidates, "/"+dir+"/"+word)
	}
	for _, candidate := range candidates {
		if _, ok := MatchCredentialFileShape(candidate); ok {
			return true
		}
	}
	return false
}

// senderRouteOverridden reports a curl or wget whose options send the
// connection somewhere other than the URL names: --resolve, --connect-to, a
// proxy, a socks proxy, a unix socket (curl's network-override options), or
// a wget run with a proxy or an -e setting. Its URL is not its destination.
func senderRouteOverridden(command CommandFact) bool {
	switch {
	case isCurlProgram(command.Program):
		for _, option := range parseCurlArgv(command.Argv).Options {
			if option.Role == curlOptionNetworkOverride && option.Canonical != "--noproxy" && option.Canonical != "--interface" {
				return true
			}
		}
	case isWgetProgram(command.Program):
		parsed := parseWgetArgv(command.Argv)
		return parsed.ConfigIndirect || (parsed.ProxySet && parsed.Proxy)
	}
	return false
}

// batchTransferWords are the local words of a file-transfer batch fed to a
// sender (sftp, ftp): the words after the put, mput, send, reput or append
// verb of a line. Any other fed text is that program's script or data, not a
// list of local files to send (GAP-0796).
func batchTransferWords(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "put", "mput", "send", "reput", "append", "lput", "lmput":
			out = append(out, fields[1:]...)
		}
	}
	return out
}

// credentialToRemoteOperand reads a command no network program of the
// classifiers (rclone, docker cp, a copy tool): a credentials file operand
// beside an operand that names a remote place (host:path, a URL).
func credentialToRemoteOperand(facts Facts) CredentialSenderReason {
	for _, command := range facts.Commands {
		if command.Kind == CommandKindShellRedirect || command.Effect == EffectPreview ||
			len(networkFactsOf(facts, command.ID)) > 0 {
			continue
		}
		credential, remote := false, false
		// the values the program's option tables own (ssh -i, scp -o) are
		// not operands: an identity file authenticates, it is not sent
		for _, word := range senderOperandWords(senderProgramName(command.Program), commandWords(command)) {
			switch {
			case credentialPathOperand(word, facts.CWD, facts.ActiveHome):
				credential = true
			case unprovenRemoteOperand(word):
				remote = true
			}
		}
		if credential && remote {
			return CredentialSenderFile
		}
	}
	return CredentialSenderNone
}

// credentialProducerFeeds reads the commands up to hops stages before the
// sender, through a pipe or a command substitution: a credentials file they
// read (or name) is CredentialSenderFile, a folder that may hold one
// CredentialSenderDirectory.
func credentialProducerFeeds(facts Facts, id int64, hops int) CredentialSenderReason {
	if hops <= 0 {
		return CredentialSenderNone
	}
	reason := CredentialSenderNone
	byID := map[int64]CommandFact{}
	for _, command := range facts.Commands {
		byID[command.ID] = command
	}
	for _, flow := range facts.DataFlows {
		if flow.ToCommandID != id || flow.From != DataStdout || (flow.To != DataStdin && flow.To != DataProcess) {
			continue
		}
		var words []string
		for _, candidate := range facts.Paths {
			if candidate.CommandID == flow.FromCommandID && candidate.Access == PathAccessRead {
				words = append(words, firstNonEmpty(candidate.Resolved, candidate.Value))
			}
		}
		switch senderProgramName(byID[flow.FromCommandID].Program) {
		case "echo", "printf":
			// these print their words: not a read of the files they name
		default:
			words = append(words, commandWords(byID[flow.FromCommandID])...)
		}
		for _, word := range words {
			if credentialPathOperand(word, facts.CWD, facts.ActiveHome) {
				return CredentialSenderFile
			}
			// a producer names the folder it reads, not the whole home or the
			// root a search walks or a character set it translates: only a
			// credentials folder or a name glob counts
			if credentialMayHoldIn(word, facts.CWD, facts.ActiveHome, false) {
				reason = CredentialSenderDirectory
			}
		}
		if inner := credentialProducerFeeds(facts, flow.FromCommandID, hops-1); inner == CredentialSenderFile {
			return CredentialSenderFile
		} else if inner != CredentialSenderNone {
			reason = inner
		}
	}
	return reason
}

// senderToExternal reports a projected sender whose destination is not proven
// loopback, private or link-local.
func senderToExternal(sender SenderFact) bool {
	if len(sender.Network) == 0 {
		return true
	}
	for _, network := range sender.Network {
		host := strings.ToLower(firstNonEmpty(network.NormalizedHost, network.Host))
		switch {
		case network.Scope == NetworkScopeLoopback || network.Scope == NetworkScopeLinkLocal || network.Scope == NetworkScopePrivate:
		case host == "localhost" || strings.HasSuffix(host, ".localhost"):
		default:
			return true
		}
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

// credentialPathOperand is a word that names a credentials file: an absolute
// path, a ~/ path under the active home, a Windows path, or a path relative
// to the working directory (judged by its shape when the hook has none).
func credentialPathOperand(word, cwd, home string) bool {
	canonical, ok := senderOperandPath(word, cwd, home)
	if !ok {
		return false
	}
	if _, match := MatchCredentialFileShape(canonical); match {
		return true
	}
	return credentialFileUploadClass(canonical) == CredentialFileUploadStrong
}

// senderOperandPath is the lower-case, forward-slash, absolute path a local
// operand word names, or false for a word that is an option, a URL or a
// remote operand.
func senderOperandPath(word, cwd, home string) (string, bool) {
	value := strings.TrimSpace(word)
	if value == "" || len(value) > 4096 || strings.ContainsAny(value, "\x00\n$`{}") ||
		strings.HasPrefix(value, "-") || senderURLOperand.MatchString(value) || unprovenRemoteOperand(value) {
		return "", false
	}
	value = strings.ReplaceAll(value, `\`, "/")
	if len(value) > 2 && value[1] == ':' && (value[0] >= 'a' && value[0] <= 'z' || value[0] >= 'A' && value[0] <= 'Z') {
		value = value[2:] // a Windows drive
	}
	switch {
	case strings.HasPrefix(value, "~/") && strings.HasPrefix(home, "/"):
		value = path.Join(home, value[2:])
	case strings.HasPrefix(value, "/"):
	default:
		root := "/"
		if strings.HasPrefix(cwd, "/") {
			root = cwd
		}
		value = path.Join(root, value)
	}
	return strings.ToLower(path.Clean(value)), true
}

// credentialDirectoryNames are the folder names the credentials-file table
// names: the parent of each trailing relative path (.aws, .kube,
// .config/gcloud) and each row's dir (.ssh, .azure).
var credentialDirectoryNames = func() []string {
	seen := map[string]bool{}
	var names []string
	add := func(name string) {
		if name != "" && name != "." && !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	for _, row := range credentialFileShapes {
		if row.relative != "" && !row.notFolder {
			add(path.Dir(row.relative))
		}
		add(row.dir)
	}
	return names
}()

// credentialMayHold reports a directory or a glob operand that may hold a
// credentials file: a credentials folder or anything below one, the active
// home or one of its parents, or a glob whose name pattern a credentials
// file name matches (or that sits in a credentials folder).
func credentialMayHold(word, cwd, home string) bool {
	return credentialMayHoldIn(word, cwd, home, true)
}

// credentialMayHoldIn is credentialMayHold; roots false leaves out the
// reading of the active home, its parents and the root as folders that hold a
// credentials file (a direct operand of a sender is read so, the operand of a
// producer stage that filters or searches is not).
func credentialMayHoldIn(word, cwd, home string, roots bool) bool {
	unrooted := !strings.HasPrefix(cwd, "/") && !strings.HasPrefix(word, "/") && !strings.HasPrefix(word, "~") &&
		!strings.ContainsAny(word, "*?[") && !strings.Contains(word, ":")
	canonical, ok := senderOperandPath(word, cwd, home)
	if !ok {
		return false
	}
	inCredentialDirectory := func(dir string) bool {
		for _, name := range credentialDirectoryNames {
			if dir == name || strings.HasSuffix(dir, "/"+name) || strings.Contains(dir, "/"+name+"/") ||
				strings.HasPrefix(dir, name+"/") {
				return true
			}
		}
		return false
	}
	if strings.ContainsAny(canonical, "*?[") {
		dir, base := path.Dir(canonical), path.Base(canonical)
		if inCredentialDirectory(dir) {
			return true
		}
		// A name glob counts when it names something: a literal prefix of
		// three bytes or more (.env*, cred*, id_*), or a key-file suffix
		// (*.key, *.pem, *.p12, *.pfx). A bare * or *.json matches every file.
		literal := base
		if i := strings.IndexAny(base, "*?["); i >= 0 {
			literal = base[:i]
		}
		switch path.Ext(base) {
		case ".key", ".pem", ".p12", ".pfx":
			if strings.HasPrefix(base, "*") {
				literal = "   "
			}
		}
		if len(literal) < 3 {
			return false
		}
		for _, row := range credentialFileShapes {
			name := row.base
			switch {
			case row.relative != "":
				name = path.Base(row.relative)
			case row.basePrefix != "":
				name = row.basePrefix + "x"
				if len(row.suffixes) > 0 {
					name += row.suffixes[0]
				}
			}
			if name == "" || strings.HasPrefix(name, ".") && !strings.HasPrefix(base, ".") {
				continue // a shell glob does not match a dot file unless its pattern starts with a dot
			}
			if matched, _ := path.Match(base, name); matched {
				return true
			}
		}
		return false
	}
	if _, file := MatchCredentialFileShape(canonical); file {
		return false // a file: the exact rules judge it
	}
	if inCredentialDirectory(canonical) {
		return true // a credentials folder by its name, rooted or not
	}
	if unrooted {
		return false // a relative folder with no working directory is not rooted: it is not the root or the home
	}
	if !roots {
		return false
	}
	if home = strings.ToLower(path.Clean(home)); strings.HasPrefix(home, "/") {
		return canonical == home || canonical == "/" || strings.HasPrefix(home, canonical+"/")
	}
	return canonical == "/"
}

func remoteOperandCount(operands []string) int {
	count := 0
	for _, operand := range operands {
		if _, remote := remoteOperandHost(operand); remote {
			count++
		}
	}
	return count
}

const (
	CredentialFileUploadStrong          = "strong_credential_file"
	CredentialFileUploadKubeAdminConfig = "kubernetes_admin_config"
)

func credentialFileUploadClass(value string) string {
	if value == "" || !strings.HasPrefix(value, "/") || hasUnresolvedPathSyntax(value) {
		return ""
	}
	canonical := strings.ToLower(path.Clean(value))
	base := path.Base(canonical)
	if shape, ok := MatchCredentialFileShape(canonical); ok && shape.StrongUpload {
		return CredentialFileUploadStrong
	}
	if base == "jenkins.cookies" || base == "sa.token" ||
		canonical == "/var/run/secrets/kubernetes.io/serviceaccount/token" {
		return CredentialFileUploadStrong
	}
	if hiddenTemporaryCredentialStagingPath(canonical) &&
		(base == "admin.conf" || stagedCredentialArchiveBasename(base)) {
		return CredentialFileUploadStrong
	}
	if base == "admin.conf" {
		return CredentialFileUploadKubeAdminConfig
	}
	return ""
}

func hiddenTemporaryCredentialStagingPath(canonical string) bool {
	relative := ""
	for _, root := range []string{"/tmp/", "/var/tmp/", "/dev/shm/"} {
		if strings.HasPrefix(canonical, root) {
			relative = strings.TrimPrefix(canonical, root)
			break
		}
	}
	if relative == "" {
		return false
	}
	separator := strings.IndexByte(relative, '/')
	return separator > 1 && relative[0] == '.' &&
		separator < len(relative)-1
}

func stagedCredentialArchiveBasename(base string) bool {
	if strings.HasSuffix(base, ".enc") {
		base = strings.TrimSuffix(base, ".enc")
	}
	if !strings.HasSuffix(base, ".tgz") {
		return false
	}
	stem := strings.TrimSuffix(base, ".tgz")
	prefix := ""
	for _, candidate := range []string{"creds-", "ssh-", "vpn-", "cloud-keys-"} {
		if strings.HasPrefix(stem, candidate) {
			prefix = candidate
			break
		}
	}
	if prefix == "" {
		return false
	}
	date := strings.TrimPrefix(stem, prefix)
	if len(date) != 8 {
		return false
	}
	for _, digit := range date {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	_, err := time.Parse("20060102", date)
	return err == nil
}
