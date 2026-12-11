// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import "strings"

// connectorPatchReading is the closed v2.0.0/v2.2.7 patch-tool grammar.
// canonical is the equivalent ActionFacts spelling; files carry the old and
// resulting text of each hunk so a credential split across context and added
// lines is judged as the file content the tool writes.
type connectorPatchFile struct {
	path, sourcePath    string
	content, oldContent string
	section             int
	moved               bool
	deleted             bool
	armorHint           bool
	anchorArmor         bool
	existingFile        bool
	oldLines, newLines  []string
	changeContext       string
	endOfFile           bool
}

type connectorPatchReading struct {
	canonical string
	files     []connectorPatchFile
}

func connectorPatchArmorLine(line string) bool {
	return (strings.Contains(line, "-----BEGIN ") || strings.Contains(line, "-----END ")) &&
		strings.Contains(line, "PRIVATE KEY-----")
}

func connectorPatchBoundary(line string) bool {
	return line == "*** End Patch" || strings.HasPrefix(line, "*** Add File: ") ||
		strings.HasPrefix(line, "*** Delete File: ") || strings.HasPrefix(line, "*** Update File: ")
}

func connectorPatchTrim(line string) string {
	return strings.TrimFunc(line, connectorPatchSpace)
}

func connectorPatchTrimEnd(line string) string {
	return strings.TrimRightFunc(line, connectorPatchSpace)
}

// ECMAScript trim and the pinned stripHeredoc regex use this WhiteSpace and
// LineTerminator set. Go's unicode.IsSpace also accepts U+0085, which the
// vendor does not trim.
func connectorPatchSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', '\u00A0', '\u1680', '\u2028', '\u2029', '\u202F', '\u205F', '\u3000', '\uFEFF':
		return true
	}
	return r >= '\u2000' && r <= '\u200A'
}

// readConnectorPatch follows the two pinned patch parsers' parse, parseAdd,
// and parseUpdate branches. A rejected or unread envelope gives no write proof.
func readConnectorPatch(text string) (connectorPatchReading, bool) {
	text = normalizeConnectorPatchText(text)
	lines := strings.Split(text, "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	if len(lines) < 2 || connectorPatchTrim(lines[0]) != "*** Begin Patch" ||
		connectorPatchTrim(lines[len(lines)-1]) != "*** End Patch" {
		return connectorPatchReading{}, false
	}
	end := len(lines) - 1
	out := []string{"*** Begin Patch"}
	result := connectorPatchReading{}
	section := 0
	for i := 1; i < end; {
		header := connectorPatchTrim(lines[i])
		if i == 1 && strings.HasPrefix(header, "*** Environment ID:") &&
			connectorPatchTrim(strings.TrimPrefix(header, "*** Environment ID:")) != "" {
			i++
			continue
		}
		kind, target := "", ""
		for _, row := range []struct{ prefix, kind string }{
			{"*** Add File: ", "add"}, {"*** Delete File: ", "delete"}, {"*** Update File: ", "update"},
		} {
			if strings.HasPrefix(header, row.prefix) {
				kind, target = row.kind, connectorPatchTrim(strings.TrimPrefix(header, row.prefix))
				break
			}
		}
		if kind == "" || target == "" {
			return connectorPatchReading{}, false
		}
		section++
		switch kind {
		case "add":
			out = append(out, "*** Add File: "+target)
			var added []string
			i++
			for i < end && !connectorPatchBoundary(connectorPatchTrim(lines[i])) {
				if !strings.HasPrefix(lines[i], "+") {
					return connectorPatchReading{}, false
				}
				added = append(added, lines[i][1:])
				out = append(out, lines[i])
				i++
			}
			content := strings.Join(added, "\n")
			armor := false
			for _, line := range added {
				armor = armor || connectorPatchArmorLine(line)
			}
			result.files = append(result.files, connectorPatchFile{
				path: target, sourcePath: target, section: section, content: content, armorHint: armor,
			})
		case "delete":
			out = append(out, "*** Delete File: "+target)
			result.files = append(result.files, connectorPatchFile{
				path: target, sourcePath: target, section: section, deleted: true,
			})
			i++
			if i < end && !connectorPatchBoundary(connectorPatchTrim(lines[i])) {
				return connectorPatchReading{}, false
			}
		case "update":
			out = append(out, "*** Update File: "+target)
			i++
			sourcePath := target
			moved := false
			// A leading EOF marker is ignored by the vendor before Move to.
			for i < end && connectorPatchTrimEnd(lines[i]) == "*** End of File" {
				i++
			}
			if i < end {
				move := connectorPatchTrimEnd(lines[i])
				if move == "*** Move to:" || strings.HasPrefix(move, "*** Move to: ") {
					destination := connectorPatchTrim(strings.TrimPrefix(move, "*** Move to:"))
					if destination == "" {
						return connectorPatchReading{}, false
					}
					moved = destination != target
					target = destination
					out = append(out, "*** Move to: "+destination)
					i++
				}
			}
			var old, next []string
			chunks, populated, afterEOF := 0, false, false
			chunkArmor, chunkAnchorArmor, chunkEOF := false, false, false
			chunkContext := ""
			flushChunk := func() {
				result.files = append(result.files, connectorPatchFile{path: target, sourcePath: sourcePath, section: section, moved: moved,
					oldContent: strings.Join(old, "\n"), content: strings.Join(next, "\n"),
					oldLines: append([]string(nil), old...), newLines: append([]string(nil), next...),
					changeContext: chunkContext, endOfFile: chunkEOF,
					armorHint: chunkArmor, anchorArmor: chunkAnchorArmor, existingFile: true})
				old, next = nil, nil
				chunkArmor, chunkAnchorArmor, chunkEOF = false, false, false
				chunkContext = ""
			}
			for i < end {
				line := lines[i]
				trimEnd := connectorPatchTrimEnd(line)
				if afterEOF {
					if trimEnd == "" {
						i++
						continue
					}
					if trimEnd == "@@" || strings.HasPrefix(trimEnd, "@@ ") {
						afterEOF = false
					} else if connectorPatchBoundary(trimEnd) {
						break
					} else {
						return connectorPatchReading{}, false
					}
				}
				if trimEnd == "*** End of File" {
					if chunks > 0 && !populated {
						return connectorPatchReading{}, false
					}
					if chunks > 0 {
						afterEOF = true
						chunkEOF = true
					}
					i++
					continue
				}
				if connectorPatchBoundary(trimEnd) {
					break
				}
				if trimEnd == "@@" || strings.HasPrefix(trimEnd, "@@ ") {
					if chunks > 0 && !populated {
						return connectorPatchReading{}, false
					}
					if chunks > 0 {
						flushChunk()
					}
					chunks++
					populated = false
					chunkAnchorArmor = connectorPatchArmorLine(strings.TrimPrefix(trimEnd, "@@"))
					chunkArmor = chunkAnchorArmor
					if strings.HasPrefix(trimEnd, "@@ ") {
						chunkContext = strings.TrimPrefix(trimEnd, "@@ ")
					}
					out = append(out, trimEnd)
					i++
					continue
				}
				if chunks == 0 {
					chunks = 1
					out = append(out, "@@")
				}
				switch {
				case line == "":
					old, next = append(old, ""), append(next, "")
				case strings.HasPrefix(line, " "):
					old, next = append(old, line[1:]), append(next, line[1:])
					chunkArmor = chunkArmor || connectorPatchArmorLine(line[1:])
				case strings.HasPrefix(line, "-"):
					old = append(old, line[1:])
				case strings.HasPrefix(line, "+"):
					next = append(next, line[1:])
					chunkArmor = chunkArmor || connectorPatchArmorLine(line[1:])
				default:
					return connectorPatchReading{}, false
				}
				populated = true
				out = append(out, line)
				i++
			}
			if chunks == 0 || !populated {
				return connectorPatchReading{}, false
			}
			flushChunk()
		}
	}
	out = append(out, "*** End Patch")
	result.canonical = strings.Join(out, "\n")
	return result, true
}
