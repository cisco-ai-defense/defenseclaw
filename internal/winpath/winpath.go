// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

// Package winpath holds the Win32 name rules every path reader shares: the
// effect resolver (internal/effects), the path facts (internal/actionfacts)
// and the gateway's opened-path reading. It is one copy, so two readers can
// never read one Windows spelling as two files (rel-1-0-10:GAP-2410: the
// effect resolver refused the spellings the path facts read). Pure text: it
// never reads the file system and never asks runtime.GOOS.
package winpath

import (
	"net"
	"strings"
)

// TrimmedName is a path name as Win32 keeps it. Trailing periods and spaces
// are removed from the last name only (a path that ends in a separator has an
// empty last name). In any other name only the periods of a name that ends in
// a period go, so a trailing space stays part of the folder name (a file below
// "x \" is not a file below "x"), and a name of three or more periods is a
// valid folder name, kept.
func TrimmedName(name string, last bool) string {
	switch {
	case last:
		return strings.TrimRight(name, ". ")
	case len(name) >= 3 && strings.Trim(name, ".") == "":
		return name
	}
	return strings.TrimRight(name, ".")
}

// OpenedName is one name of a Windows path spelled as the file Win32 opens
// for it (rel-1-0-10:GAP-1060, GAP-1075):
//   - the trailing dots and spaces Win32 strips (TrimmedName), except in a
//     path with the exact extended-length prefix \\?\ (verbatim), which Win32
//     does not normalize;
//   - the default data stream of the last name (name::$DATA in any case, and
//     the empty stream name: a trailing colon) is the file itself; in a
//     verbatim path the suffix with trailing dots or spaces is read as the
//     file too (Win32 opens it or rejects it, never another file);
//   - the index alias of a folder (dir::$INDEX_ALLOCATION,
//     dir:$I30:$INDEX_ALLOCATION, any case) is the folder itself.
//
// A named stream (file:name, file:name:$DATA) is another stream and stays as
// written. A dot segment or a name that would trim to nothing (or to a dot
// segment) is kept as written. relativeFirst marks the first name of a
// relative path, whose trailing colon is a PowerShell drive (HKCU:), kept.
func OpenedName(name string, last, verbatim, relativeFirst bool) string {
	if name == "" || name == "." || name == ".." {
		return name
	}
	trimmed := name
	if !verbatim {
		trimmed = TrimmedName(name, last)
	}
	if trimmed == "" || trimmed == "." || trimmed == ".." {
		return name
	}
	base := PreStreamName(trimmed)
	if base == "" || base == trimmed {
		return trimmed
	}
	stream := strings.ToUpper(trimmed[len(base):])
	switch {
	case last && (stream == "::$DATA" || stream == ":" && !relativeFirst):
		return base
	case last && verbatim && strings.TrimRight(stream, ". ") == "::$DATA":
		return base
	case stream == "::$INDEX_ALLOCATION" || stream == ":$I30:$INDEX_ALLOCATION":
		return base
	}
	return trimmed
}

// PreStreamName is a name without its stream part: the text before its first
// colon.
func PreStreamName(name string) string {
	if index := strings.IndexByte(name, ':'); index >= 0 {
		return name[:index]
	}
	return name
}

// LocalHost reports a server name of a Windows share that is this machine:
// localhost (or a name under .localhost), a loopback address (also in the
// ipv6-literal.net share spelling), or the machine name hostname returns.
// The admin share of such a name (\\localhost\c$) opens the drive path.
func LocalHost(host string, hostname func() (string, error)) bool {
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return true
	}
	// An IPv6 literal is spelled with dashes and a reserved domain in a
	// share name (::1 is 0--1.ipv6-literal.net).
	if literal, ok := strings.CutSuffix(strings.ToLower(host), ".ipv6-literal.net"); ok {
		host = strings.ReplaceAll(literal, "-", ":")
	}
	if address := net.ParseIP(host); address != nil {
		return address.IsLoopback()
	}
	if hostname == nil {
		return false
	}
	name, err := hostname()
	return err == nil && name != "" && strings.EqualFold(host, name)
}
