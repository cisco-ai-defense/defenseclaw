// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

// Package avcagentid derives the AVC agent ID of an agent installation: the
// one identifier the endpoint's discovery records, inspections and events
// carry for one install of one agent product on one device, independent of
// the users who run it.
//
// The ID uses the known-agent grammar of the Cisco AI endpoint visibility
// agent, so both products name one install alike:
//
//		urn:cisco:avc:v1:cmid:<cmid>:agent_class_id:<slug>:install_location:<E(location)>
//
//	  - <cmid> is the device claim of the gateway's own Cisco cloud
//	    management token, exactly as given (cmid.go);
//	  - <slug> is the product's class slug in the visibility agent's
//	    knowledge base, chosen per install (classes.go);
//	  - <location> is the literal path of the install (locations.go), and
//	    E() percent-encodes it (Encode).
//
// The ID is attribution only. It is never an authentication or
// authorization subject: the cloud binds the device to the request's
// verified token and rejects an ID that names another device.
package avcagentid

import (
	"net/url"
	"strings"
	"unicode/utf8"
)

const (
	// URNPrefix starts every AVC agent ID.
	URNPrefix = "urn:cisco:avc:v1:cmid:"
	// ClassIDPrefix starts every agent class ID.
	ClassIDPrefix = "urn:cisco:avc:agent-class:"
	// MaxIDBytes bounds an AVC agent ID, as the telemetry registry does.
	MaxIDBytes = 1024
	// maxCMIDBytes bounds the device segment.
	maxCMIDBytes = 128
)

// Resolution is how far a runtime request's install is known.
type Resolution string

const (
	// Resolved names exactly one discovered install.
	Resolved Resolution = "resolved"
	// Ambiguous is a connector with several discovered installs and no
	// claim that picks one.
	Ambiguous Resolution = "ambiguous"
	// Unresolved is everything else: no discovered install yet, an unknown
	// product, no device ID, or a claim that matches no discovered install.
	Unresolved Resolution = "unresolved"
)

// Encode is the endpoint visibility agent's E(): the UTF-8 bytes of value,
// every byte other than an ASCII letter, a digit, '-', '.', '_' or '~'
// percent-encoded with uppercase hex digits.
func Encode(value string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(value) * 3)
	for i := 0; i < len(value); i++ {
		c := value[i]
		if unreserved(c) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&0x0f])
	}
	return b.String()
}

func unreserved(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		c == '-' || c == '.' || c == '_' || c == '~'
}

// ID builds the AVC agent ID of the install of the product slug at location
// on the device cmid. It reports false, and no ID, when any part is missing
// or malformed, or when the ID would exceed MaxIDBytes: an incomplete
// identity is never turned into an ID.
func ID(cmid, slug, location string) (string, bool) {
	cmid = NormalizeCMID(cmid)
	if cmid == "" || !validSlug(slug) || location == "" || !validLocationText(location) {
		return "", false
	}
	id := URNPrefix + cmid + ":agent_class_id:" + slug + ":install_location:" + Encode(location)
	if len(id) > MaxIDBytes {
		return "", false
	}
	return id, true
}

// ValidID reports whether id has the AVC agent ID shape this package
// produces: the prefix, a device segment, a class slug and an encoded
// location, within MaxIDBytes.
func ValidID(id string) bool {
	if len(id) > MaxIDBytes {
		return false
	}
	rest, ok := strings.CutPrefix(id, URNPrefix)
	if !ok {
		return false
	}
	cmid, rest, ok := strings.Cut(rest, ":agent_class_id:")
	if !ok || cmid == "" || NormalizeCMID(cmid) != cmid {
		return false
	}
	slug, location, ok := strings.Cut(rest, ":install_location:")
	if !ok || !validSlug(slug) || location == "" {
		return false
	}
	for i := 0; i < len(location); i++ {
		if c := location[i]; !unreserved(c) && c != '%' {
			return false
		}
	}
	_, err := url.PathUnescape(location)
	return err == nil
}

// Parse splits a valid AVC agent ID into its device segment, class slug and
// decoded install location. It reports false for an ID ValidID rejects or
// whose location does not decode to UTF-8 text.
func Parse(id string) (cmid, slug, location string, ok bool) {
	if !ValidID(id) {
		return "", "", "", false
	}
	rest := strings.TrimPrefix(id, URNPrefix)
	cmid, rest, _ = strings.Cut(rest, ":agent_class_id:")
	slug, encoded, _ := strings.Cut(rest, ":install_location:")
	decoded, err := url.PathUnescape(encoded)
	if err != nil || !utf8.ValidString(decoded) || !validLocationText(decoded) {
		return "", "", "", false
	}
	return cmid, slug, decoded, true
}

// NormalizeCMID trims a device ID and returns "" unless it is a non-empty
// token of letters, digits, '-', '.', '_' and '~' within 128 bytes. A ':'
// or '/' would break the URN's segments. Case is kept: the endpoint
// visibility agent embeds the CMID exactly as given, and AVC agent IDs are
// compared byte for byte.
func NormalizeCMID(cmid string) string {
	cmid = strings.TrimSpace(cmid)
	if cmid == "" || len(cmid) > maxCMIDBytes {
		return ""
	}
	for i := 0; i < len(cmid); i++ {
		if !unreserved(cmid[i]) {
			return ""
		}
	}
	return cmid
}

// validLocationText rejects a location with a control character; the
// literal path is otherwise kept as found.
func validLocationText(location string) bool {
	for _, r := range location {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
