// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/psparse"
)

func stripASCIIWhitespace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n', '\f', '\v':
			continue
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func decodeBase64Raw(s string, maxOut int) ([]byte, bool) {
	clean := stripASCIIWhitespace(s)
	if clean == "" || len(clean) > (maxOut*4)/3+8 {
		return nil, false
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		out, err := enc.DecodeString(clean)
		if err == nil && len(out) <= maxOut {
			return out, true
		}
	}
	return nil, false
}

func decodeBase64Literal(s string) (string, bool) {
	out, ok := decodeBase64Raw(s, MaxBodyBytes)
	if !ok || len(out) == 0 || len(out) > MaxBodyBytes {
		return "", false
	}
	if !utf8.Valid(out) || preflight(out) != StopNone {
		return "", false
	}
	return string(out), true
}

func decodeUTF16LEBase64Literal(s string) (string, bool) {
	raw, ok := decodeBase64Raw(s, MaxBodyBytes*2)
	if !ok || len(raw) == 0 || len(raw)%2 != 0 {
		return "", false
	}
	units := make([]uint16, len(raw)/2)
	for i := 0; i < len(raw); i += 2 {
		units[i/2] = uint16(raw[i]) | uint16(raw[i+1])<<8
	}
	for i := 0; i < len(units); i++ {
		u := units[i]
		if u >= 0xD800 && u <= 0xDBFF {
			if i+1 >= len(units) || units[i+1] < 0xDC00 || units[i+1] > 0xDFFF {
				return "", false
			}
			i++
		} else if u >= 0xDC00 && u <= 0xDFFF {
			return "", false
		}
	}
	runes := utf16.Decode(units)
	var b strings.Builder
	b.Grow(len(runes))
	for _, r := range runes {
		if b.Len()+utf8.RuneLen(r) > MaxBodyBytes {
			return "", false
		}
		b.WriteRune(r)
	}
	out := []byte(b.String())
	if len(out) == 0 || len(out) > MaxBodyBytes || !utf8.Valid(out) || preflight(out) != StopNone {
		return "", false
	}
	return string(out), true
}

func decodeHexLiteral(s string) (string, bool) {
	clean := stripASCIIWhitespace(s)
	if strings.HasPrefix(clean, "0x") || strings.HasPrefix(clean, "0X") {
		clean = clean[2:]
	}
	if clean == "" || len(clean)%2 != 0 || len(clean) > MaxBodyBytes*2 {
		return "", false
	}
	out, err := hex.DecodeString(clean)
	if err != nil || len(out) == 0 || len(out) > MaxBodyBytes {
		return "", false
	}
	if !utf8.Valid(out) || preflight(out) != StopNone {
		return "", false
	}
	return string(out), true
}

func sanitizeWriteData(s string) string {
	if s == "" || len(s) > MaxBodyBytes || strings.IndexByte(s, 0) >= 0 {
		return ""
	}
	return s
}

// mergeDecodedEvalPass performs at most ONE bounded second AST pass (depth < 1)
// on a statically decoded eval payload. Proved sub-operations and sub-dynamic
// entries are appended only when the second pass completes cleanly; the outer
// DynamicEval entry in *dyn is always preserved.
func mergeDecodedEvalPass(
	lang Language,
	src effects.CodeSource,
	decoded string,
	cond bool,
	depth int,
	remainingMicros uint64,
	ops *[]effects.CodeOp,
	dyn *[]effects.DynamicUse,
) {
	if depth >= 1 || decoded == "" || len(decoded) > MaxBodyBytes || remainingMicros == 0 {
		return
	}
	raw := []byte(decoded)
	if !utf8.Valid(raw) || preflight(raw) != StopNone {
		return
	}
	decodedSrc := src
	decodedSrc.Program = lang.String()
	decodedSrc.File = ""
	decodedSrc.Code = decoded
	decodedSrc.FromStdin = false

	sub := readWithTimeoutDepth(lang, decodedSrc, time.Duration(remainingMicros)*time.Microsecond, depth+1)
	if !sub.Complete {
		return
	}
	for _, op := range sub.Ops {
		op.Cond = op.Cond || cond
		*ops = append(*ops, op)
	}
	if len(sub.Dynamic) == 0 {
		return
	}
	seen := make(map[string]struct{}, len(*dyn))
	for _, d := range *dyn {
		seen[string(d.Kind)+":"+d.Primitive] = struct{}{}
	}
	for _, d := range sub.Dynamic {
		key := string(d.Kind) + ":" + d.Primitive
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		*dyn = append(*dyn, d)
	}
}

func mergeDecodedEvalCollector(
	lang Language,
	src effects.CodeSource,
	decoded string,
	cond bool,
	depth int,
	remainingMicros uint64,
	col *opCollector,
) {
	mergeDecodedEvalPass(lang, src, decoded, cond, depth, remainingMicros, &col.ops, &col.dynamic)
	if col.seenDyn == nil && len(col.dynamic) > 0 {
		col.seenDyn = make(map[string]struct{}, len(col.dynamic))
	}
	for _, d := range col.dynamic {
		col.seenDyn[string(d.Kind)+":"+d.Primitive] = struct{}{}
	}
}

// pyDecodeCall folds Python static base64/hex decoding calls.
func pyDecodeCall(name string, args pyArgs, spend func(int) bool) (pyValue, bool) {
	a0, _ := args.at(0)
	if a0.kind != pyStr || !spend(len(a0.s)) {
		return pyValue{}, false
	}
	switch name {
	case "base64.b64decode", "base64.standard_b64decode", "base64.urlsafe_b64decode", "base64.decodebytes",
		"builtins.b64decode", "builtins.urlsafe_b64decode":
		if dec, ok := decodeBase64Literal(a0.s); ok && spend(len(dec)) {
			return pyValue{kind: pyStr, raw: true, decoded: true, s: dec}, true
		}
	case "builtins.bytes.fromhex", "binascii.unhexlify":
		if dec, ok := decodeHexLiteral(a0.s); ok && spend(len(dec)) {
			return pyValue{kind: pyStr, raw: true, decoded: true, s: dec}, true
		}
	case "codecs.decode":
		enc, has := args.at(1, "encoding")
		if !has || enc.kind != pyStr {
			return pyValue{}, false
		}
		switch strings.ToLower(strings.TrimSpace(enc.s)) {
		case "hex", "hex_codec":
			if dec, ok := decodeHexLiteral(a0.s); ok && spend(len(dec)) {
				return pyValue{kind: pyStr, raw: true, decoded: true, s: dec}, true
			}
		case "base64", "base64_codec", "base_64":
			if dec, ok := decodeBase64Literal(a0.s); ok && spend(len(dec)) {
				return pyValue{kind: pyStr, raw: true, decoded: true, s: dec}, true
			}
		}
	}
	return pyValue{}, false
}

// pwshFromBase64Arg returns the static base64 string passed to
// [Convert]::FromBase64String(lit) if e is such a call.
func pwshFromBase64Arg(w *pwshWalker, e psparse.Expr, scope *pwshScope) (string, bool) {
	inv, ok := pwshUnwrapParenExpr(e).(*psparse.Invoke)
	if !ok || !inv.Static || len(inv.Args) != 1 {
		return "", false
	}
	if pwshStaticTargetType(inv.Target) != "convert" || !strings.EqualFold(inv.Name, "frombase64string") {
		return "", false
	}
	return w.evalString(inv.Args[0], scope)
}

// pwshEvalBase64Decode folds [Text.Encoding]::UTF8|ASCII|Default|Unicode.GetString([Convert]::FromBase64String(lit)).
func pwshEvalBase64Decode(w *pwshWalker, inv *psparse.Invoke, scope *pwshScope) (string, bool) {
	if inv == nil || inv.Static || len(inv.Args) != 1 || !strings.EqualFold(inv.Name, "getstring") {
		return "", false
	}
	mb, ok := pwshUnwrapParenExpr(inv.Target).(*psparse.Member)
	if !ok || !mb.Static || pwshStaticTargetType(mb.Target) != "text.encoding" {
		return "", false
	}
	enc := strings.ToLower(mb.Name)
	switch enc {
	case "utf8", "ascii", "default", "unicode":
	default:
		return "", false
	}
	lit, ok := pwshFromBase64Arg(w, inv.Args[0], scope)
	if !ok {
		if v, isVar := pwshUnwrapParenExpr(inv.Args[0]).(*psparse.Variable); isVar && !v.Splat {
			lit, ok = scope.lookupB64(strings.ToLower(v.Name), strings.ToLower(v.Scope))
		}
	}
	if !ok {
		return "", false
	}
	if enc == "unicode" {
		return decodeUTF16LEBase64Literal(lit)
	}
	return decodeBase64Literal(lit)
}

func (w *pwshWalker) mergeDecodedPass(decoded string, cond bool) {
	if decoded == "" {
		return
	}
	left := time.Until(w.deadline).Microseconds()
	if left <= 0 {
		return
	}
	mergeDecodedEvalCollector(LangPowerShell, w.src, decoded, cond, w.decodeDepth, uint64(left), w.out)
}
