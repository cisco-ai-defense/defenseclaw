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

package rulepackcheck

import (
	"fmt"
	"math"
	"regexp"
	"unicode/utf8"
)

// SemanticCompileCode mirrors internal/guardrail/semantic.CompileCode for
// machine-readable diagnostics and parity tests.
type SemanticCompileCode string

const (
	CompileOK                 SemanticCompileCode = "ok"
	CompileExpressionEncoding SemanticCompileCode = "expression_encoding"
	CompileExpressionSize     SemanticCompileCode = "expression_size"
	CompileSyntax             SemanticCompileCode = "syntax"
	CompileASTNodes           SemanticCompileCode = "ast_nodes"
	CompileASTDepth           SemanticCompileCode = "ast_depth"
	CompileType               SemanticCompileCode = "type"
	CompileResultType         SemanticCompileCode = "result_type"
	CompileSurface            SemanticCompileCode = "surface"
	CompileEnumDomain         SemanticCompileCode = "enum_domain"
	CompileComprehensionDepth SemanticCompileCode = "comprehension_depth"
	CompileRegexForm          SemanticCompileCode = "regex_form"
	CompileRegexDynamic       SemanticCompileCode = "regex_dynamic"
	CompileRegexSize          SemanticCompileCode = "regex_size"
	CompileRegexSyntax        SemanticCompileCode = "regex_syntax"
	CompileStaticCost         SemanticCompileCode = "static_cost"
)

// CheckSemanticExpression validates one Boolean semantic expression against
// DefenseClaw's closed CEL subset without linking cel-go, antlr4, or protobuf.
// Any unrecognized construct fails closed.
func CheckSemanticExpression(expression string) (uint64, SemanticCompileCode) {
	if !utf8.ValidString(expression) {
		return 0, CompileExpressionEncoding
	}
	if len(expression) > maxExpressionBytes ||
		utf8.RuneCountInString(expression) > maxExpressionRunes {
		return 0, CompileExpressionSize
	}

	tokens, ok := lexCEL(expression)
	if !ok {
		return 0, CompileSyntax
	}

	p := &celParser{tokens: tokens}
	root, code := p.parse()
	if code != CompileOK {
		return 0, code
	}

	if root.depth > maxExpressionDepth {
		return 0, CompileASTDepth
	}
	if p.nodes > maxExpressionNodes {
		return 0, CompileASTNodes
	}

	schema := semanticSchemaOnce()
	tc := &celTypeChecker{
		schema: schema,
		scope: map[string]celValInfo{
			"f": {
				typ:  celType{kind: KindMessage, typeName: "Facts"},
				path: "f",
			},
		},
	}
	info, code := tc.check(root, 0)
	if code != CompileOK {
		return 0, code
	}
	if info.typ.repeated || info.typ.kind != KindBool {
		return 0, CompileResultType
	}
	if info.cost > maxRuleStaticCost {
		return 0, CompileStaticCost
	}
	if info.cost == 0 {
		info.cost = 1
	}
	return info.cost, CompileOK
}

// --- Type Checker, Surface, Enum-Domain, Regex, Cost ---

type celType struct {
	kind       SemanticFieldKind // 0 for empty list element type
	typeName   string            // message or enum name
	repeated   bool
	enumDomain string // non-empty for enum values / enum lists
}

func (t celType) isBoundedScalar() bool {
	if t.repeated {
		return false
	}
	switch t.kind {
	case KindBool, KindInt64, KindString, KindEnum:
		return true
	default:
		return false
	}
}

func (t celType) baseScalarKind() SemanticFieldKind {
	if t.kind == KindEnum {
		return KindInt64
	}
	return t.kind
}

type celValInfo struct {
	typ     celType
	path    string
	strSize uint64 // known max string size in bytes (for cost estimation)
	listLen uint64 // known max list length (for cost estimation)
	cost    uint64
}

type celTypeChecker struct {
	schema *semanticSchemaData
	scope  map[string]celValInfo
}

func (tc *celTypeChecker) dottedName(n *celNode) (string, bool) {
	switch n.kind {
	case astIdent:
		return n.op, true
	case astSelect:
		prefix, ok := tc.dottedName(n.left)
		if !ok {
			return "", false
		}
		return prefix + "." + n.op, true
	default:
		return "", false
	}
}

func (tc *celTypeChecker) sizeBound(path string) uint64 {
	if v, ok := tc.schema.sizeBounds[path]; ok {
		return v
	}
	return 1
}

func (tc *celTypeChecker) check(n *celNode, compDepth int) (celValInfo, SemanticCompileCode) {
	if n == nil {
		return celValInfo{}, CompileSyntax
	}
	switch n.kind {
	case astBool:
		return celValInfo{typ: celType{kind: KindBool}, cost: 1}, CompileOK
	case astInt:
		return celValInfo{typ: celType{kind: KindInt64}, cost: 1}, CompileOK
	case astString:
		return celValInfo{
			typ:     celType{kind: KindString},
			strSize: uint64(len(n.strVal)),
			cost:    1,
		}, CompileOK
	case astIdent:
		v, ok := tc.scope[n.op]
		if !ok {
			return celValInfo{}, CompileType
		}
		v.cost = 1
		return v, CompileOK
	case astSelect:
		if full, ok := tc.dottedName(n); ok {
			if enumName, isEnum := tc.schema.enumConstants[full]; isEnum {
				return celValInfo{
					typ:  celType{kind: KindEnum, typeName: enumName, enumDomain: enumName},
					cost: 1,
				}, CompileOK
			}
		}
		op, code := tc.check(n.left, compDepth)
		if code != CompileOK {
			return celValInfo{}, code
		}
		if op.typ.repeated || op.typ.kind != KindMessage {
			return celValInfo{}, CompileType
		}
		fields, ok := tc.schema.messages[op.typ.typeName]
		if !ok {
			return celValInfo{}, CompileType
		}
		field, ok := fields[n.op]
		if !ok {
			return celValInfo{}, CompileType
		}
		nextPath := ""
		if op.path != "" {
			nextPath = op.path + "." + field.Name
		}
		res := celValInfo{
			typ: celType{
				kind:     field.Kind,
				typeName: field.TypeName,
				repeated: field.Repeated,
			},
			path: nextPath,
			cost: satAdd(op.cost, 1),
		}
		if field.Kind == KindEnum {
			res.typ.enumDomain = field.TypeName
		}
		if field.Repeated {
			res.listLen = tc.sizeBound(nextPath)
		} else if field.Kind == KindString {
			res.strSize = tc.sizeBound(nextPath)
		}
		return res, CompileOK
	case astList:
		if len(n.args) == 0 {
			return celValInfo{
				typ:     celType{repeated: true},
				listLen: 0,
				cost:    10,
			}, CompileOK
		}
		var elemType celType
		haveElem := false
		havePlain := false
		haveEnum := false
		cost := uint64(10)
		var maxStr uint64
		for _, elem := range n.args {
			ev, code := tc.check(elem, compDepth)
			if code != CompileOK {
				return celValInfo{}, code
			}
			cost = satAdd(cost, ev.cost)
			if ev.strSize > maxStr {
				maxStr = ev.strSize
			}
			if ev.typ.repeated {
				// Nested lists are not permitted in our scalar-list surface.
				return celValInfo{}, CompileSurface
			}
			if ev.typ.enumDomain != "" {
				if havePlain {
					return celValInfo{}, CompileEnumDomain
				}
				if haveEnum && elemType.enumDomain != ev.typ.enumDomain {
					return celValInfo{}, CompileEnumDomain
				}
				haveEnum = true
			} else {
				if haveEnum {
					return celValInfo{}, CompileEnumDomain
				}
				havePlain = true
			}
			if !haveElem {
				elemType = ev.typ
				haveElem = true
			} else if elemType.baseScalarKind() != ev.typ.baseScalarKind() ||
				(elemType.kind == KindMessage && elemType.typeName != ev.typ.typeName) {
				return celValInfo{}, CompileType
			}
		}
		elemType.repeated = true
		return celValInfo{
			typ:     elemType,
			listLen: uint64(len(n.args)),
			strSize: maxStr,
			cost:    cost,
		}, CompileOK
	case astUnary:
		if n.op != "!" {
			return celValInfo{}, CompileSurface
		}
		op, code := tc.check(n.left, compDepth)
		if code != CompileOK {
			return celValInfo{}, code
		}
		if op.typ.repeated || op.typ.kind != KindBool {
			return celValInfo{}, CompileType
		}
		return celValInfo{typ: celType{kind: KindBool}, cost: satAdd(op.cost, 1)}, CompileOK
	case astBinary:
		left, code := tc.check(n.left, compDepth)
		if code != CompileOK {
			return celValInfo{}, code
		}
		right, code := tc.check(n.right, compDepth)
		if code != CompileOK {
			return celValInfo{}, code
		}
		switch n.op {
		case "&&", "||":
			if left.typ.repeated || left.typ.kind != KindBool || right.typ.repeated || right.typ.kind != KindBool {
				return celValInfo{}, CompileType
			}
			return celValInfo{typ: celType{kind: KindBool}, cost: satAdd(left.cost, right.cost)}, CompileOK
		case "==", "!=":
			if !left.typ.isBoundedScalar() || !right.typ.isBoundedScalar() {
				if left.typ.repeated == right.typ.repeated &&
					left.typ.kind == right.typ.kind &&
					left.typ.typeName == right.typ.typeName {
					return celValInfo{}, CompileSurface
				}
				return celValInfo{}, CompileType
			}
			if left.typ.baseScalarKind() != right.typ.baseScalarKind() {
				return celValInfo{}, CompileType
			}
			if left.typ.enumDomain != "" || right.typ.enumDomain != "" {
				if left.typ.enumDomain != right.typ.enumDomain {
					return celValInfo{}, CompileEnumDomain
				}
			}
			opCost := uint64(1)
			if left.typ.kind == KindString {
				opCost = stringOpCost(minUint64(left.strSize, right.strSize))
			}
			return celValInfo{typ: celType{kind: KindBool}, cost: satAdd(satAdd(left.cost, right.cost), opCost)}, CompileOK
		case "in":
			if !right.typ.repeated {
				return celValInfo{}, CompileType
			}
			if !left.typ.isBoundedScalar() {
				return celValInfo{}, CompileSurface
			}
			if right.typ.kind != 0 {
				elem := right.typ
				elem.repeated = false
				if !elem.isBoundedScalar() {
					return celValInfo{}, CompileSurface
				}
				if left.typ.baseScalarKind() != elem.baseScalarKind() {
					return celValInfo{}, CompileType
				}
				if left.typ.enumDomain != "" || elem.enumDomain != "" {
					if left.typ.enumDomain != elem.enumDomain {
						return celValInfo{}, CompileEnumDomain
					}
				}
			} else if left.typ.enumDomain != "" {
				// Enum compared against empty list has no matching enum domain.
				return celValInfo{}, CompileEnumDomain
			}
			inCost := right.listLen
			if inCost == 0 {
				inCost = 1
			}
			return celValInfo{typ: celType{kind: KindBool}, cost: satAdd(satAdd(left.cost, right.cost), inCost)}, CompileOK
		default:
			return celValInfo{}, CompileSurface
		}
	case astCall:
		if n.left == nil {
			// Global function call.
			switch n.op {
			case "matches":
				if len(n.args) == 2 {
					a0, c0 := tc.check(n.args[0], compDepth)
					if c0 != CompileOK {
						return celValInfo{}, c0
					}
					a1, c1 := tc.check(n.args[1], compDepth)
					if c1 != CompileOK {
						return celValInfo{}, c1
					}
					if a0.typ.repeated || a0.typ.kind != KindString || a1.typ.repeated || a1.typ.kind != KindString {
						return celValInfo{}, CompileType
					}
					return celValInfo{}, CompileRegexForm
				}
				return celValInfo{}, CompileType
			case "protected":
				if len(n.args) < 1 || len(n.args) > 2 {
					return celValInfo{}, CompileType
				}
				target, code := tc.check(n.args[0], compDepth)
				if code != CompileOK {
					return celValInfo{}, code
				}
				if target.typ.repeated || target.typ.kind != KindMessage || target.typ.typeName != "EffectTarget" {
					return celValInfo{}, CompileType
				}
				cost := satAdd(target.cost, 1)
				if len(n.args) == 2 {
					setArg, code := tc.check(n.args[1], compDepth)
					if code != CompileOK {
						return celValInfo{}, code
					}
					if setArg.typ.repeated || setArg.typ.kind != KindString {
						return celValInfo{}, CompileType
					}
					cost = satAdd(cost, setArg.cost)
				}
				return celValInfo{
					typ:     celType{kind: KindString},
					strSize: 16,
					cost:    cost,
				}, CompileOK
			default:
				return celValInfo{}, CompileSurface
			}
		}
		// Member call: target.method(args...)
		target, code := tc.check(n.left, compDepth)
		if code != CompileOK {
			return celValInfo{}, code
		}
		switch n.op {
		case "startsWith", "endsWith", "contains":
			if len(n.args) != 1 {
				return celValInfo{}, CompileType
			}
			arg, code := tc.check(n.args[0], compDepth)
			if code != CompileOK {
				return celValInfo{}, code
			}
			if target.typ.repeated || target.typ.kind != KindString || arg.typ.repeated || arg.typ.kind != KindString {
				return celValInfo{}, CompileType
			}
			var opCost uint64
			if n.op == "contains" {
				opCost = satMul(stringOpCost(target.strSize), stringOpCost(arg.strSize))
			} else {
				opCost = stringOpCost(arg.strSize)
			}
			return celValInfo{
				typ:  celType{kind: KindBool},
				cost: satAdd(satAdd(target.cost, arg.cost), opCost),
			}, CompileOK
		case "matches":
			if len(n.args) != 1 {
				return celValInfo{}, CompileRegexForm
			}
			arg, code := tc.check(n.args[0], compDepth)
			if code != CompileOK {
				return celValInfo{}, code
			}
			if target.typ.repeated || target.typ.kind != KindString || arg.typ.repeated || arg.typ.kind != KindString {
				return celValInfo{}, CompileType
			}
			if n.args[0].kind != astString {
				return celValInfo{}, CompileRegexDynamic
			}
			pattern := n.args[0].strVal
			if len(pattern) > maxSemanticRegexBytes {
				return celValInfo{}, CompileRegexSize
			}
			if _, err := regexp.Compile(pattern); err != nil {
				return celValInfo{}, CompileRegexSyntax
			}
			opCost := satMul(stringOpCost(target.strSize), stringOpCost(uint64(len(pattern))))
			return celValInfo{
				typ:  celType{kind: KindBool},
				cost: satAdd(satAdd(target.cost, arg.cost), opCost),
			}, CompileOK
		default:
			return celValInfo{}, CompileSurface
		}
	case astComprehension:
		nextDepth := compDepth + 1
		if nextDepth > maxComprehensionDepth {
			return celValInfo{}, CompileComprehensionDepth
		}
		iter, code := tc.check(n.left, compDepth)
		if code != CompileOK {
			return celValInfo{}, code
		}
		if !iter.typ.repeated {
			return celValInfo{}, CompileType
		}
		elemType := iter.typ
		elemType.repeated = false
		elemPath := ""
		if iter.path != "" {
			elemPath = iter.path + ".@items"
		}
		elemInfo := celValInfo{
			typ:  elemType,
			path: elemPath,
		}
		if elemType.kind == KindString {
			if iter.path != "" {
				elemInfo.strSize = tc.sizeBound(elemPath)
			} else {
				elemInfo.strSize = iter.strSize
			}
		}
		saved, hadSaved := tc.scope[n.iterVar]
		tc.scope[n.iterVar] = elemInfo
		pred, code := tc.check(n.right, nextDepth)
		if hadSaved {
			tc.scope[n.iterVar] = saved
		} else {
			delete(tc.scope, n.iterVar)
		}
		if code != CompileOK {
			return celValInfo{}, code
		}
		if pred.typ.repeated || pred.typ.kind != KindBool {
			return celValInfo{}, CompileType
		}
		iterMax := iter.listLen
		if iterMax == 0 && iter.path != "" {
			iterMax = tc.sizeBound(iter.path)
		}
		stepCost := satAdd(pred.cost, 2)
		totalCost := satAdd(iter.cost, satMul(iterMax, stepCost))
		return celValInfo{typ: celType{kind: KindBool}, cost: totalCost}, CompileOK
	case astUnsupportedOp:
		// Check children first so syntax/type errors surface consistently, then fail closed on surface.
		if n.left != nil {
			if _, code := tc.check(n.left, compDepth); code != CompileOK && code != CompileSurface {
				return celValInfo{}, code
			}
		}
		if n.right != nil {
			if _, code := tc.check(n.right, compDepth); code != CompileOK && code != CompileSurface {
				return celValInfo{}, code
			}
		}
		return celValInfo{}, CompileSurface
	default:
		return celValInfo{}, CompileSurface
	}
}

func stringOpCost(bytes uint64) uint64 {
	if bytes == 0 {
		return 1
	}
	return (bytes + 9) / 10
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minUint64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

func satAdd(a, b uint64) uint64 {
	if math.MaxUint64-a < b {
		return math.MaxUint64
	}
	return a + b
}

func satMul(a, b uint64) uint64 {
	if a == 0 || b == 0 {
		return 0
	}
	if math.MaxUint64/a < b {
		return math.MaxUint64
	}
	return a * b
}

func semanticCompileReason(label string, code SemanticCompileCode) string {
	switch code {
	case CompileExpressionEncoding:
		return label + " expression must be valid UTF-8"
	case CompileExpressionSize:
		return label + " expression exceeds the size limit"
	case CompileSyntax:
		return label + " expression has invalid CEL syntax"
	case CompileASTNodes:
		return label + " expression exceeds the AST node limit"
	case CompileASTDepth:
		return label + " expression exceeds the AST depth limit"
	case CompileType:
		return label + " expression failed type checking"
	case CompileResultType:
		return label + " expression must evaluate to a Boolean value"
	case CompileSurface:
		return label + " expression uses a disallowed operator or function"
	case CompileEnumDomain:
		return label + " expression uses an invalid enum comparison"
	case CompileComprehensionDepth:
		return label + " expression exceeds the comprehension nesting limit"
	case CompileRegexForm:
		return label + " expression must call matches as a string method with one literal pattern"
	case CompileRegexDynamic:
		return label + " expression regex pattern must be a string literal"
	case CompileRegexSize:
		return label + " expression regex pattern exceeds 512 bytes"
	case CompileRegexSyntax:
		return label + " expression contains an invalid regular expression"
	case CompileStaticCost:
		return label + " expression exceeds the static cost limit"
	default:
		return fmt.Sprintf("%s expression failed validation (%s)", label, code)
	}
}
