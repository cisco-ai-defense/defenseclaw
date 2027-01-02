// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"strings"

	"github.com/odvcencio/gotreesitter"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

func (e *perlExtractor) handleLWPSimpleGet(args []*gotreesitter.Node, scope *constScope, cond bool, line int, trustedModule bool) {
	if len(args) < 1 {
		return
	}
	u, ok := e.evalString(args[0], scope, 0)
	if !ok || u == "" {
		return
	}
	if !trustedModule && !isHTTPURL(u) {
		return
	}
	e.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
}

func (e *perlExtractor) handleLWPSimpleStore(args []*gotreesitter.Node, scope *constScope, cond bool, line int, trustedModule bool) {
	if len(args) < 2 {
		return
	}
	u, uOK := e.evalString(args[0], scope, 0)
	if uOK && u != "" && (trustedModule || isHTTPURL(u)) {
		e.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
	} else if !trustedModule {
		return
	}
	if f, fOK := e.evalString(args[1], scope, 0); fOK && f != "" {
		e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: f, Cond: cond, Line: line})
	}
}

func (e *perlExtractor) walkMethodCall(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	var invocant, methodNode *gotreesitter.Node
	var argContainer []*gotreesitter.Node

	for i, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		switch n.FieldNameForChild(i, e.lang) {
		case "invocant":
			invocant = c
		case "method":
			methodNode = c
		case "arguments":
			argContainer = append(argContainer, c)
		}
	}

	args := e.flattenCallArgs(argContainer)

	// Walk invocant and arguments for nested sinks.
	if invocant != nil {
		e.walk(invocant, scope, cond, inScopeCond, depth+1)
	}
	for _, a := range args {
		e.walk(a, scope, cond, inScopeCond, depth+1)
	}

	if invocant == nil || methodNode == nil {
		return
	}
	method := nodeText(methodNode, e.srcBytes)
	line := e.nodeLine(n)

	// IO::Socket::INET->new(...) (and IO::Socket::IP / IO::Socket::SSL).
	if method == "new" && e.isSocketClass(invocant) {
		e.handleSocketNew(args, scope, cond, line)
		return
	}

	// LWP::UserAgent / HTTP::Tiny method calls.
	clientKind := e.identifyHTTPClient(invocant, scope)
	switch method {
	case "get", "post", "put", "delete", "head", "patch", "post_form":
		if len(args) >= 1 {
			if u, ok := e.evalString(args[0], scope, 0); ok && u != "" {
				if clientKind != "" || isHTTPURL(u) {
					e.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
				}
			}
		}

	case "mirror":
		if len(args) >= 2 {
			u, uOK := e.evalString(args[0], scope, 0)
			if uOK && u != "" && (clientKind != "" || isHTTPURL(u)) {
				e.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
				if f, fOK := e.evalString(args[1], scope, 0); fOK && f != "" {
					e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: f, Cond: cond, Line: line})
				}
			} else if clientKind != "" {
				if f, fOK := e.evalString(args[1], scope, 0); fOK && f != "" {
					e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: f, Cond: cond, Line: line})
				}
			}
		}

	case "request":
		e.handleHTTPRequest(clientKind, args, scope, cond, line)
	}
}

func (e *perlExtractor) isSocketClass(n *gotreesitter.Node) bool {
	if n == nil {
		return false
	}
	t := n.Type(e.lang)
	if t != "bareword" && t != "package" {
		return false
	}
	switch nodeText(n, e.srcBytes) {
	case "IO::Socket::INET", "IO::Socket::IP", "IO::Socket::SSL":
		return true
	}
	return false
}

func (e *perlExtractor) handleSocketNew(args []*gotreesitter.Node, scope *constScope, cond bool, line int) {
	if len(args) == 0 {
		return
	}
	// Single positional arg: IO::Socket::INET->new("evil.com:4444") or hashref.
	if len(args) == 1 {
		if args[0].Type(e.lang) == "anonymous_hash_expression" {
			args = e.flattenCallArgs(namedChildren(args[0]))
		} else {
			if host, ok := e.evalString(args[0], scope, 0); ok && host != "" {
				e.col.addOp(effects.CodeOp{Kind: effects.CodeOpNetConnect, Host: host, Cond: cond, Line: line})
			}
			return
		}
	}

	var peerHost, peerPort string
	for i := 0; i+1 < len(args); i += 2 {
		key, ok := e.evalString(args[i], scope, 0)
		if !ok {
			continue
		}
		switch key {
		case "PeerAddr", "PeerHost":
			if v, ok := e.evalString(args[i+1], scope, 0); ok && v != "" {
				peerHost = v
			}
		case "PeerPort":
			if v, ok := e.evalStringOrNumber(args[i+1], scope, 0); ok && v != "" {
				peerPort = v
			}
		}
	}
	if peerHost == "" {
		return
	}
	host := peerHost
	if peerPort != "" && !hostHasPort(peerHost) {
		if strings.Contains(peerHost, ":") && !strings.HasPrefix(peerHost, "[") {
			host = "[" + peerHost + "]:" + peerPort
		} else {
			host = peerHost + ":" + peerPort
		}
	}
	e.col.addOp(effects.CodeOp{
		Kind: effects.CodeOpNetConnect,
		Host: host,
		Cond: cond,
		Line: line,
	})
}

func hostHasPort(h string) bool {
	if strings.HasPrefix(h, "[") {
		return strings.Contains(h, "]:")
	}
	// Single colon indicates host:port; multiple colons without brackets is bare IPv6.
	return strings.Count(h, ":") == 1
}

func (e *perlExtractor) httpClientConstructor(n *gotreesitter.Node) (string, bool) {
	if n == nil || n.Type(e.lang) != "method_call_expression" {
		return "", false
	}
	var invocant, methodNode *gotreesitter.Node
	for i, c := range n.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		switch n.FieldNameForChild(i, e.lang) {
		case "invocant":
			invocant = c
		case "method":
			methodNode = c
		}
	}
	if invocant == nil || methodNode == nil || nodeText(methodNode, e.srcBytes) != "new" {
		return "", false
	}
	switch nodeText(invocant, e.srcBytes) {
	case "LWP::UserAgent", "HTTP::Tiny":
		return nodeText(invocant, e.srcBytes), true
	}
	return "", false
}

func (e *perlExtractor) httpRequestConstructorURL(n *gotreesitter.Node, scope *constScope) (string, bool) {
	if n == nil || n.Type(e.lang) != "method_call_expression" {
		return "", false
	}
	var invocant, methodNode *gotreesitter.Node
	var argContainer []*gotreesitter.Node
	for i, c := range n.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		switch n.FieldNameForChild(i, e.lang) {
		case "invocant":
			invocant = c
		case "method":
			methodNode = c
		case "arguments":
			argContainer = append(argContainer, c)
		}
	}
	if invocant == nil || methodNode == nil {
		return "", false
	}
	if nodeText(invocant, e.srcBytes) != "HTTP::Request" || nodeText(methodNode, e.srcBytes) != "new" {
		return "", false
	}
	args := e.flattenCallArgs(argContainer)
	if len(args) < 2 {
		return "", false
	}
	return e.evalString(args[1], scope, 0)
}

func (e *perlExtractor) identifyHTTPClient(invocant *gotreesitter.Node, scope *constScope) string {
	if invocant == nil {
		return ""
	}
	switch invocant.Type(e.lang) {
	case "method_call_expression":
		if cls, ok := e.httpClientConstructor(invocant); ok {
			return cls
		}
	case "scalar":
		if name, ok := e.scalarVarName(invocant); ok {
			if target, ok := scope.lookupAlias(name); ok {
				if target == "LWP::UserAgent" || target == "HTTP::Tiny" {
					return target
				}
			}
		}
	}
	return ""
}

func (e *perlExtractor) handleHTTPRequest(clientKind string, args []*gotreesitter.Node, scope *constScope, cond bool, line int) {
	if len(args) == 0 {
		return
	}
	// HTTP::Tiny style: $http->request("GET", "https://...", ...)
	if len(args) >= 2 {
		if u, ok := e.evalString(args[1], scope, 0); ok && u != "" {
			if clientKind == "HTTP::Tiny" || isHTTPURL(u) {
				e.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
				return
			}
		}
	}

	// LWP::UserAgent style: $ua->request(HTTP::Request->new(GET => "https://..."))
	arg0 := args[0]
	switch arg0.Type(e.lang) {
	case "method_call_expression":
		if u, ok := e.httpRequestConstructorURL(arg0, scope); ok && u != "" {
			e.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
		}
	case "scalar":
		if name, ok := e.scalarVarName(arg0); ok {
			if target, ok := scope.lookupAlias(name); ok && strings.HasPrefix(target, "HTTP::Request:") {
				u := strings.TrimPrefix(target, "HTTP::Request:")
				if u != "" {
					e.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
				}
			}
		}
	case "function_call_expression", "ambiguous_function_call_expression":
		// HTTP::Request::Common helpers: GET("https://..."), POST("https://...")
		var fn string
		var subArgs []*gotreesitter.Node
		for i, c := range arg0.Children() {
			if c == nil || !c.IsNamed() {
				continue
			}
			if arg0.FieldNameForChild(i, e.lang) == "function" || c.Type(e.lang) == "function" {
				fn = nodeText(c, e.srcBytes)
			} else {
				subArgs = append(subArgs, c)
			}
		}
		switch fn {
		case "GET", "POST", "PUT", "DELETE", "HEAD", "PATCH":
			flat := e.flattenCallArgs(subArgs)
			if len(flat) >= 1 {
				if u, ok := e.evalString(flat[0], scope, 0); ok && u != "" {
					if clientKind != "" || isHTTPURL(u) {
						e.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
					}
				}
			}
		}
	}
}

func isHTTPURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}
