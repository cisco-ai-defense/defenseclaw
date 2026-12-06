// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
)

// boxHelperTokenPrefix is distinct from the ingress binding prefix. Both
// classes are refused on every main API route except their own listener.
const boxHelperTokenPrefix = sandboxapi.BoxHelperTokenPrefix

// SandboxSecretResolver authenticates a helper bearer against one live Box,
// checks the name against that Box's credential plan, and audits the answer
// before returning its value. A missing or revoked binding returns ok=false;
// an unavailable audit sink returns an error and no value.
type SandboxSecretResolver interface {
	ResolveBoxSecret(context.Context, string, string, string) (value string, ok bool, err error)
}

// SetBoxSecretResolver installs the current OSS Box runtime's secret source.
// Detaching it waits for in-flight lookups before the runtime drops its plan.
func (a *APIServer) SetBoxSecretResolver(resolver SandboxSecretResolver) {
	if a == nil {
		return
	}
	a.boxSecretsMu.Lock()
	a.boxSecrets = resolver
	a.boxSecretsMu.Unlock()
}

func writeSandboxSecretNotFound(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.Error(w, "not found", http.StatusNotFound)
}

func (a *APIServer) requestUsesMasterAsBoxHelper(r *http.Request) bool {
	if a.scannerCfg == nil || a.scannerCfg.Gateway.Token == "" {
		return false
	}
	token, ok := sandboxBearer(r)
	return ok && constantTimeStringMatch(token, a.scannerCfg.Gateway.Token)
}

func (a *APIServer) handleSandboxSecret(w http.ResponseWriter, r *http.Request) {
	// Only tokenAuth can admit this route. Keep a second check here so a
	// future caller mounting the inner router alone cannot expose values.
	if r.Method != http.MethodGet || !connector.IsLoopback(r) || !soleBoxHelperBearer(r) ||
		a.requestUsesMasterAsBoxHelper(r) {
		writeSandboxSecretNotFound(w)
		return
	}
	q, parseErr := url.ParseQuery(r.URL.RawQuery)
	if parseErr != nil || len(r.URL.RawQuery) > 256 || len(q) != 2 || len(q["id"]) != 1 || len(q["name"]) != 1 ||
		len(q.Get("id")) > 64 || len(q.Get("name")) > 128 || q.Get("id") == "" || q.Get("name") == "" {
		writeSandboxSecretNotFound(w)
		return
	}
	token, _ := sandboxBearer(r)
	a.boxSecretsMu.RLock()
	resolver := a.boxSecrets
	if resolver == nil {
		a.boxSecretsMu.RUnlock()
		writeSandboxSecretNotFound(w)
		return
	}
	value, ok, err := resolver.ResolveBoxSecret(r.Context(), token, q.Get("id"), q.Get("name"))
	a.boxSecretsMu.RUnlock()
	if err != nil {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "secret source unavailable", http.StatusServiceUnavailable)
		return
	}
	if !ok || value == "" {
		writeSandboxSecretNotFound(w)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = io.WriteString(w, value)
}

// soleBoxHelperBearer permits precisely one Authorization bearer. A master
// token in another slot, or a helper token echoed in a header or URL, makes
// the request ineligible even if the helper bearer itself is valid.
func soleBoxHelperBearer(r *http.Request) bool {
	token, ok := sandboxBearer(r)
	if !ok || !isCanonicalBoxHelperToken(token) ||
		r.Header.Get("X-DefenseClaw-Token") != "" || r.Header.Get("X-DC-Auth") != "" ||
		r.Header.Get(routeTokenHeader) != "" || r.Header.Get("Cookie") != "" ||
		sandboxCredentialOutsideAuthorizationExceptMaster(r, "") {
		return false
	}
	return true
}

func requestCarriesBoxHelperCredential(r *http.Request, configuredMaster string) bool {
	for name, values := range r.Header {
		if containsBoxHelperCredentialHeaderName(name) {
			return true
		}
		for _, value := range values {
			if configuredMaster != "" && constantTimeStringMatch(bearerValue(value), configuredMaster) {
				continue
			}
			if containsBoxHelperCredential(value) {
				return true
			}
		}
	}
	return containsBoxHelperCredential(r.Host) || containsBoxHelperCredential(r.RequestURI) ||
		containsBoxHelperCredential(r.URL.Path) || containsBoxHelperCredential(r.URL.RawPath) ||
		containsBoxHelperCredential(r.URL.RawQuery)
}

func authorizationCarriesForeignSandboxCredential(r *http.Request, configuredMaster string) bool {
	for _, value := range r.Header.Values("Authorization") {
		if configuredMaster != "" && constantTimeStringMatch(bearerValue(value), configuredMaster) {
			continue
		}
		if containsMainAPISecretCredential(value) {
			return true
		}
	}
	return false
}

func bearerValue(value string) string {
	value = strings.TrimSpace(value)
	if scheme, rest, ok := strings.Cut(value, " "); ok && strings.EqualFold(scheme, "Bearer") {
		return strings.TrimSpace(rest)
	}
	return value
}

func containsBoxHelperCredential(s string) bool {
	if containsCanonicalBoxHelperToken(s) {
		return true
	}
	if strings.Contains(s, "%") {
		if decoded, err := url.PathUnescape(s); err == nil && containsCanonicalBoxHelperToken(decoded) {
			return true
		}
	}
	if decoded, ok := basicDecodedValue(s); ok && containsCanonicalBoxHelperToken(decoded) {
		return true
	}
	return false
}

func isCanonicalBoxHelperToken(token string) bool {
	if len(token) != len(boxHelperTokenPrefix)+43 || !strings.HasPrefix(token, boxHelperTokenPrefix) {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(token[len(boxHelperTokenPrefix):])
	return err == nil && len(raw) == 32 &&
		boxHelperTokenPrefix+base64.RawURLEncoding.EncodeToString(raw) == token
}

func boxHelperTokenChar(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

func containsCanonicalBoxHelperToken(s string) bool {
	for offset := 0; offset < len(s); {
		i := strings.Index(s[offset:], boxHelperTokenPrefix)
		if i < 0 {
			return false
		}
		offset += i
		after := s[offset+len(boxHelperTokenPrefix):]
		if len(after) >= 43 && isCanonicalBoxHelperToken(s[offset:offset+len(boxHelperTokenPrefix)+43]) &&
			(len(after) == 43 || !boxHelperTokenChar(after[43])) {
			return true
		}
		offset += len(boxHelperTokenPrefix)
	}
	return false
}

// HTTP canonicalizes header names and may change the case of a token that
// appears in a name. Match its shape there without decoding its bytes.
func containsBoxHelperCredentialHeaderName(name string) bool {
	lower := strings.ToLower(name)
	for offset := 0; offset < len(lower); {
		i := strings.Index(lower[offset:], boxHelperTokenPrefix)
		if i < 0 {
			return false
		}
		offset += i
		after := name[offset+len(boxHelperTokenPrefix):]
		if len(after) >= 43 {
			valid := true
			for j := 0; j < 43; j++ {
				valid = valid && boxHelperTokenChar(after[j])
			}
			if valid && (len(after) == 43 || !boxHelperTokenChar(after[43])) {
				return true
			}
		}
		offset += len(boxHelperTokenPrefix)
	}
	return false
}

// The main API refuses a binding credential carried outside Authorization.
// A bare prefix in ordinary text is not a credential; ingress retains its
// broader claim scanner because its listener accepts only binding traffic.
func containsMainAPISecretCredential(s string) bool {
	if containsBindingTokenShape(s) || containsBoxHelperCredential(s) {
		return true
	}
	if strings.Contains(s, "%") {
		if decoded, err := url.PathUnescape(s); err == nil && containsBindingTokenShape(decoded) {
			return true
		}
	}
	if decoded, ok := basicDecodedValue(s); ok && containsBindingTokenShape(decoded) {
		return true
	}
	return false
}

func containsMainAPISecretCredentialHeaderName(name string) bool {
	return containsBindingTokenShape(strings.ToLower(name)) || containsBoxHelperCredentialHeaderName(name)
}

func containsBindingTokenShape(s string) bool {
	for offset := 0; offset < len(s); {
		i := strings.Index(s[offset:], sandboxauth.TokenPrefix)
		if i < 0 {
			return false
		}
		offset += i
		after := s[offset+len(sandboxauth.TokenPrefix):]
		if len(after) >= 43 {
			valid := true
			for j := 0; j < 43; j++ {
				valid = valid && boxHelperTokenChar(after[j])
			}
			if valid && (len(after) == 43 || !boxHelperTokenChar(after[43])) {
				return true
			}
		}
		offset += len(sandboxauth.TokenPrefix)
	}
	return false
}

func containsCredentialPrefix(s, prefix string) bool {
	if strings.Contains(s, prefix) {
		return true
	}
	if strings.Contains(s, "%") {
		if decoded, err := url.PathUnescape(s); err == nil && strings.Contains(decoded, prefix) {
			return true
		}
	}
	if decoded, ok := basicDecodedValue(s); ok && strings.Contains(decoded, prefix) {
		return true
	}
	return false
}

func basicDecodedValue(s string) (string, bool) {
	parts := strings.Fields(s)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Basic") {
		return "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(parts[1])
	return string(decoded), err == nil
}

// apiRequestIDMiddleware owns correlation IDs before the API auth chain.
// A Box helper is not allowed to choose an audit correlation ID, including
// when its credential is smuggled in a client request-ID header. The ordinary
// client-ID contract for other requests remains intact.
func apiRequestIDMiddleware(next http.Handler, configuredMaster string) http.Handler {
	inner := requestIDMiddleware(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		unsafeID := false
		for _, header := range clientRequestIDHeaders {
			for _, value := range r.Header.Values(header) {
				unsafeID = unsafeID || containsMainAPISecretCredential(value)
			}
		}
		if r.URL.Path == sandboxapi.PathSecret || unsafeID ||
			requestCarriesBoxHelperCredential(r, configuredMaster) {
			// Keep the presented headers intact for the auth guards. Dropping
			// the client ID here would turn a credential smuggled in that
			// header into an otherwise authorized request.
			id := mintRequestID()
			w.Header().Set(RequestIDHeader, id)
			next.ServeHTTP(w, r.WithContext(ContextWithRequestID(r.Context(), id)))
			return
		}
		inner.ServeHTTP(w, r)
	})
}
