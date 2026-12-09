// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"mime"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// --- consolidated from gap0457_kube_jwks_test.go ---

// kubeIssuer answers like the Kubernetes API server's service-account
// issuer: the discovery document is application/json, the key set is
// application/jwk-set+json, and a request whose Accept header does not
// allow that type is 406 Not Acceptable.
func kubeIssuer(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var accepts []string
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accepts = append(accepts, r.URL.Path+" "+r.Header.Get("Accept"))
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			if !acceptsType(r, "application/json") {
				w.WriteHeader(http.StatusNotAcceptable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": srv.URL, "jwks_uri": srv.URL + "/openid/v1/jwks"})
		case "/openid/v1/jwks":
			if !acceptsType(r, "application/jwk-set+json") {
				w.WriteHeader(http.StatusNotAcceptable)
				return
			}
			w.Header().Set("Content-Type", "application/jwk-set+json")
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{jwkOf("sa-1", "ES256", k.Public())}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &accepts
}

// acceptsType is the API server's negotiation: no Accept header, */*, or
// the media type itself.
func acceptsType(r *http.Request, want string) bool {
	h := r.Header.Get("Accept")
	if h == "" {
		return true
	}
	for _, part := range strings.Split(h, ",") {
		mt, _, err := mime.ParseMediaType(strings.TrimSpace(part))
		if err == nil && (mt == want || mt == "*/*") {
			return true
		}
	}
	return false
}

// substrate-1 GAP-0457: workload_oidc with the in-cluster service-account
// issuer never verified, because the key set was asked for with Accept:
// application/json only and the API server answers that with 406.
func TestGAP0457KeySetLoadsFromTheKubernetesServiceAccountIssuer(t *testing.T) {
	srv, accepts := kubeIssuer(t)
	ks, err := NewKeySet(KeySetOptions{Issuer: srv.URL, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	n, err := ks.Probe(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("the service-account issuer's key set did not load: %d keys, %v (requests %q)", n, err, *accepts)
	}
	d := ks.DiagnoseIssuer(context.Background())
	if d.Cause != "" || d.Keys != 1 {
		t.Fatalf("doctor's issuer check of the service-account issuer: %+v (requests %q)", d, *accepts)
	}
}

// --- consolidated from gap0744_test.go ---

// GAP-0744: a session token names the sign-in it was handed out for: its
// issue time when it has one, and its token key.
func TestGAP0744SessionNamesItsSignIn(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s, err := NewSessionSigner(key, "https://gw.example")
	if err != nil {
		t.Fatal(err)
	}
	act := SessionActor{Atespace: "eng-web", Name: "alice-1", UID: "0b0e7b4c-7d8b-4c1e-9a55-0d6b9c4b1a01"}
	iat := time.Now().Add(-time.Minute).Truncate(time.Second)
	for _, in := range []SessionSignIn{
		{Person: "https://idp#alice", IssuedAt: iat, TokenKey: "jti:0123456789abcdef0123456789abcdef"},
		{Person: "kubernetes#alice", TokenKey: "tok:0123456789abcdef0123456789abcdef"},
	} {
		tok, _, err := s.Issue(in, act, 0)
		if err != nil {
			t.Fatal(err)
		}
		got, err := s.Verify(tok)
		if err != nil || got.Person != in.Person || got.SignInKey != in.TokenKey || !got.SignInIssuedAt.Equal(in.IssuedAt) {
			t.Fatalf("%+v: session %+v %v", in, got, err)
		}
	}
	if p := (Person{Issuer: "https://idp", Subject: "alice", IssuedAt: iat, TokenKey: "clm:x"}); SignInOf(p) != (SessionSignIn{Person: "https://idp#alice", IssuedAt: iat, TokenKey: "clm:x"}) {
		t.Fatalf("SignInOf %+v", SignInOf(p))
	}
}

// --- consolidated from gap0759_test.go ---

const b64urlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

// flipSpareBit sets the lowest bit of the last char of a base64url part
// whose length leaves spare bits: the decoded bytes do not change.
func flipSpareBit(t *testing.T, part string) string {
	t.Helper()
	if len(part)%4 == 0 {
		t.Fatalf("part of length %d has no spare bits", len(part))
	}
	last := strings.IndexByte(b64urlAlphabet, part[len(part)-1])
	return part[:len(part)-1] + string(b64urlAlphabet[last^1])
}

// GAP-0759 (RV2-01): a token with no jti was keyed by the hash of its
// text, so a copy re-encoded (spare signature bits, an ES256 (r, n-s)
// signature) verified with another key and an ended token worked again.
// Every accepted encoding of one signed token now has one key.
func TestGAP0759TokenKeyIsTheSameForEveryAcceptedEncoding(t *testing.T) {
	p := newIDP(t)
	rsaKey := p.addKey(t, "r1", "RS256")
	ecKey := p.addKey(t, "e1", "ES256")
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	ks, err := NewKeySet(KeySetOptions{Issuer: p.srv.URL, HTTPClient: p.srv.Client(), Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewPersonVerifier([]PersonIssuer{{KeySet: ks, Audience: "dc-launcher"}}, clock)
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{"iss": p.srv.URL, "sub": "00u1", "aud": "dc-launcher", "exp": now.Unix() + 600, "iat": now.Unix() - 30}
	check := func(name, orig, variant string) {
		t.Helper()
		a, err := v.Verify(context.Background(), orig)
		if err != nil {
			t.Fatalf("%s: original: %v", name, err)
		}
		if !strings.HasPrefix(a.TokenKey, "clm:") {
			t.Errorf("%s: a JWT with no jti is keyed %q, want its claims hash", name, a.TokenKey)
		}
		b, err := v.Verify(context.Background(), variant)
		if err != nil {
			return // refused: the ended token stays ended
		}
		if a.TokenKey != b.TokenKey {
			t.Errorf("%s: same signed token, two keys: ending %q leaves %q working", name, a.TokenKey, b.TokenKey)
		}
	}

	rs := sign(t, rsaKey, map[string]any{"typ": "JWT", "alg": "RS256", "kid": "r1"}, claims)
	parts := strings.Split(rs, ".")
	check("RS256 spare bits", rs, parts[0]+"."+parts[1]+"."+flipSpareBit(t, parts[2]))
	check("RS256 claims spare bits", rs, parts[0]+"."+flipSpareBit(t, parts[1])+"."+parts[2])
	check("RS256 line break", rs, parts[0]+"."+parts[1][:4]+"\n"+parts[1][4:]+"."+parts[2])

	es := sign(t, ecKey, map[string]any{"typ": "JWT", "alg": "ES256", "kid": "e1"}, claims)
	parts = strings.Split(es, ".")
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	n := elliptic.P256().Params().N
	s := new(big.Int).Sub(n, new(big.Int).SetBytes(sig[32:]))
	hi := append([]byte{}, sig[:32]...)
	hi = append(hi, s.FillBytes(make([]byte, 32))...)
	pub := ecKey.Public().(*ecdsa.PublicKey)
	d := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, d[:], new(big.Int).SetBytes(hi[:32]), s) {
		t.Fatal("(r, n-s) does not verify: the probe is wrong")
	}
	check("ES256 (r, n-s)", es, parts[0]+"."+parts[1]+"."+base64.RawURLEncoding.EncodeToString(hi))
	check("ES256 spare bits", es, parts[0]+"."+parts[1]+"."+flipSpareBit(t, parts[2]))

	// The keys a token with a jti, and an opaque token, have are the ones
	// 3865df1007 wrote: no stored key of those kinds changes.
	jti := sha256.Sum256([]byte("iss\x00j-1"))
	if got := TokenKey("iss", "j-1", rs); got != "jti:"+hex.EncodeToString(jti[:16]) {
		t.Errorf("jti key changed: %q", got)
	}
	raw := sha256.Sum256([]byte("kube-static-alice"))
	if got := TokenKey(KubeIssuer, "", "kube-static-alice"); got != "tok:"+hex.EncodeToString(raw[:16]) {
		t.Errorf("opaque key changed: %q", got)
	}
}

// GAP-0759: a Kubernetes token was keyed by its text even when it carries
// a jti, and the API server's go-jose accepts it with '=' padding, spare
// bits or a line break. A JWT is keyed by its jti, else by its claims.
func TestGAP0759KubeTokenKeyIgnoresTheEncoding(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": map[string]any{"authenticated": true,
			"user": map[string]any{"username": "alice@example.com"}}})
	}))
	t.Cleanup(srv.Close)
	own := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(own, []byte("gateway-sa"), 0o600)
	now := time.Unix(1_800_000_000, 0)
	k := &KubeTokenVerifier{Server: srv.URL, TokenFile: own, HTTP: srv.Client(), Now: func() time.Time { return now }}
	key := func(tok string) Person {
		t.Helper()
		p, err := k.Verify(context.Background(), tok)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, c := range []string{
		fmt.Sprintf(`{"iat":%d,"exp":%d,"sub":"alice"}`, now.Unix()-30, now.Unix()+600),
		fmt.Sprintf(`{"iat":%d,"exp":%d,"sub":"alice","jti":"k-1"}`, now.Unix()-30, now.Unix()+600),
	} {
		for len(c)%3 != 1 { // 4 spare bits in the claims part
			c = c[:len(c)-1] + ` }`
		}
		body := base64.RawURLEncoding.EncodeToString([]byte(c))
		tok := "eyJhbGciOiJSUzI1NiJ9." + body + ".c2ln"
		want := key(tok)
		if strings.Contains(c, "k-1") {
			if want.TokenID != "k-1" || want.TokenKey != TokenKey(KubeIssuer, "k-1", "") || !strings.HasPrefix(want.TokenKey, "jti:") {
				t.Errorf("a kube token with a jti is keyed %q (jti %q)", want.TokenKey, want.TokenID)
			}
		} else if !strings.HasPrefix(want.TokenKey, "clm:") {
			t.Errorf("a kube JWT with no jti is keyed %q, want its claims hash", want.TokenKey)
		}
		for name, v := range map[string]string{
			"padding":    "eyJhbGciOiJSUzI1NiJ9." + body + "==.c2ln",
			"spare bits": "eyJhbGciOiJSUzI1NiJ9." + flipSpareBit(t, body) + ".c2ln",
			"line break": "eyJhbGciOiJSUzI1NiJ9." + body[:4] + "\n" + body[4:] + ".c2ln",
			"signature":  "eyJhbGciOiJSUzI1NiJ9." + body + ".c2lu",
		} {
			if got := key(v); got.TokenKey != want.TokenKey || !got.IssuedAt.Equal(want.IssuedAt) {
				t.Errorf("%s: kube %s variant keyed %q, want %q", c, name, got.TokenKey, want.TokenKey)
			}
		}
	}
	if p := key("kube-static-alice"); !strings.HasPrefix(p.TokenKey, "tok:") || !p.IssuedAt.IsZero() {
		t.Errorf("opaque kube token keyed %q iat %v", p.TokenKey, p.IssuedAt)
	}
}

// --- consolidated from gap0787_issuer_test.go ---

// The trusted-issuer check reads the issuer however the claims are encoded.
func TestGAP0787TokenIssuerIsLenient(t *testing.T) {
	cb := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://idp.example","sub":"a"}`))
	for _, tok := range []string{"h." + cb + ".s", " h." + cb + "==.s\n", "h." + cb[:3] + "\r\n" + cb[3:] + ".s",
		"h." + strings.NewReplacer("-", "+", "_", "/").Replace(cb) + ".s"} {
		if got := tokenIssuer(tok); got != "https://idp.example" {
			t.Errorf("tokenIssuer(%q) = %q", tok, got)
		}
	}
	for _, tok := range []string{"", "opaque", "a.b", "h.e30.s", "h." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":5}`)) + ".s"} {
		if got := tokenIssuer(tok); got != "" {
			t.Errorf("tokenIssuer(%q) = %q, want none", tok, got)
		}
	}
}

// --- consolidated from gap0787_test.go ---

// gap0787Kube is an API server whose OIDC authenticator trusts the same IdP
// as DefenseClaw and decodes leniently: it authenticates every token it is
// asked about as oidc:00u1, and counts the reviews.
func gap0787Kube(t *testing.T, now time.Time, reviews *atomic.Int64) *KubeTokenVerifier {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reviews.Add(1)
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": map[string]any{"authenticated": true,
			"user": map[string]any{"username": "oidc:00u1"}}})
	}))
	t.Cleanup(srv.Close)
	own := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(own, []byte("gateway-sa"), 0o600)
	return &KubeTokenVerifier{Server: srv.URL, TokenFile: own, HTTP: srv.Client(), Now: func() time.Time { return now }}
}

// gap0787Pad is '=' padding for a base64url part; a part that needs none
// gets "==", which go-jose trims as well.
func gap0787Pad(part string) string {
	if n := (4 - len(part)%4) % 4; n > 0 {
		return strings.Repeat("=", n)
	}
	return "=="
}

// GAP-0787 (RV3-01): a re-encoded copy of an OIDC token ('=' padding,
// spare bits, a line break, spaces) is refused by the strict parse as
// malformed, and the combined verifier handed it to the TokenReview, where
// an API server that trusts the same IdP accepted it as another person with
// another token key: an ended token worked again. A token whose claims name
// a configured issuer now stays with OIDC however it is written.
func TestGAP0787ReencodedOIDCTokenNeverFallsToKube(t *testing.T) {
	p := newIDP(t)
	rsaKey := p.addKey(t, "r1", "RS256")
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	ks, err := NewKeySet(KeySetOptions{Issuer: p.srv.URL, HTTPClient: p.srv.Client(), Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewPersonVerifier([]PersonIssuer{{KeySet: ks, Audience: "dc-launcher"}}, clock)
	if err != nil {
		t.Fatal(err)
	}
	var reviews atomic.Int64
	pv := PersonVerifiers{OIDC: v, Kube: gap0787Kube(t, now, &reviews)}
	for _, withJTI := range []bool{false, true} {
		claims := map[string]any{"iss": p.srv.URL, "sub": "00u1", "aud": "dc-launcher", "exp": now.Unix() + 600, "iat": now.Unix() - 30}
		if withJTI {
			claims["jti"] = "j-1"
		}
		tok := sign(t, rsaKey, map[string]any{"typ": "JWT", "alg": "RS256", "kid": "r1"}, claims)
		a, err := pv.Verify(context.Background(), tok)
		if err != nil || a.Kind != PersonHuman {
			t.Fatalf("jti=%v: canonical token: %+v %v", withJTI, a, err)
		}
		parts := strings.Split(tok, ".")
		variants := map[string]string{}
		for i, name := range []string{"header", "claims", "signature"} {
			with := func(part string) string {
				q := append([]string{}, parts...)
				q[i] = part
				return strings.Join(q, ".")
			}
			variants[name+" padding"] = with(parts[i] + gap0787Pad(parts[i]))
			variants[name+" line break"] = with(parts[i][:4] + "\n" + parts[i][4:])
			if len(parts[i])%4 != 0 {
				variants[name+" spare bit"] = with(flipSpareBit(t, parts[i]))
				variants[name+" spare bit and padding"] = with(flipSpareBit(t, parts[i]) + gap0787Pad(parts[i]))
			}
		}
		// go-jose strips every Unicode white-space rune, not only the
		// ASCII ones (RV4-02).
		for _, ws := range []rune{'\u00a0', '\u0085', '\u2028', '\v', '\f'} {
			q := append([]string{}, parts...)
			q[1] = parts[1][:4] + string(ws) + parts[1][4:]
			variants[fmt.Sprintf("claims %U", ws)] = strings.Join(q, ".")
		}
		variants["leading space"] = " " + tok
		variants["trailing newline"] = tok + "\n"
		if len(parts[2])%4 == 0 {
			t.Fatal("test needs a signature part with spare bits")
		}
		for name, vt := range variants {
			reviews.Store(0)
			b, err := pv.Verify(context.Background(), vt)
			if err == nil && (b.ID() != a.ID() || b.TokenKey != a.TokenKey) {
				t.Errorf("jti=%v %s: ended %s %s, copy accepted as %s %s", withJTI, name, a.ID(), a.TokenKey, b.ID(), b.TokenKey)
			}
			if n := reviews.Load(); n != 0 {
				t.Errorf("jti=%v %s: a copy of an OIDC token went to the TokenReview (%d reviews)", withJTI, name, n)
			}
		}
	}

	// A token of another issuer, a JWT the cluster issued and an opaque
	// kubeconfig token still go to the TokenReview.
	other := "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"iss":"https://kubernetes.default.svc","sub":"system:serviceaccount:ns:x","iat":%d,"exp":%d}`, now.Unix()-30, now.Unix()+600))) + ".c2ln"
	for name, tok := range map[string]string{"cluster JWT": other, "cluster JWT padded": other + "==", "opaque": "kube-static-alice"} {
		reviews.Store(0)
		got, err := pv.Verify(context.Background(), tok)
		if err != nil || got.Kind != PersonKube || reviews.Load() == 0 {
			t.Errorf("%s: want the TokenReview to decide, got %+v %v (%d reviews)", name, got, err, reviews.Load())
		}
	}
}

// --- consolidated from gap0789_test.go ---

// gap0789HighS is the (r, n-s) form of an ES256 token: the same signed
// bytes with the other valid signature.
func gap0789HighS(t *testing.T, tok string) string {
	t.Helper()
	parts := strings.Split(tok, ".")
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		t.Fatalf("not an ES256 signature: %v", err)
	}
	s := new(big.Int).Sub(elliptic.P256().Params().N, new(big.Int).SetBytes(sig[32:]))
	hi := append(append([]byte{}, sig[:32]...), s.FillBytes(make([]byte, 32))...)
	return parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(hi)
}

// GAP-0789 (RV3-02): claims that start with JSON white space verify, but
// the key re-read the token text and refused them as a JWT, so the key was
// "tok:" over the text and an ES256 (r, n-s) copy of an ended token had
// another key. The OIDC key is now over the verified claims bytes, and the
// kube key reads claims that start with white space.
func TestGAP0789LeadingSpaceClaimsAreKeyedByClaims(t *testing.T) {
	p := newIDP(t)
	ecKey := p.addKey(t, "e1", "ES256")
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	ks, err := NewKeySet(KeySetOptions{Issuer: p.srv.URL, HTTPClient: p.srv.Client(), Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewPersonVerifier([]PersonIssuer{{KeySet: ks, Audience: "dc-launcher"}}, clock)
	if err != nil {
		t.Fatal(err)
	}
	cb := []byte(fmt.Sprintf(" \n{\"iss\":%q,\"sub\":\"00u1\",\"aud\":\"dc-launcher\",\"exp\":%d,\"iat\":%d}", p.srv.URL, now.Unix()+600, now.Unix()-30))
	hb, _ := json.Marshal(map[string]any{"typ": "JWT", "alg": "ES256", "kid": "e1"})
	tok := signRaw(t, ecKey, "ES256", hb, cb)
	a, err := v.Verify(context.Background(), tok)
	if err != nil {
		t.Fatalf("claims with leading white space: %v", err)
	}
	if !strings.HasPrefix(a.TokenKey, "clm:") || a.TokenKey != TokenKey(p.srv.URL, "", tok) {
		t.Fatalf("key %q, want the claims key %q", a.TokenKey, TokenKey(p.srv.URL, "", tok))
	}
	b, err := v.Verify(context.Background(), gap0789HighS(t, tok))
	if err != nil {
		t.Fatalf("(r, n-s) copy: %v", err)
	}
	if b.TokenKey != a.TokenKey {
		t.Fatalf("(r, n-s) copy has key %q, the token %q", b.TokenKey, a.TokenKey)
	}

	// A cluster JWT whose claims start with white space: claims key too.
	var reviews atomic.Int64
	k := gap0787Kube(t, now, &reviews)
	kc := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(" {\"iss\":\"https://kubernetes.default.svc\",\"sub\":\"x\",\"iat\":%d,\"exp\":%d}", now.Unix()-30, now.Unix()+600)))
	kp, err := k.Verify(context.Background(), "eyJhbGciOiJSUzI1NiJ9."+kc+".c2ln")
	if err != nil || !strings.HasPrefix(kp.TokenKey, "clm:") || kp.IssuedAt.IsZero() {
		t.Fatalf("cluster JWT with leading white space: key %q iat %v err %v", kp.TokenKey, kp.IssuedAt, err)
	}
}

// --- consolidated from gap0793_test.go ---

// GAP-0793 (owner list p): an ES256 signature (r, s) has a second valid
// form (r, n-s). The verifier keeps both, since issuers that do not
// normalise s sign either way, so the copy of an ended token written with
// the other s must keep the ended token's key: a token end is looked up by
// person and key, so the copy is refused like the token. The key is over
// the jti or the verified claims, never the signature. This holds through
// the combined verifier too, and the copy never reaches the TokenReview.
func TestHighSES256CopyOfAnEndedTokenHasItsKey(t *testing.T) {
	p := newIDP(t)
	ecKey := p.addKey(t, "e1", "ES256")
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	ks, err := NewKeySet(KeySetOptions{Issuer: p.srv.URL, HTTPClient: p.srv.Client(), Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewPersonVerifier([]PersonIssuer{{KeySet: ks, Audience: "dc-launcher"}}, clock)
	if err != nil {
		t.Fatal(err)
	}
	var reviews atomic.Int64
	pv := PersonVerifiers{OIDC: v, Kube: gap0787Kube(t, now, &reviews)}
	for _, jti := range []string{"", "j-1"} {
		claims := map[string]any{"iss": p.srv.URL, "sub": "00u1", "aud": "dc-launcher", "exp": now.Unix() + 600, "iat": now.Unix() - 30}
		prefix := "clm:"
		if jti != "" {
			claims["jti"], prefix = jti, "jti:"
		}
		tok := sign(t, ecKey, map[string]any{"typ": "JWT", "alg": "ES256", "kid": "e1"}, claims)
		ended, err := pv.Verify(context.Background(), tok)
		if err != nil || !strings.HasPrefix(ended.TokenKey, prefix) {
			t.Fatalf("jti=%q: token %+v %v", jti, ended, err)
		}
		copyTok := gap0789HighS(t, tok)
		if copyTok == tok {
			t.Fatal("the (r, n-s) copy is the token")
		}
		got, err := pv.Verify(context.Background(), copyTok)
		if err != nil {
			t.Fatalf("jti=%q: the (r, n-s) copy no longer verifies: %v", jti, err)
		}
		if got.ID() != ended.ID() || got.TokenKey != ended.TokenKey || !got.IssuedAt.Equal(ended.IssuedAt) {
			t.Fatalf("jti=%q: ended %s %s, (r, n-s) copy %s %s", jti, ended.ID(), ended.TokenKey, got.ID(), got.TokenKey)
		}
		if reviews.Load() != 0 {
			t.Fatalf("jti=%q: the copy went to the TokenReview", jti)
		}
	}
}

// --- consolidated from gap1032_test.go ---

// GAP-1032: the exp rule of a Kubernetes JWT (GAP-0569, GAP-0587) read the
// claims with the strict base64url decoder, while the token key and issue
// time read them like the API server's go-jose does. A copy of a JWT with
// '=' padding or a Unicode white-space rune in its claims was taken for an
// opaque token: one with no exp, a non-finite exp or a past exp skipped
// the refusal and went to the TokenReview, and its answer was kept for the
// full review cache instead of ending at exp. Every encoding now goes
// through the exp rule.
func TestGAP1032ReencodedKubeTokenKeepsTheExpRule(t *testing.T) {
	var reviews atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reviews.Add(1)
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": map[string]any{"authenticated": true,
			"user": map[string]any{"username": "alice@example.com"}}})
	}))
	t.Cleanup(srv.Close)
	own := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(own, []byte("gateway-sa"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	k := &KubeTokenVerifier{Server: srv.URL, TokenFile: own, HTTP: srv.Client(), Now: func() time.Time { return now }}
	ctx := context.Background()
	const head = "eyJhbGciOiJSUzI1NiJ9"
	const sub = `"iss":"https://kubernetes.default.svc","sub":"alice"`
	// Re-encodings of one claims part that go-jose reads as the same bytes.
	encodings := func(claims string) map[string]string {
		body := base64.RawURLEncoding.EncodeToString([]byte(claims))
		return map[string]string{
			"canonical":     head + "." + body + ".c2ln",
			"padding":       head + "." + body + gap0787Pad(body) + ".c2ln",
			"no-break sp":   head + "." + body[:4] + "\u00a0" + body[4:] + ".c2ln",
			"line sep":      head + "." + body[:4] + "\u2028" + body[4:] + ".c2ln",
			"inner padding": head + "." + body[:4] + "=" + body[4:] + ".c2ln",
		}
	}

	refused := map[string]struct {
		claims string
		want   Reason
	}{
		"no exp":       {`{` + sub + `}`, ReasonClaims},
		"null exp":     {`{` + sub + `,"exp":null}`, ReasonClaims},
		"string exp":   {`{` + sub + `,"exp":"1800000600"}`, ReasonClaims},
		"huge exp":     {`{` + sub + `,"exp":1e400}`, ReasonClaims},
		"exp twice":    {`{` + sub + `,"exp":1799999990,"exp":1800000600}`, ReasonClaims},
		"past exp":     {`{` + sub + `,"exp":1799999990}`, ReasonExpired},
		"past decimal": {`{` + sub + `,"exp":1.79999999e9}`, ReasonExpired},
	}
	for name, c := range refused {
		for enc, tok := range encodings(c.claims) {
			before := reviews.Load()
			p, err := k.Verify(ctx, tok)
			if err == nil || ReasonOf(err) != c.want {
				t.Errorf("%s, %s: got %+v %v, want refused with %s", name, enc, p, err, c.want)
				continue
			}
			if reviews.Load() != before {
				t.Errorf("%s, %s: sent for review; a token refused on its exp is refused without one", name, enc)
			}
		}
	}

	// A future exp bounds the answer however the token is written, and every
	// encoding has the one key of the canonical token.
	var key string
	for enc, tok := range encodings(`{` + sub + `,"exp":1800000010}`) {
		p, err := k.Verify(ctx, tok)
		if err != nil {
			t.Fatalf("%s: future exp: %v", enc, err)
		}
		if want := time.Unix(1_800_000_010, 0); !p.Expires.Equal(want) || !p.TokenExpires.Equal(want) {
			t.Errorf("%s: Expires %v TokenExpires %v, want the token's exp %v", enc, p.Expires, p.TokenExpires, want)
		}
		if !strings.HasPrefix(p.TokenKey, "clm:") {
			t.Errorf("%s: keyed %q, want the claims key", enc, p.TokenKey)
		}
		if key == "" {
			key = p.TokenKey
		} else if p.TokenKey != key {
			t.Errorf("%s: keyed %q, another encoding %q", enc, p.TokenKey, key)
		}
	}
}

// --- consolidated from issuercheck_gap0279_test.go ---

// GAP-0279: a server that answers with errors (5xx, 429) is
// issuer_unavailable, apart from a wrong address (404: issuer_http).
func TestDiagnoseIssuerServerErrorsGAP0279(t *testing.T) {
	for code, want := range map[int]string{
		http.StatusInternalServerError: IssuerUnavailable,
		http.StatusBadGateway:          IssuerUnavailable,
		http.StatusServiceUnavailable:  IssuerUnavailable,
		http.StatusTooManyRequests:     IssuerUnavailable,
		http.StatusNotFound:            IssuerHTTP,
	} {
		srv, ca := issuerServer(t, "", 1, code)
		if d := diagnose(t, srv.URL, ca); d.Cause != want {
			t.Errorf("discovery %d: %+v, want %s", code, d, want)
		}
	}
}

// --- consolidated from kube_exp_forms_gap0587_test.go ---

// GAP-0587: the GAP-0569 exp pre-check of a Kubernetes bearer read exp as
// an integer only, so a JWT whose exp was 1799999990.0 or 1.79999999e9
// (valid NumericDates, already past) skipped it and its review answer was
// kept 30 s. Every exp form is read now, and a JWT whose exp cannot be read
// is refused. This test uses only the API that existed before the fix.
func TestKubeTokenExpFormsGAP0587(t *testing.T) {
	var reviews atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/apis/authentication.k8s.io/v1/tokenreviews" || r.Header.Get("Authorization") != "Bearer gateway-sa" {
			w.WriteHeader(403)
			return
		}
		// Like an API server within its own leeway: every token is known.
		reviews.Add(1)
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": map[string]any{"authenticated": true,
			"user": map[string]any{"username": "alice@example.com"}}})
	}))
	t.Cleanup(srv.Close)
	gw := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(gw, []byte("gateway-sa"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	k := &KubeTokenVerifier{Server: srv.URL, TokenFile: gw, HTTP: srv.Client(), Now: func() time.Time { return now }}
	ctx := context.Background()
	enc := base64.RawURLEncoding.EncodeToString
	jwt := func(claims string) string {
		return enc([]byte(`{"alg":"RS256","kid":"k"}`)) + "." + enc([]byte(claims)) + "." + enc([]byte("sig"))
	}
	const sub = `"iss":"https://kubernetes.default.svc","sub":"system:serviceaccount:ci:builder"`

	refused := map[string]struct {
		claims string
		want   Reason
	}{
		"decimal exp 10 s ago":        {`{` + sub + `,"exp":1799999990.0}`, ReasonExpired},
		"exponent exp 10 s ago":       {`{` + sub + `,"exp":1.79999999e9}`, ReasonExpired},
		"fraction exp 0.5 s ago":      {`{` + sub + `,"exp":1799999999.5}`, ReasonExpired},
		"negative exp":                {`{` + sub + `,"exp":-1}`, ReasonExpired},
		"no exp":                      {`{` + sub + `}`, ReasonClaims},
		"null exp":                    {`{` + sub + `,"exp":null}`, ReasonClaims},
		"string exp":                  {`{` + sub + `,"exp":"1800000600"}`, ReasonClaims},
		"object exp":                  {`{` + sub + `,"exp":{"v":1800000600}}`, ReasonClaims},
		"out-of-range exp":            {`{` + sub + `,"exp":1e400}`, ReasonClaims},
		"exp twice (past, then late)": {`{` + sub + `,"exp":1799999990,"exp":1800000600}`, ReasonClaims},
	}
	for name, c := range refused {
		before := reviews.Load()
		_, err := k.Verify(ctx, jwt(c.claims))
		if err == nil || ReasonOf(err) != c.want {
			t.Errorf("%s: %v, want %s", name, err, c.want)
			continue
		}
		if reviews.Load() != before {
			t.Errorf("%s: sent for review; a token refused on its exp is refused without one", name)
		}
	}

	// A decimal exp in the future is read exactly: the answer ends at it.
	p, err := k.Verify(ctx, jwt(`{`+sub+`,"exp":1800000010.5}`))
	if err != nil {
		t.Fatalf("decimal exp 10.5 s ahead: %v", err)
	}
	if want := time.Unix(1_800_000_010, 500_000_000); !p.Expires.Equal(want) {
		t.Fatalf("Expires = %v, want the token's exp %v", p.Expires, want)
	}
	// A very large exp is a token that has not expired: the review decides.
	if _, err := k.Verify(ctx, jwt(`{`+sub+`,"exp":1e300}`)); err != nil {
		t.Fatalf("exp 1e300: %v", err)
	}
	// A token that is not a JWT (its middle part is no JSON object) keeps
	// the 30 s review cache, as before.
	for _, opaque := range []string{"kube-opaque", "a.b.c", "k8s-aws-v1." + enc([]byte("https://sts.example/?Action=GetCallerIdentity"))} {
		p, err := k.Verify(ctx, opaque)
		if err != nil || !p.Expires.Equal(now.Add(kubeReviewTTL)) {
			t.Fatalf("opaque %q: %+v %v", opaque[:min(len(opaque), 12)], p, err)
		}
	}
}

// --- consolidated from person_gap0409_test.go ---

// GAP-0409: after logout a copied sign-in token worked on the admin listener
// until its exp (60 to 90 minutes on some issuers). A person sign-in is
// accepted only while it is younger than MaxPersonSignInAge, whatever its
// exp says; a CI workload token keeps its exp.
func TestPersonSignInAgeLimitGAP0409(t *testing.T) {
	p := newIDP(t)
	key := p.addKey(t, "p1", "RS256")
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	ks, err := NewKeySet(KeySetOptions{Issuer: p.srv.URL, HTTPClient: p.srv.Client(), Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewPersonVerifier([]PersonIssuer{
		{KeySet: ks, Audience: "dc-launcher"},
		{KeySet: ks, Audience: "dc-ci", Kind: PersonWorkload, Binding: WorkloadBinding{Claims: map[string]string{"repository": "acme/web"}}},
	}, clock)
	if err != nil {
		t.Fatal(err)
	}
	hdr := map[string]any{"typ": "JWT", "alg": "RS256", "kid": "p1"}
	person := func(age time.Duration) string {
		iat := now.Add(-age).Unix()
		return sign(t, key, hdr, map[string]any{"iss": p.srv.URL, "sub": "00u1", "aud": "dc-launcher",
			"iat": iat, "exp": now.Add(time.Hour).Unix(), "email": "alice@example.com"})
	}

	// Issued 20 minutes ago, exp an hour ahead: refused as expired, the
	// reason the admin listener's refusal rows count (GAP-0408).
	_, err = v.Verify(context.Background(), person(20*time.Minute))
	wantReason(t, err, ReasonExpired)

	// Issued 5 minutes ago: accepted, and it expires 10 minutes from now
	// (iat + 15m), not at its exp.
	got, err := v.Verify(context.Background(), person(5*time.Minute))
	if err != nil {
		t.Fatalf("a 5-minute-old sign-in was refused: %v", err)
	}
	if want := now.Add(10 * time.Minute); !got.Expires.Equal(want) {
		t.Fatalf("Expires = %v, want %v", got.Expires, want)
	}

	// One second inside the limit: accepted. The limit has no skew grace
	// (GAP-0569, TestPersonAndWorkloadTokensRefusedTheSecondTheyExpireGAP0569).
	if _, err := v.Verify(context.Background(), person(MaxPersonSignInAge-time.Second)); err != nil {
		t.Fatalf("a sign-in inside the age limit was refused: %v", err)
	}

	// A CI workload token issued 20 minutes ago with a valid exp: accepted.
	wl := sign(t, key, hdr, map[string]any{"iss": p.srv.URL, "sub": "repo:acme/web:ref:refs/heads/main", "aud": "dc-ci",
		"repository": "acme/web", "iat": now.Add(-20 * time.Minute).Unix(), "exp": now.Add(40 * time.Minute).Unix()})
	got, err = v.Verify(context.Background(), wl)
	if err != nil || got.Kind != PersonWorkload {
		t.Fatalf("a 20-minute-old workload token: %+v %v", got, err)
	}
	if want := now.Add(40 * time.Minute); !got.Expires.Equal(want) {
		t.Fatalf("workload Expires = %v, want its exp %v", got.Expires, want)
	}
}

// --- consolidated from session_bound_gap0588_test.go ---

func TestIssueUntilEndsAtTheBoundGAP0588(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s, err := NewSessionSigner(key, "https://defenseclaw-admin.defenseclaw-system.svc")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	s.SetClock(func() time.Time { return now })
	act := SessionActor{Atespace: "eng-web", Name: "alice-1", UID: "u-1"}

	// The RKAUTH69 shape: 3600 s asked, the bearer ends in 2.5 s. The
	// bound rounds down to a whole second.
	tok, exp, err := s.IssueUntil(SessionSignIn{Person: "oidc|alice", TokenKey: "jti:a"}, act, time.Hour, now.Add(2500*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	if want := now.Add(2 * time.Second); !exp.Equal(want) {
		t.Fatalf("exp = %v, want %v", exp, want)
	}
	if _, err := s.Verify(tok); err != nil {
		t.Fatalf("the capped token does not verify inside its life: %v", err)
	}
	now = exp
	_, err = s.Verify(tok)
	wantReason(t, err, ReasonExpired)
	now = time.Unix(1_800_000_000, 0)

	// A bound later than the ttl, or none, keeps the ttl.
	for _, bound := range []time.Time{{}, now.Add(2 * time.Hour)} {
		_, exp, err := s.IssueUntil(SessionSignIn{Person: "oidc|alice", TokenKey: "jti:a"}, act, 10*time.Minute, bound)
		if err != nil || !exp.Equal(now.Add(10*time.Minute)) {
			t.Fatalf("bound %v: exp %v %v, want the 10 m ttl", bound, exp, err)
		}
	}
	// ttl 0 is still the default, under the bound.
	if _, exp, err := s.IssueUntil(SessionSignIn{Person: "oidc|alice", TokenKey: "jti:a"}, act, 0, now.Add(time.Hour)); err != nil || !exp.Equal(now.Add(DefaultSessionLifetime)) {
		t.Fatalf("default ttl: %v %v", exp, err)
	}
	// No whole second left, or a bound already past: no token.
	for _, bound := range []time.Time{now.Add(500 * time.Millisecond), now, now.Add(-time.Minute)} {
		if tok, _, err := s.IssueUntil(SessionSignIn{Person: "oidc|alice", TokenKey: "jti:a"}, act, time.Hour, bound); !errors.Is(err, ErrSessionBound) || tok != "" {
			t.Fatalf("bound %v: token %q err %v, want ErrSessionBound", bound.Sub(now), tok, err)
		}
	}
}

func TestSessionBoundPerCallerKindGAP0588(t *testing.T) {
	end := time.Unix(1_800_000_600, 0)
	for _, kind := range []string{PersonHuman, PersonWorkload} {
		if got := (Person{Kind: kind, Expires: end}).SessionBound(); !got.Equal(end) {
			t.Fatalf("%s: SessionBound %v, want Expires %v", kind, got, end)
		}
	}
	// A Kubernetes caller's Expires is the review cache: never the bound.
	cache := time.Unix(1_800_000_030, 0)
	if got := (Person{Kind: PersonKube, Expires: cache}).SessionBound(); !got.IsZero() {
		t.Fatalf("opaque Kubernetes token: SessionBound %v, want none", got)
	}
	if got := (Person{Kind: PersonKube, Expires: cache, TokenExpires: end}).SessionBound(); !got.Equal(end) {
		t.Fatalf("Kubernetes JWT: SessionBound %v, want its exp %v", got, end)
	}
}

func TestKubeCallerCarriesItsTokenExpGAP0588(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/apis/authentication.k8s.io/v1/tokenreviews" || r.Header.Get("Authorization") != "Bearer gateway-sa" {
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": map[string]any{"authenticated": true,
			"user": map[string]any{"username": "alice@example.com", "groups": []string{"dc-devs"}}}})
	}))
	t.Cleanup(srv.Close)
	gw := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(gw, []byte("gateway-sa"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	k := &KubeTokenVerifier{Server: srv.URL, TokenFile: gw, HTTP: srv.Client(), Now: func() time.Time { return now }}
	ctx := context.Background()

	// A token with an hour left: Expires is the 30 s review cache, the
	// token's own end is TokenExpires, and SessionBound is that end.
	exp := now.Add(time.Hour)
	tok := kubeJWT(exp.Unix())
	for i := 0; i < 2; i++ { // the review, then the cached answer
		p, err := k.Verify(ctx, tok)
		if err != nil {
			t.Fatal(err)
		}
		if !p.Expires.Equal(now.Add(kubeReviewTTL)) || !p.TokenExpires.Equal(exp) || !p.SessionBound().Equal(exp) {
			t.Fatalf("verify %d: Expires %v TokenExpires %v SessionBound %v", i, p.Expires, p.TokenExpires, p.SessionBound())
		}
	}
	// An opaque token has no exp: no bound, so a session keeps its own
	// cap, never the cache time.
	p, err := k.Verify(ctx, "kube-opaque")
	if err != nil || !p.TokenExpires.IsZero() || !p.SessionBound().IsZero() {
		t.Fatalf("opaque token: %+v %v", p, err)
	}
}

// --- consolidated from token_expiry_gap0569_test.go ---

func TestActorTokenRefusedTheSecondItExpiresGAP0569(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	at := func(exp int64) string {
		return f.token(t, func(c map[string]any) { c["exp"] = f.now.Unix() + exp; c["iat"] = f.now.Unix() - 900 })
	}
	if _, err := f.v.Verify(ctx, at(1)); err != nil {
		t.Fatalf("an actor token 1 s before its exp was refused: %v", err)
	}
	for _, d := range []int64{0, -1, -30} {
		_, err := f.v.Verify(ctx, at(d))
		wantReason(t, err, ReasonExpired)
	}
	// The skew still covers an issuer whose clock runs ahead: nbf and iat
	// 30 s in the future are accepted, nbf 61 s ahead is not.
	if _, err := f.v.Verify(ctx, f.token(t, func(c map[string]any) { c["nbf"] = f.now.Unix() + 30; c["iat"] = f.now.Unix() + 30 })); err != nil {
		t.Fatalf("nbf and iat inside the skew were refused: %v", err)
	}
	_, err := f.v.Verify(ctx, f.token(t, func(c map[string]any) { c["nbf"] = f.now.Unix() + 61 }))
	wantReason(t, err, ReasonNotYetValid)
}

func TestPersonAndWorkloadTokensRefusedTheSecondTheyExpireGAP0569(t *testing.T) {
	p := newIDP(t)
	key := p.addKey(t, "p1", "RS256")
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	ks, err := NewKeySet(KeySetOptions{Issuer: p.srv.URL, HTTPClient: p.srv.Client(), Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewPersonVerifier([]PersonIssuer{
		{KeySet: ks, Audience: "dc-launcher"},
		{KeySet: ks, Audience: "dc-ci", Kind: PersonWorkload, Binding: WorkloadBinding{Claims: map[string]string{"repository": "acme/web"}}},
	}, clock)
	if err != nil {
		t.Fatal(err)
	}
	hdr := map[string]any{"typ": "JWT", "alg": "RS256", "kid": "p1"}
	ctx := context.Background()
	person := func(iat, exp time.Duration) string {
		return sign(t, key, hdr, map[string]any{"iss": p.srv.URL, "sub": "00u1", "aud": "dc-launcher",
			"iat": now.Add(iat).Unix(), "exp": now.Add(exp).Unix(), "email": "alice@example.com"})
	}
	workload := func(exp time.Duration) string {
		return sign(t, key, hdr, map[string]any{"iss": p.srv.URL, "sub": "repo:acme/web:ref:refs/heads/main", "aud": "dc-ci",
			"repository": "acme/web", "iat": now.Add(-20 * time.Minute).Unix(), "exp": now.Add(exp).Unix()})
	}
	// exp: accepted 1 s before it, refused at it and after it.
	if _, err := v.Verify(ctx, person(-5*time.Minute, time.Second)); err != nil {
		t.Fatalf("a sign-in 1 s before its exp was refused: %v", err)
	}
	if _, err := v.Verify(ctx, workload(time.Second)); err != nil {
		t.Fatalf("a workload token 1 s before its exp was refused: %v", err)
	}
	for _, d := range []time.Duration{0, -time.Second, -30 * time.Second} {
		_, err := v.Verify(ctx, person(-5*time.Minute, d))
		wantReason(t, err, ReasonExpired)
		_, err = v.Verify(ctx, workload(d))
		wantReason(t, err, ReasonExpired)
	}
	// The sign-in age limit (GAP-0409) ends the same way: 1 s inside it
	// accepted, at it and 1 s past it refused.
	if _, err := v.Verify(ctx, person(-(MaxPersonSignInAge-time.Second), time.Hour)); err != nil {
		t.Fatalf("a sign-in 1 s inside the age limit was refused: %v", err)
	}
	for _, age := range []time.Duration{MaxPersonSignInAge, MaxPersonSignInAge + time.Second} {
		_, err := v.Verify(ctx, person(-age, time.Hour))
		wantReason(t, err, ReasonExpired)
	}
}

func TestSessionTokenRefusedTheSecondItExpiresGAP0569(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s, err := NewSessionSigner(key, "https://defenseclaw-admin.defenseclaw-system.svc")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	s.SetClock(func() time.Time { return now })
	tok, exp, err := s.Issue(SessionSignIn{Person: "oidc|alice", TokenKey: "jti:a"}, SessionActor{Atespace: "eng-web", Name: "alice-1", UID: "u-1"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	now = exp.Add(-time.Second)
	if _, err := s.Verify(tok); err != nil {
		t.Fatalf("a session token 1 s before its exp was refused: %v", err)
	}
	for _, d := range []time.Duration{0, time.Second, 30 * time.Second} {
		now = exp.Add(d)
		_, err := s.Verify(tok)
		wantReason(t, err, ReasonExpired)
	}
}

// kubeJWT is a JWT-shaped bearer with an exp claim. The fake API server
// below authenticates any token, as a real one does within its own leeway
// after exp.
func kubeJWT(exp int64) string {
	enc := base64.RawURLEncoding.EncodeToString
	c, _ := json.Marshal(map[string]any{"iss": "https://kubernetes.default.svc", "sub": "system:serviceaccount:ci:builder", "exp": exp})
	return enc([]byte(`{"alg":"RS256","kid":"k"}`)) + "." + enc(c) + "." + enc([]byte("sig"))
}

func TestKubeTokenAnswerEndsAtTheTokensExpGAP0569(t *testing.T) {
	var reviews atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/apis/authentication.k8s.io/v1/tokenreviews" || r.Header.Get("Authorization") != "Bearer gateway-sa" {
			w.WriteHeader(403)
			return
		}
		reviews.Add(1)
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": map[string]any{"authenticated": true,
			"user": map[string]any{"username": "alice@example.com", "groups": []string{"dc-devs"}}}})
	}))
	t.Cleanup(srv.Close)
	gw := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(gw, []byte("gateway-sa"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	k := &KubeTokenVerifier{Server: srv.URL, TokenFile: gw, HTTP: srv.Client(), Now: func() time.Time { return now }}
	ctx := context.Background()

	exp := now.Add(10 * time.Second)
	tok := kubeJWT(exp.Unix())
	p, err := k.Verify(ctx, tok)
	if err != nil {
		t.Fatalf("a Kubernetes token 10 s before its exp was refused: %v", err)
	}
	if !p.Expires.Equal(exp) {
		t.Fatalf("Expires = %v, want the token's exp %v, not the end of the 30 s review cache", p.Expires, exp)
	}
	now = exp.Add(-time.Second)
	if _, err := k.Verify(ctx, tok); err != nil {
		t.Fatalf("1 s before its exp: %v", err)
	}
	for _, at := range []time.Time{exp, exp.Add(time.Second)} {
		now = at
		_, err := k.Verify(ctx, tok)
		wantReason(t, err, ReasonExpired)
	}
	// A token already past its exp is refused without a review, although
	// the API server, with its own leeway, would still authenticate it.
	before := reviews.Load()
	_, err = k.Verify(ctx, kubeJWT(now.Unix()-1))
	wantReason(t, err, ReasonExpired)
	if got := reviews.Load(); got != before {
		t.Fatalf("an expired token was sent for review (%d reviews, want %d)", got, before)
	}
	// A token that is not a JWT has no exp to read: its answer keeps the
	// 30 s review cache.
	p, err = k.Verify(ctx, "kube-opaque")
	if err != nil || !p.Expires.Equal(now.Add(kubeReviewTTL)) {
		t.Fatalf("opaque token: %+v %v", p, err)
	}
}

// --- consolidated from verified_gap0565_test.go ---

// TestSubstrateGAP0565RepeatedActorTokenIsNotVerifiedAgain: substrate-1
// GAP-0565. An actor sends the same token on every request; a flood of them
// was verified in full (JWS parse, claims, ECDSA) before the rate-limit
// bucket refused it, and slowed the other actors of the replica. A token
// already verified costs a digest and two map reads.
func TestSubstrateGAP0565RepeatedActorTokenIsNotVerifiedAgain(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	tok := f.token(t)
	if _, err := f.v.Verify(ctx, tok); err != nil {
		t.Fatal(err)
	}
	allocs := testing.AllocsPerRun(200, func() {
		if _, err := f.v.Verify(ctx, tok); err != nil {
			t.Fatal(err)
		}
	})
	if allocs > 4 {
		t.Fatalf("verifying a token again took %.0f allocations, want the cached checks (at most 4)", allocs)
	}
}

// A cached token is still held to its times, its actor's live state and the
// key set: expired, not live, or signed with a key removed from the pool, it
// is refused as before.
func TestSubstrateGAP0565CachedTokenKeepsEveryCheck(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	short := f.token(t, func(c map[string]any) { c["exp"] = f.now.Unix() + 60 })
	long := f.token(t)
	for _, tok := range []string{short, long} {
		if _, err := f.v.Verify(ctx, tok); err != nil {
			t.Fatal(err)
		}
	}
	f.now = f.now.Add(3 * time.Minute) // past exp + DefaultSkew; the key set is still fresh
	_, err := f.v.Verify(ctx, short)
	wantReason(t, err, ReasonExpired)
	if _, err := f.v.Verify(ctx, long); err != nil {
		t.Fatalf("the other token: %v", err)
	}

	f.actors["team-a/agent-1"] = LiveActor{UID: "uid-1", State: "SUSPENDED"}
	f.now = f.now.Add(DefaultLiveTTL + time.Second)
	if _, err := f.v.Verify(ctx, long); err == nil {
		t.Fatal("a cached token of an actor that is not live verified")
	}
	f.actors["team-a/agent-1"] = LiveActor{UID: "uid-1", State: ActorRunning}
	f.now = f.now.Add(DefaultLiveTTL + time.Second)
	if _, err := f.v.Verify(ctx, long); err != nil {
		t.Fatalf("running again: %v", err)
	}

	// A key removed from the pool stops verifying the cached token once the
	// key set is past MaxAge, as an uncached one does. (The pool keeps
	// another key: a key set with none is a failed fetch, which keeps the
	// last good keys for DefaultKeyStaleLimit.)
	f.idp.addKey(t, "k2", "ES256")
	f.idp.mu.Lock()
	delete(f.idp.keys, "k1")
	f.idp.mu.Unlock()
	f.now = f.now.Add(DefaultKeyMaxAge + time.Second)
	_, err = f.v.Verify(ctx, long)
	wantReason(t, err, ReasonUnknownKey)
}
