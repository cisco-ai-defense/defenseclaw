// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

// Package secretclient is the small trusted program Box invokes to read one
// scoped credential before it starts an agent. It never loads CLI config.
package secretclient

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/credplan"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

const usage = "usage: defenseclaw sandbox secret --credential-file FILE --id BOX_ID --port PORT --name REF\n"
const helperTokenPrefix = sandboxapi.BoxHelperTokenPrefix

// IsInvocation returns whether main should serve this internal command. A
// malformed invocation still belongs here and must not fall through to CLI.
func IsInvocation(args []string) bool {
	return len(args) >= 2 && args[0] == "sandbox" && args[1] == "secret"
}

// Run reads one private helper bearer and asks only the local main API for
// one declared secret. On failure it writes no secret or bearer to either
// stream; invalid arguments fail before any file or network access.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		_, _ = io.WriteString(stdout, usage)
		return 0
	}
	if len(args) != 8 || args[0] != "--credential-file" || args[2] != "--id" ||
		args[4] != "--port" || args[6] != "--name" {
		_, _ = io.WriteString(stderr, usage)
		return 2
	}
	file, id, portText, name := args[1], args[3], args[5], args[7]
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 || !validBoxID(id) ||
		!credplan.ValidEnvName(name) || len(name) > 128 ||
		!filepath.IsAbs(file) || filepath.Clean(file) != file ||
		filepath.Base(file) != "helper.cred" || filepath.Base(filepath.Dir(file)) != "private" ||
		filepath.Base(filepath.Dir(filepath.Dir(file))) != id {
		_, _ = io.WriteString(stderr, usage)
		return 2
	}
	value, err := fetch(file, id, port, name)
	if err != nil {
		_, _ = io.WriteString(stderr, "defenseclaw: Box secret is unavailable\n")
		return 1
	}
	if n, err := io.WriteString(stdout, value); err != nil || n != len(value) {
		_, _ = io.WriteString(stderr, "defenseclaw: Box secret output failed\n")
		return 1
	}
	return 0
}

func validBoxID(id string) bool {
	if len(id) != 15 || !strings.HasPrefix(id, "bx-") {
		return false
	}
	for _, b := range id[3:] {
		if (b < '0' || b > '9') && (b < 'a' || b > 'f') {
			return false
		}
	}
	return true
}

func helperToken(file string) (string, error) {
	// The sandbox root, id directory and private directory are all private,
	// ordinary directories. Reject a linked component before reading the
	// leaf so a custom data directory cannot redirect the trusted program.
	privateDir := filepath.Dir(file)
	idDir := filepath.Dir(privateDir)
	root := filepath.Dir(idDir)
	for _, path := range []string{privateDir, idDir, root} {
		if err := safefile.ValidatePrivateDirectory(path); err != nil {
			return "", err
		}
	}
	for path := filepath.Dir(root); ; path = filepath.Dir(path) {
		info, err := os.Lstat(path)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("Box helper path has an unavailable or linked ancestor")
		}
		if filepath.Dir(path) == path {
			break
		}
	}
	if err := safefile.ValidatePrivateFile(file); err != nil {
		return "", err
	}
	data, err := safefile.ReadRegularFileBounded(file, 128)
	if err != nil {
		return "", err
	}
	token := string(data)
	if !strings.HasPrefix(token, helperTokenPrefix) {
		return "", errors.New("invalid Box helper credential")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(token, helperTokenPrefix))
	if err != nil || len(raw) != 32 || helperTokenPrefix+base64.RawURLEncoding.EncodeToString(raw) != token {
		return "", errors.New("invalid Box helper credential")
	}
	return token, nil
}

func fetch(file, id string, port int, name string) (string, error) {
	token, err := helperToken(file)
	if err != nil {
		return "", err
	}
	q := url.Values{"id": {id}, "name": {name}}
	endpoint := fmt.Sprintf("http://127.0.0.1:%d%s?%s", port, sandboxapi.PathSecret, q.Encode())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "text/plain")
	client := &http.Client{
		Timeout:       5 * time.Second,
		Transport:     &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" ||
		!strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		return "", errors.New("Box secret source refused")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, credplan.MaxCredentialValue+1))
	if err != nil || len(data) > credplan.MaxCredentialValue || !credplan.ValidSecretValue(string(data)) ||
		strings.TrimSpace(string(data)) == "" {
		return "", errors.New("Box secret source returned an invalid value")
	}
	return string(data), nil
}
