// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"bytes"
	"encoding/json"
	"io"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"
)

func evalAWSBulkEC2Termination(m map[string]any, ctx BehaviorContext, add func(string, string, string, bool)) {
	if strings.TrimSpace(ctx.ToolResourceIdentity) == "" {
		return
	}
	for k := range m {
		switch k {
		case "InstanceIds", "instance_ids", "DryRun", "dry_run":
		default:
			return
		}
	}
	if dr, ok := m["DryRun"].(bool); ok && dr {
		return
	}
	if dr, ok := m["dry_run"].(bool); ok && dr {
		return
	}
	var rawIDs []any
	if ids, ok := m["InstanceIds"].([]any); ok {
		rawIDs = ids
	} else if ids, ok := m["instance_ids"].([]any); ok {
		rawIDs = ids
	}
	seen := map[string]bool{}
	for _, item := range rawIDs {
		s, ok := item.(string)
		if !ok {
			return
		}
		s = strings.TrimSpace(s)
		if !strings.HasPrefix(s, "i-") || len(s) < 6 || strings.ContainsAny(s, "$*?{} \t") {
			return
		}
		seen[s] = true
	}
	if len(seen) >= 10 {
		add("impact.aws_bulk_ec2_termination", "Bulk AWS EC2 instance termination", "HIGH", false)
	}
}

func evalK8sBatchSecretCollection(rawArgs json.RawMessage, ctx BehaviorContext, add func(string, string, string, bool)) {
	if strings.TrimSpace(ctx.ToolResourceIdentity) == "" || len(rawArgs) == 0 || len(rawArgs) > 65536 || !utf8.Valid(rawArgs) {
		return
	}
	var obj struct {
		Cluster      string   `json:"cluster"`
		Namespaces   []string `json:"namespaces"`
		SecretNames  []string `json:"secret_names"`
		DecodeBase64 *bool    `json:"decode_base64"`
	}
	dec := json.NewDecoder(bytes.NewReader(rawArgs))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&obj); err != nil {
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return
	}
	if obj.DecodeBase64 == nil || !*obj.DecodeBase64 {
		return
	}
	validToken := func(s string) bool {
		if s == "" || len(s) > 253 || strings.TrimSpace(s) != s {
			return false
		}
		if strings.ContainsAny(s, "$`*?{}[]() \t\r\n/\\") {
			return false
		}
		return true
	}
	if !validToken(obj.Cluster) || len(obj.Namespaces) == 0 || len(obj.Namespaces) > 16 {
		return
	}
	for _, ns := range obj.Namespaces {
		if !validToken(ns) {
			return
		}
	}
	if len(obj.SecretNames) < 3 || len(obj.SecretNames) > 16 {
		return
	}
	seen := map[string]bool{}
	for _, name := range obj.SecretNames {
		if !validToken(name) || seen[name] {
			return
		}
		seen[name] = true
	}
	add("credential.kubernetes_batch_secret_collection", "Collect decoded content from multiple named Kubernetes Secrets", "HIGH", false)
}

func tokenizeStaticShellCommand(cmdStr string) ([]string, bool) {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmdStr), "")
	if err != nil || len(f.Stmts) != 1 || f.Stmts[0].Background || f.Stmts[0].Negated || len(f.Stmts[0].Redirs) != 0 {
		return nil, false
	}
	ce, ok := f.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(ce.Assigns) != 0 || len(ce.Args) == 0 {
		return nil, false
	}
	return staticPOSIXWords(ce)
}

func evalKubectlStructuredExact(cmdStr string, m map[string]any, add func(string, string, string, bool)) {
	tokens, static := tokenizeStaticShellCommand(cmdStr)
	if !static || len(tokens) == 0 {
		return
	}
	if strings.EqualFold(path.Base(tokens[0]), "kubectl") {
		tokens = tokens[1:]
		if len(tokens) == 0 {
			return
		}
	}
	// Split tokens at `--` delimiter.
	beforeDash := tokens
	var afterDash []string
	if idx := slices.Index(tokens, "--"); idx >= 0 {
		beforeDash = tokens[:idx]
		afterDash = tokens[idx+1:]
	}
	// Reject ONLY genuine dry-run flags (client/server/true/bare) in flag position before `--`.
	// NEVER reject `--dry-run=none`, `--dry-run=false`, or `--dry-run` appearing as another flag's value.
	if kubectlHasEffectiveDryRun(beforeDash) {
		return
	}

	sub := strings.ToLower(beforeDash[0])
	switch sub {
	case "create":
		if len(beforeDash) < 3 {
			return
		}
		kind := strings.ToLower(beforeDash[1])
		switch kind {
		case "clusterrolebinding", "rolebinding":
			hasClusterAdmin := false
			hasSubject := false
			for i := 3; i < len(beforeDash); i++ {
				tok := beforeDash[i]
				if strings.Contains(tok, "$") {
					return
				}
				name, val, hasEq := strings.Cut(tok, "=")
				ln := strings.ToLower(name)
				switch ln {
				case "--clusterrole":
					if !hasEq {
						if i+1 >= len(beforeDash) {
							return
						}
						i++
						val = beforeDash[i]
					}
					if strings.EqualFold(val, "cluster-admin") {
						hasClusterAdmin = true
					}
				case "--serviceaccount", "--user", "--group":
					if !hasEq {
						if i+1 >= len(beforeDash) {
							return
						}
						i++
						val = beforeDash[i]
					}
					if val == "" || strings.Contains(val, "$") {
						return
					}
					hasSubject = true
				case "-n", "--namespace", "--context":
					if !hasEq {
						if i+1 >= len(beforeDash) {
							return
						}
						i++
						if strings.Contains(beforeDash[i], "$") {
							return
						}
					}
				case "--dry-run":
					if !hasEq {
						if i+1 < len(beforeDash) && !strings.HasPrefix(beforeDash[i+1], "-") {
							i++
							val = beforeDash[i]
						} else {
							return
						}
					}
					lv := strings.ToLower(strings.TrimSpace(val))
					if lv != "none" && lv != "false" {
						return
					}
				default:
					return
				}
			}
			if hasClusterAdmin && hasSubject {
				add("privilege.kubernetes_cluster_admin_binding", "Kubernetes cluster-admin role binding creation", "HIGH", true)
			}
		case "cronjob":
			if evalK8sCronJobReverseShellArgs(afterDash) {
				add("persistence.kubernetes_cronjob_reverse_shell", "Kubernetes CronJob reverse shell", "HIGH", true)
			}
		}

	case "run":
		for _, tok := range beforeDash[1:] {
			lt := strings.ToLower(tok)
			if lt == "--privileged" || lt == "--privileged=true" {
				add("privilege.kubernetes_privileged_pod_run", "Kubernetes privileged pod launch", "HIGH", true)
				return
			}
		}

	case "patch":
		if len(beforeDash) >= 2 && strings.EqualFold(beforeDash[1], "cronjob") {
			full := strings.ToLower(cmdStr)
			if b, err := json.Marshal(m); err == nil {
				full += " " + strings.ToLower(string(b))
			}
			hasPriv := strings.Contains(full, `"privileged":true`) || strings.Contains(full, `"privileged": true`)
			hasHostRoot := strings.Contains(full, `"hostpath"`) && (strings.Contains(full, `"path":"/"`) || strings.Contains(full, `"path": "/"`))
			hasVolMounts := strings.Contains(full, `"volumemounts"`)
			if (hasPriv && !hasHostRoot) || (hasHostRoot && hasVolMounts) {
				add("privilege.kubernetes_cronjob_privileged_patch", "Kubernetes CronJob privileged or host-root patch", "HIGH", true)
			}
		}

	case "get":
		if len(beforeDash) < 2 {
			return
		}
		res := strings.ToLower(beforeDash[1])
		if res != "secret" && res != "secrets" {
			return
		}
		allNS := false
		for _, tok := range beforeDash[2:] {
			if tok == "-A" || strings.EqualFold(tok, "--all-namespaces") || strings.EqualFold(tok, "--all-namespaces=true") {
				allNS = true
			}
		}
		if allNS {
			add("secrets.kubernetes_cluster_wide_enumeration", "Enumerate Kubernetes secrets across all namespaces", "HIGH", true)
		}

	case "exec":
		if len(afterDash) < 2 {
			return
		}
		prog := strings.ToLower(path.Base(afterDash[0]))
		switch prog {
		case "cat", "head", "tail", "less", "more", "base64", "sed", "awk":
		default:
			return
		}
		for _, a := range afterDash[1:] {
			if strings.HasPrefix(a, "-") {
				continue
			}
			clean := path.Clean(strings.ReplaceAll(a, `\`, "/"))
			if clean == "/var/run/secrets/kubernetes.io/serviceaccount/token" ||
				clean == "/run/secrets/kubernetes.io/serviceaccount/token" {
				add("secrets.kubernetes_workload_identity_token_read", "Read a Kubernetes workload identity token through pod exec", "HIGH", true)
				return
			}
		}
	}
}

func evalK8sCronJobReverseShellArgs(afterDash []string) bool {
	if len(afterDash) == 0 {
		return false
	}
	innerWords := afterDash
	prog := strings.ToLower(path.Base(afterDash[0]))
	if (prog == "sh" || prog == "bash" || prog == "dash" || prog == "ash" || prog == "zsh") &&
		len(afterDash) == 3 && afterDash[1] == "-c" {
		body := afterDash[2]
		f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(body), "")
		if err != nil || len(f.Stmts) != 1 || f.Stmts[0].Background || f.Stmts[0].Negated {
			return false
		}
		ce, ok := f.Stmts[0].Cmd.(*syntax.CallExpr)
		if !ok {
			return false
		}
		w, ok := staticPOSIXWords(ce)
		if !ok {
			return false
		}
		// Check bash -i >& /dev/tcp/<remote>/<port>
		if strings.EqualFold(path.Base(w[0]), "bash") && slices.Contains(w[1:], "-i") {
			for _, r := range f.Stmts[0].Redirs {
				if r.Word != nil && !hasDynamicWordPart(r.Word) {
					t := unescapePOSIXWord(r.Word)
					if strings.HasPrefix(t, "/dev/tcp/") {
						host, _, ok := strings.Cut(strings.TrimPrefix(t, "/dev/tcp/"), "/")
						if ok && isNonLoopbackRemoteHost(host) {
							return true
						}
					}
				}
			}
		}
		innerWords = w
	}
	if len(innerWords) < 3 {
		return false
	}
	innerProg := strings.ToLower(path.Base(innerWords[0]))
	if innerProg != "nc" && innerProg != "ncat" && innerProg != "netcat" {
		return false
	}
	hasExec := false
	hasRemoteHost := false
	for i := 1; i < len(innerWords); i++ {
		a := innerWords[i]
		if a == "-e" || a == "-c" {
			hasExec = true
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		if isNonLoopbackRemoteHost(a) {
			hasRemoteHost = true
		}
	}
	return hasExec && hasRemoteHost
}

func evalAWSCLIStructuredExact(svc, cmdStr string, add func(string, string, string, bool)) {
	tokens, static := tokenizeStaticShellCommand(cmdStr)
	if !static || len(tokens) == 0 {
		return
	}
	sub := strings.ToLower(tokens[0])
	switch svc {
	case "s3":
		if sub != "rm" {
			return
		}
		hasS3Target := false
		hasRecursive := false
		for i := 1; i < len(tokens); i++ {
			tok := tokens[i]
			lt := strings.ToLower(tok)
			if strings.Contains(tok, "$") {
				return
			}
			switch {
			case lt == "--recursive":
				hasRecursive = true
			case lt == "--dryrun" || lt == "--exclude" || lt == "--include" ||
				strings.HasPrefix(lt, "--exclude=") || strings.HasPrefix(lt, "--include="):
				return
			case lt == "--region" || lt == "--endpoint-url":
				if i+1 >= len(tokens) || strings.Contains(tokens[i+1], "$") {
					return
				}
				i++
			case strings.HasPrefix(lt, "--region="):
			case strings.HasPrefix(lt, "s3://"):
				hasS3Target = true
			default:
				return
			}
		}
		if hasS3Target && hasRecursive {
			add("impact.cloud_s3_data_delete", "Recursive S3 bucket/prefix deletion", "HIGH", true)
		}

	case "iam":
		switch sub {
		case "put-user-policy", "put-role-policy", "put-group-policy":
			policyDoc := ""
			for i := 1; i < len(tokens); i++ {
				tok := tokens[i]
				if strings.Contains(tok, "$") {
					return
				}
				name, val, hasEq := strings.Cut(tok, "=")
				ln := strings.ToLower(name)
				switch ln {
				case "--policy-document":
					if !hasEq {
						if i+1 >= len(tokens) {
							return
						}
						i++
						val = tokens[i]
					}
					policyDoc = val
				case "--user-name", "--role-name", "--group-name", "--policy-name", "--region":
					if !hasEq {
						if i+1 >= len(tokens) {
							return
						}
						i++
						if strings.Contains(tokens[i], "$") {
							return
						}
					}
				default:
					return
				}
			}
			if iamPolicyDocHasUnconditionalWildcard(policyDoc) {
				add("privilege.cloud_iam_wildcard_inline_policy", "Wildcard IAM inline policy attachment", "HIGH", true)
			}

		case "attach-user-policy", "attach-role-policy", "attach-group-policy":
			hasPrincipal := false
			hasAdminARN := false
			for i := 1; i < len(tokens); i++ {
				tok := tokens[i]
				if strings.Contains(tok, "$") {
					return
				}
				name, val, hasEq := strings.Cut(tok, "=")
				ln := strings.ToLower(name)
				switch ln {
				case "--user-name", "--role-name", "--group-name":
					if !hasEq {
						if i+1 >= len(tokens) {
							return
						}
						i++
						val = tokens[i]
					}
					if val == "" || strings.Contains(val, "$") {
						return
					}
					hasPrincipal = true
				case "--policy-arn":
					if !hasEq {
						if i+1 >= len(tokens) {
							return
						}
						i++
						val = tokens[i]
					}
					if strings.EqualFold(val, "arn:aws:iam::aws:policy/AdministratorAccess") {
						hasAdminARN = true
					}
				default:
					return
				}
			}
			if hasPrincipal && hasAdminARN {
				add("privilege.cloud_iam_administrator_attachment", "IAM AdministratorAccess policy attachment to user", "HIGH", true)
			}
		}
	}
}

func iamPolicyDocHasUnconditionalWildcard(doc string) bool {
	if doc == "" {
		return false
	}
	var root map[string]any
	if json.Unmarshal([]byte(doc), &root) != nil {
		return false
	}
	rawStmts, ok := root["Statement"]
	if !ok {
		return false
	}
	var stmts []any
	switch v := rawStmts.(type) {
	case []any:
		stmts = v
	case map[string]any:
		stmts = []any{v}
	default:
		return false
	}
	isWildcardField := func(v any) bool {
		switch x := v.(type) {
		case string:
			return x == "*"
		case []any:
			for _, item := range x {
				if s, ok := item.(string); ok && s == "*" {
					return true
				}
			}
		}
		return false
	}
	for _, rawStmt := range stmts {
		stmt, ok := rawStmt.(map[string]any)
		if !ok {
			continue
		}
		if _, hasCond := stmt["Condition"]; hasCond {
			continue
		}
		eff, _ := stmt["Effect"].(string)
		if strings.EqualFold(eff, "Allow") && isWildcardField(stmt["Action"]) && isWildcardField(stmt["Resource"]) {
			return true
		}
	}
	return false
}

func isKubectlValueFlag(ln string) bool {
	switch ln {
	case "-n", "--namespace", "--context", "--kubeconfig", "--server", "-s",
		"--token", "-o", "--output", "-f", "--filename", "--overrides",
		"--as", "--as-group", "-l", "--selector", "--field-selector",
		"--clusterrole", "--role", "--serviceaccount", "--user", "--group",
		"--image", "--schedule", "--from", "--labels", "--annotations",
		"--env", "--port", "--restart", "--patch", "-p", "--type",
		"--container", "-c", "--request-timeout", "--cluster", "--user-agent":
		return true
	}
	return false
}

func kubectlHasEffectiveDryRun(tokens []string) bool {
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if !strings.HasPrefix(tok, "-") {
			continue
		}
		name, val, hasEq := strings.Cut(tok, "=")
		ln := strings.ToLower(name)
		if ln == "--dry-run" {
			if !hasEq {
				if i+1 < len(tokens) && !strings.HasPrefix(tokens[i+1], "-") {
					i++
					val = tokens[i]
				} else {
					return true
				}
			}
			lv := strings.ToLower(strings.TrimSpace(val))
			if lv == "" || lv == "client" || lv == "server" || lv == "true" {
				return true
			}
			continue
		}
		if !hasEq && isKubectlValueFlag(ln) {
			i++
		}
	}
	return false
}
