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

package sandboxcli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// renderedPolicyReader is a daemon client that reads a sandbox's rendered
// policy (sandboxapi.Client).
type renderedPolicyReader interface {
	RenderedPolicy(ctx context.Context, name string) (*sandboxapi.RenderedPolicy, error)
}

// policyShowRendered prints `policy show --rendered --sandbox NAME`: the
// backend-native policy the sandbox runs with now, as the daemon reads it
// from the backend. Text prints each file as is (with a "# name" line
// before each when there are several); JSON prints the files with their
// formats and source.
func (a *App) policyShowRendered(ctx context.Context, o PolicyOptions) error {
	if strings.TrimSpace(o.Sandbox) == "" {
		return &ExitError{Code: 2, Err: errors.New("policy show --rendered needs --sandbox NAME: host ports, mounts and the run-as user exist only per sandbox")}
	}
	if o.Harness != "" || o.Pack != "" || o.Profile != "" || o.Copy || o.Safe || len(o.Unmask) > 0 {
		return &ExitError{Code: 2, Err: errors.New("policy show --rendered reads a sandbox's live policy; --harness, --pack, --profile, --copy, --safe and --unmask do not apply")}
	}
	api, err := a.api()
	if err != nil {
		return err
	}
	reader, ok := api.(renderedPolicyReader)
	if !ok {
		return errors.New("this sandbox service cannot show a rendered policy")
	}
	rp, err := reader.RenderedPolicy(ctx, o.Sandbox)
	if err != nil {
		var e *sandboxapi.Error
		if errors.As(err, &e) && e.Code == sandboxapi.CodeNotFound && !strings.Contains(e.Message, o.Sandbox) {
			// A daemon of a release before --rendered has no such route.
			return errors.New("the DefenseClaw daemon predates policy show --rendered; restart it so it runs this release (`defenseclaw-gateway restart`)")
		}
		return apiError(err)
	}
	if o.Output == OutputJSON {
		return writeJSON(a.IO.Out, rp)
	}
	for i, f := range rp.Files {
		if len(rp.Files) > 1 {
			if i > 0 {
				fmt.Fprintln(a.IO.Out)
			}
			fmt.Fprintln(a.IO.Out, "# "+sandboxapi.DisplayText(f.Name))
		}
		fmt.Fprint(a.IO.Out, f.Content)
		if !strings.HasSuffix(f.Content, "\n") {
			fmt.Fprintln(a.IO.Out)
		}
	}
	return nil
}
