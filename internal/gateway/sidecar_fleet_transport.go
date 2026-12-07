// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/fleet"
)

// fleetCredentialTransportSource resolves the current Fleet transport settings
// when a request is ready to mint a credential. The reload belongs to the API
// lifetime, not to the request: a disconnect must not reject config.yaml.
func (s *Sidecar) fleetCredentialTransportSource(apiCtx context.Context, perUser bool) func(context.Context) fleet.CredentialTransportSettings {
	return func(context.Context) fleet.CredentialTransportSettings {
		if apiCtx.Err() != nil {
			return fleet.CredentialTransportSettings{}
		}
		if mgr := s.configMgr; mgr != nil {
			if perUser {
				reloadCtx, cancel := context.WithTimeout(apiCtx, time.Minute)
				err := mgr.reloadIfConfigFileChanged(reloadCtx, "api:fleet_credential_transport")
				cancel()
				if err != nil {
					return fleet.CredentialTransportSettings{}
				}
			}
			// Managed and Substrate watchers can reject a candidate while the
			// last published configuration still contains an exception.
			if mgr.configRejected() {
				return fleet.CredentialTransportSettings{}
			}
		}
		if apiCtx.Err() != nil {
			return fleet.CredentialTransportSettings{}
		}
		cfg := s.currentConfig().Fleet
		return fleet.CredentialTransportSettings{
			AllowKeyOverHTTP:  cfg.AllowKeyOverHTTP,
			TrustProxyHeaders: cfg.TrustProxyHeaders,
		}
	}
}
