// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/configwrite"
	fleetmanager "github.com/defenseclaw/defenseclaw/internal/fleet/manager"
)

func TestFleetCredentialTransportReload(t *testing.T) {
	for _, tc := range []struct {
		key, forwardedProto string
	}{
		{key: "allow_key_over_http"},
		{key: "trust_proxy_headers", forwardedProto: "https"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			fixture := newSidecarV8BootstrapFixture(t, 9, "")
			token := rand.Text()
			t.Setenv("DCLAW_FLEET_API_TOKEN", token)
			t.Setenv("DCLAW_FLEET_TENANT_TOKENS", "")
			t.Setenv("DCLAW_MQTT_BROKER_URL", "")
			raw := []byte(fmt.Sprintf("config_version: 9\ndata_dir: %q\ngateway:\n  api_port: %d\nfleet:\n  enabled: true\n  %s: true\n", fixture.dataDir, freePort(t), tc.key))
			if err := os.WriteFile(fixture.configPath, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.LoadRuntimeV8File(fixture.configPath)
			if err != nil {
				t.Fatal(err)
			}
			s := fixture.sidecar
			s.publishConfig(cfg)
			if bound, err := s.BootstrapObservabilityRuntime(t.Context(), fixture.configPath, raw); err != nil || !bound {
				t.Fatalf("bootstrap = %t, %v", bound, err)
			}
			mgr := newConfigManagerWithSnapshot(fixture.configPath, cfg, fixture.logger, s.health,
				s.observabilityV8ActivePlanDigest(), s.applyConfigReloadSnapshot)
			mgr.bindInitialObservabilityV8Plan(s.observabilityV8ActivePlan())
			s.configMgr = mgr
			if err := mgr.Reload(t.Context(), "test_startup"); err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- s.runAPI(ctx) }()
			t.Cleanup(func() {
				cancel()
				select {
				case <-done:
				case <-time.After(10 * time.Second):
					t.Error("gateway API did not stop")
				}
			})
			deadline := time.NewTimer(10 * time.Second)
			defer deadline.Stop()
			tick := time.NewTicker(10 * time.Millisecond)
			defer tick.Stop()
			for s.health.Snapshot().API.State != StateRunning {
				select {
				case <-deadline.C:
					t.Fatalf("gateway API did not start: %+v", s.health.Snapshot().API)
				case <-tick.C:
				}
			}

			client := &http.Client{Timeout: 10 * time.Second}
			defer client.CloseIdleConnections()
			register := func(id int) (int, bool, string, error) {
				body := fmt.Sprintf(`{"tenant_id":1,"fleet_id":1,"device_id":%d}`, id)
				req, err := http.NewRequestWithContext(ctx, http.MethodPost,
					"http://"+apiListenAddr(cfg)+"/api/v1/fleet/devices", strings.NewReader(body))
				if err != nil {
					return 0, false, "", err
				}
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-Requested-With", "XMLHttpRequest")
				req.Header.Set("X-DefenseClaw-Client", "true")
				req.Header.Set("Authorization", "Bearer "+token)
				if tc.forwardedProto != "" {
					req.Header.Set("X-Forwarded-Proto", tc.forwardedProto)
				}
				resp, err := client.Do(req)
				if err != nil {
					return 0, false, "", err
				}
				defer resp.Body.Close()
				var result struct {
					Key   string `json:"device_key"`
					Error string `json:"error"`
				}
				err = json.NewDecoder(resp.Body).Decode(&result)
				return resp.StatusCode, len(result.Key) == 64, result.Error, err
			}
			expect := func(id, want int) {
				t.Helper()
				status, key, reason, err := register(id)
				if err != nil || status != want || key != (want == http.StatusCreated) ||
					(want == http.StatusForbidden && reason != "key_delivery_requires_tls") {
					t.Errorf("registration %d: status=%d key=%t reason=%q err=%v; want status=%d", id, status, key, reason, err, want)
				}
			}
			save := func(value bool) {
				t.Helper()
				result, err := configwrite.Apply(ctx, fixture.configPath,
					[]configwrite.Change{{Path: "fleet." + tc.key, Value: value}},
					configwrite.Options{Actor: "cli:test"})
				if err != nil || len(result.RestartRequired) != 0 {
					t.Fatalf("save fleet.%s=%t: restart=%v err=%v", tc.key, value, result.RestartRequired, err)
				}
			}

			expect(1, http.StatusCreated)
			save(false)
			// No watcher is running in this fixture. The next request must
			// enforce the saved setting even before a file event is processed.
			expect(2, http.StatusForbidden)
			rotateKey := func(want int) {
				t.Helper()
				path := fmt.Sprintf("/api/v1/fleet/devices/%d/rotate-key", fleetmanager.ComposeID(1, 1, 1))
				req, err := http.NewRequestWithContext(ctx, http.MethodPost,
					"http://"+apiListenAddr(cfg)+path, strings.NewReader("{}"))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("X-Requested-With", "XMLHttpRequest")
				req.Header.Set("X-DefenseClaw-Client", "true")
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer "+token)
				if tc.forwardedProto != "" {
					req.Header.Set("X-Forwarded-Proto", tc.forwardedProto)
				}
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				var result struct {
					Key   string `json:"device_key"`
					Error string `json:"error"`
				}
				if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
					t.Fatal(err)
				}
				if resp.StatusCode != want ||
					(want == http.StatusForbidden && result.Error != "key_delivery_requires_tls") ||
					(want == http.StatusOK && len(result.Key) != 64) {
					t.Fatalf("rotate status=%d key=%t reason=%q want=%d", resp.StatusCode, result.Key != "", result.Error, want)
				}
			}
			rotateKey(http.StatusForbidden)
			save(true)
			expect(3, http.StatusCreated)
			rotateKey(http.StatusOK)

			// Also exercise the ordinary ConfigManager reload before the
			// request, as when the existing watcher has already applied it.
			save(false)
			if err := mgr.Reload(ctx, "test_file_event"); err != nil {
				t.Fatal(err)
			}
			expect(4, http.StatusForbidden)
			save(true)
			if err := mgr.Reload(ctx, "test_file_event"); err != nil {
				t.Fatal(err)
			}
			expect(5, http.StatusCreated)

			// A rejected config must not preserve the previous TLS exception.
			if err := configwrite.WriteFileDurable(fixture.configPath, []byte("fleet: ["), 0o600); err != nil {
				t.Fatal(err)
			}
			expect(6, http.StatusForbidden)
			if err := configwrite.WriteFileDurable(fixture.configPath, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			expect(7, http.StatusCreated)

			// Run registrations while the config writer and manager replace
			// snapshots. Requests spanning an edit can see either generation.
			start := make(chan struct{})
			var requests sync.WaitGroup
			for worker := range 4 {
				requests.Go(func() {
					<-start
					for i := range 8 {
						status, key, reason, err := register(100 + worker*8 + i)
						if err != nil || (status != http.StatusCreated && status != http.StatusForbidden) ||
							key != (status == http.StatusCreated) ||
							(status == http.StatusForbidden && reason != "key_delivery_requires_tls") {
							t.Errorf("concurrent registration: status=%d key=%t reason=%q err=%v", status, key, reason, err)
						}
					}
				})
			}
			defer requests.Wait()
			close(start)
			for i := range 4 {
				save(i%2 != 0)
				if err := mgr.Reload(ctx, "test_concurrent"); err != nil {
					t.Fatal(err)
				}
			}
			requests.Wait()
			save(false)
			expect(8, http.StatusForbidden)
		})
	}
}
