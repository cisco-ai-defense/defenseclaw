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

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/defenseclaw/defenseclaw/internal/cliusage"
	"io"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/defenseclaw/defenseclaw/internal/cli/substratecli/api"
	"github.com/defenseclaw/defenseclaw/internal/cli/substratecli/safetext"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/substrate/fleet"
	"github.com/defenseclaw/defenseclaw/internal/substrate/setup"
)

// substrateExitUnreachable is the exit code of status and verify when the
// cluster or the Substrate API could not be reached (exit-codes.md): retry
// later, there is no document.
const substrateExitUnreachable = 75

// substrateInstallNamespace is the documented namespace of the DefenseClaw
// chart; setup, verify, doctor and status default to it.
const substrateInstallNamespace = "defenseclaw-system"

// substrateClusterFlags say how an administrator reads the cluster: with
// kubectl, the SubstrateInstall file and their own cloud credentials.
type substrateClusterFlags struct {
	kubeconfig  string
	kubeContext string
	namespace   string
	substrateNS string
	installFile string
	configFile  string
	// managedAtespaces is the chart's managedAtespaces (openfga_grants).
	managedAtespaces []string
	// fleetContexts are the kubectl contexts of the other clusters whose
	// issuers issuer_unique compares (empty: every other context of the
	// kubeconfig; "none": this cluster only).
	fleetContexts []string
	timeout       time.Duration
	// everyone lists every person's agents with the administrator's
	// DefenseClaw sign-in, for the policy_conflict count (GAP-0398); nil
	// where it is not read (doctor has its own policy_conflict row).
	everyone func(context.Context) ([]api.Actor, error)
}

// addKube adds the flags that say how to read the cluster with kubectl.
func (f *substrateClusterFlags) addKube(cmd *cobra.Command) {
	fl := cmd.Flags()
	fl.StringVar(&f.kubeconfig, "kubeconfig", "", "kubectl configuration file (default: kubectl's own)")
	fl.StringVar(&f.kubeContext, "kube-context", "", "kubectl context to use")
	fl.StringVar(&f.namespace, "namespace", substrateInstallNamespace, "namespace DefenseClaw is installed in")
	fl.StringVar(&f.substrateNS, "substrate-namespace", "ate-system", "namespace Agent Substrate runs in")
	fl.StringVar(&f.installFile, "install-file", "", "the SubstrateInstall file you gave ate-setup (the callout and router settings are read from it)")
	fl.StringVar(&f.configFile, "config", "", "DefenseClaw config.yaml (default: read from the cluster)")
	fl.StringSliceVar(&f.managedAtespaces, "managed-atespaces", nil, "the chart's managedAtespaces, where DefenseClaw must be an editor (comma-separated)")
	fl.StringSliceVar(&f.fleetContexts, "fleet-contexts", nil, "kubectl contexts of the other clusters whose actor token issuer must differ from this one's (default: every other context in the kubeconfig; none: this cluster only)")
	fl.DurationVar(&f.timeout, "timeout", 30*time.Second, "give up on the cluster after this long")
}

// substrateKubectl runs kubectl; tests replace it.
var substrateKubectl = func(ctx context.Context, f *substrateClusterFlags, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "kubectl", kubectlArgs(f, args...)...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, errors.New("kubectl is not installed or not on PATH")
		}
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(firstLineOf(msg))
	}
	return out.Bytes(), nil
}

func firstLineOf(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

type kubeList struct {
	Items []kubeItem `json:"items"`
}

type kubeItem struct {
	Kind     string `json:"kind"`
	Metadata struct {
		Name   string            `json:"name"`
		Labels map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec struct {
		Replicas       *int   `json:"replicas"`
		HolderIdentity string `json:"holderIdentity"`
		// A ClusterTrustBundle's signer and PEM bundle.
		SignerName  string `json:"signerName"`
		TrustBundle string `json:"trustBundle"`
		Template    struct {
			Spec struct {
				Containers []struct {
					Name  string `json:"name"`
					Image string `json:"image"`
				} `json:"containers"`
				// The gateway's relay-ca volume names the relay CA Secret.
				Volumes []struct {
					Name   string `json:"name"`
					Secret *struct {
						SecretName string `json:"secretName"`
					} `json:"secret"`
				} `json:"volumes"`
			} `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
	Status struct {
		ReadyReplicas int `json:"readyReplicas"`
	} `json:"status"`
	Data map[string]string `json:"data"`
}

func kubeGetList(ctx context.Context, f *substrateClusterFlags, args ...string) ([]kubeItem, error) {
	raw, err := substrateKubectl(ctx, f, append(args, "-o", "json")...)
	if err != nil {
		return nil, err
	}
	var l kubeList
	if err := json.Unmarshal(raw, &l); err != nil {
		return nil, fmt.Errorf("kubectl answered something this version does not read: %w", err)
	}
	return l.Items, nil
}

// collectFleet reads what fleet.Observed and the status report need from
// the cluster with kubectl and from the SubstrateInstall file. A failure to
// reach the cluster is returned as errClusterUnreachable.
type errClusterUnreachable struct{ err error }

func (e *errClusterUnreachable) Error() string {
	return "the cluster could not be reached: " + e.err.Error() + ". Check your kubectl access (kubectl get ns) and retry"
}
func (e *errClusterUnreachable) Unwrap() error { return e.err }

func collectFleet(ctx context.Context, f *substrateClusterFlags) (fleet.Observed, fleet.Report, error) {
	var o fleet.Observed
	var r fleet.Report
	if f.installFile == "" {
		return o, r, cliusage.WithExitCode(errors.New("give the SubstrateInstall file you gave ate-setup with --install-file FILE: the callout and router settings are read from it"), 2)
	}
	install, err := os.ReadFile(f.installFile)
	if err != nil {
		return o, r, cliusage.WithExitCode(fmt.Errorf("cannot read the install file: %w", err), 2)
	}
	settings, err := setup.InstallSettings(install)
	if err != nil {
		return o, r, cliusage.WithExitCode(err, 2)
	}
	cctx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()
	name := f.kubeContext
	if name == "" {
		out, err := substrateKubectl(cctx, f, "config", "current-context")
		if err != nil {
			return o, r, &errClusterUnreachable{err}
		}
		name = strings.TrimSpace(string(out))
	}
	o.ClusterName, o.Namespace, o.SubstrateNamespace = name, f.namespace, f.substrateNS
	o.SupportedVersions = config.DefaultSubstrateSupportedVersions

	// The install settings.
	o.ExtprocService = settings[setup.KeyExtprocService]
	o.OpenAPPA = strings.EqualFold(settings[setup.KeyOpenAPPA], "true")
	for _, c := range strings.Split(settings[setup.KeyIngressClients], ",") {
		if c = strings.TrimSpace(c); c != "" {
			o.IngressClients = append(o.IngressClients, c)
		}
	}
	if v, ok := settings[setup.KeyExtprocBodyOptIn]; ok {
		b := strings.EqualFold(v, "true")
		o.BodyOptIn = &b
	}
	o.CalloutPort = 9443
	if i := strings.LastIndexByte(o.ExtprocService, ':'); i >= 0 {
		if p, err := strconv.Atoi(o.ExtprocService[i+1:]); err == nil {
			o.CalloutPort = p
		}
	}

	// The release namespace.
	rawNS, err := substrateKubectl(cctx, f, "get", "namespace", f.namespace, "-o", "json")
	if err != nil {
		return o, r, &errClusterUnreachable{err}
	}
	var nsItem kubeItem
	if json.Unmarshal(rawNS, &nsItem) == nil {
		o.NamespaceLabels = nsItem.Metadata.Labels
		if o.NamespaceLabels == nil {
			o.NamespaceLabels = map[string]string{}
		}
	}

	// Workloads, the lease, the store state and the config.
	relayCASecret := setup.DefaultRelayCASecret
	loads, err := kubeGetList(cctx, f, "get", "deployments,statefulsets", "-n", f.namespace)
	if err != nil {
		return o, r, &errClusterUnreachable{err}
	}
	for _, it := range loads {
		desired := 1
		if it.Spec.Replicas != nil {
			desired = *it.Spec.Replicas
		}
		rep := fleet.Replicas{Desired: desired, Ready: it.Status.ReadyReplicas}
		n := it.Metadata.Name
		switch {
		case strings.HasSuffix(n, "gateway-leader"):
			r.Health.Leader.Ready = rep.Ready > 0
			r.Health.Leader.Desired = rep.Desired
		case strings.HasSuffix(n, "controller"):
			r.Health.Controller = fleet.Controller(rep)
		case strings.HasSuffix(n, "callout"):
			r.Health.Callout.Desired, r.Health.Callout.Ready = rep.Desired, rep.Ready
		case strings.HasSuffix(n, "gateway"):
			r.Health.Gateway = rep
			relayCASecret = relayCASecretOf(it, relayCASecret)
		}
	}
	if leases, err := kubeGetList(cctx, f, "get", "leases.coordination.k8s.io", "-n", f.namespace); err == nil {
		for _, l := range leases {
			if strings.Contains(l.Metadata.Name, "gateway-leader") && l.Spec.HolderIdentity != "" {
				r.Health.Leader.LeaseHeld = true
			}
		}
	}
	cms, _ := kubeGetList(cctx, f, "get", "configmaps", "-n", f.namespace)
	for _, c := range cms {
		if strings.HasSuffix(c.Metadata.Name, "store-state") {
			if st, err := setup.ParseStoreState(c.Data); err == nil && st != nil {
				r.Health.Leader.StoreSchema = st.SchemaVersion
			}
		}
	}
	cfgText := ""
	if f.configFile != "" {
		b, err := os.ReadFile(f.configFile)
		if err != nil {
			return o, r, cliusage.WithExitCode(fmt.Errorf("cannot read the config file: %w", err), 2)
		}
		cfgText = string(b)
	} else {
		for _, c := range cms {
			if t := c.Data["config.yaml"]; strings.Contains(t, "substrate:") {
				cfgText = t
				break
			}
		}
	}
	var keysCfg config.SubstrateConfig
	adminService := ""
	var globs, exact []string
	if cfgText != "" {
		var doc struct {
			Substrate struct {
				Supported string `yaml:"supported_versions"`
				Identity  struct {
					Issuer  string `yaml:"issuer"`
					KeysURL string `yaml:"keys_url"`
					OIDC    struct {
						Issuer string `yaml:"issuer"`
					} `yaml:"oidc"`
				} `yaml:"identity"`
				API struct {
					Address    string `yaml:"address"`
					ServerName string `yaml:"server_name"`
				} `yaml:"api"`
				Services struct {
					Actor string `yaml:"actor"`
					Admin string `yaml:"admin"`
				} `yaml:"services"`
				Launcher map[string][]string `yaml:"launcher_atespaces"`
				Extproc  struct {
					Enabled *bool `yaml:"enabled"`
				} `yaml:"extproc"`
				RelayTLS string `yaml:"relay_tls"`
			} `yaml:"substrate"`
			Guardrail struct {
				Assignments []struct {
					Profile string `yaml:"profile"`
					Match   struct {
						Groups    []string `yaml:"groups"`
						Substrate *struct {
							Atespaces []string `yaml:"atespaces"`
						} `yaml:"substrate"`
					} `yaml:"match"`
				} `yaml:"profile_assignments"`
			} `yaml:"guardrail"`
		}
		if err := yaml.Unmarshal([]byte(cfgText), &doc); err == nil {
			o.Issuer = doc.Substrate.Identity.Issuer
			o.SignInIssuer = doc.Substrate.Identity.OIDC.Issuer
			adminService = doc.Substrate.Services.Admin
			keysCfg.Identity.KeysURL, keysCfg.API.Address = doc.Substrate.Identity.KeysURL, doc.Substrate.API.Address
			keysCfg.API.ServerName, keysCfg.Services.Actor = doc.Substrate.API.ServerName, doc.Substrate.Services.Actor
			keysCfg.LauncherAtespaces = doc.Substrate.Launcher
			o.ExtprocOff = doc.Substrate.Extproc.Enabled != nil && !*doc.Substrate.Extproc.Enabled
			o.RelayTLS = config.SubstrateConfig{RelayTLS: doc.Substrate.RelayTLS}.EffectiveRelayTLS()
			for _, a := range doc.Guardrail.Assignments {
				if len(a.Match.Groups) > 0 {
					r.AssignmentGroups = append(r.AssignmentGroups, fleet.ProfileGroups{Profile: a.Profile, Groups: a.Match.Groups})
				}
				if a.Match.Substrate == nil {
					continue
				}
				for _, ns := range a.Match.Substrate.Atespaces {
					if strings.ContainsAny(ns, "*?[") {
						globs = append(globs, ns)
					} else {
						exact = append(exact, ns)
					}
				}
			}
			if doc.Substrate.Supported != "" {
				o.SupportedVersions = doc.Substrate.Supported
			}
		}
	}
	o.InstallIssuer = settings[setup.KeyActorJWTIssuer]
	if o.InstallIssuer != "" && o.Issuer == "" {
		o.Issuer = o.InstallIssuer
	}
	readOtherClusters(cctx, f, &o, name)
	readBundles(cctx, f, &o, cfgText, bundleAnchorsSecret(loads))
	readActorKeys(cctx, f, &o, keysCfg.EffectiveKeysURL())

	// The Substrate release: the tag of the API server image.
	subs, err := kubeGetList(cctx, f, "get", "deployments", "-n", f.substrateNS)
	if err == nil {
		for _, d := range subs {
			for _, c := range d.Spec.Template.Spec.Containers {
				if strings.Contains(c.Image, "ate-api-server") || strings.Contains(d.Metadata.Name, "api-server") ||
					strings.Contains(c.Image, "/substrate") {
					o.SubstrateVersion = imageTag(c.Image)
				}
			}
		}
	}
	// The snapshot bucket, the access policies, the actors and the actor
	// listener's routes (substrate_fleet_readers.go).
	readSnapshotBucket(cctx, f, &o, settings[setup.KeySnapshotLocation])
	api, apiErr := substrateAPITarget(keysCfg.API.Address, keysCfg.API.ServerName, f.substrateNS)
	var cluster clusterAPIReader
	if apiErr == nil {
		if cluster, apiErr = substrateClusterAPI(cctx, f, api); apiErr == nil {
			defer cluster.Close()
		}
	}
	readAccessPolicies(cctx, f, &o, launcherAtespaceList(keysCfg.LauncherAtespaces), cluster, apiErr)
	readInventory(cctx, &r, o.LauncherAtespaces, o.WritableAtespaces, cluster, apiErr)
	readPolicyConflicts(cctx, f, &o)
	readWorkerDrain(cctx, &o, cluster, apiErr)
	readRelayCA(cctx, f, &o, relayCASecret)
	if len(globs) > 0 {
		// GAP-0506: the controller warns per actor; doctor and verify say
		// it once per atespace, before anyone wonders why a profile does not
		// apply.
		r.GlobOverlaps = fleet.GlobOverlaps(r.ActorAtespaces, launcherAtespaceList(keysCfg.LauncherAtespaces), exact, globs)
	}
	readActorRoutes(cctx, f, &o, keysCfg.Services.Actor)
	if o.SignInIssuer != "" {
		readSignInServer(cctx, f, &o, adminService)
	}
	r.ProductVersion = appVersion
	r.Now = time.Now()
	return o, r, nil
}

// readActorKeys reads the actor token key set the gateway uses, and the
// idp discovery document at the same origin, through the API server's
// Service proxy: the idp Service is not reachable from an administrator's
// machine (GAP-0194). A keys URL that is not a Service of this cluster is
// left to the gateway-side doctor.
func readActorKeys(ctx context.Context, f *substrateClusterFlags, o *fleet.Observed, keysURL string) {
	o.KeysURL = keysURL
	proxy, ok := serviceProxyPath(keysURL)
	if !ok {
		o.KeysNote = "it is not a Service of this cluster"
		return
	}
	raw, err := substrateKubectl(ctx, f, "get", "--raw", proxy.keys)
	if err != nil {
		if strings.Contains(err.Error(), "forbidden") || strings.Contains(err.Error(), "Forbidden") {
			o.KeysNote = "this identity may not use the Service proxy"
			return
		}
		zero := 0
		o.Keys, o.KeysErr = &zero, firstLineOf(err.Error())
		return
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	n := 0
	if json.Unmarshal(raw, &set) == nil {
		n = len(set.Keys)
	}
	o.Keys = &n
	if n == 0 {
		o.KeysErr = "the answer holds no keys"
		return
	}
	if raw, err := substrateKubectl(ctx, f, "get", "--raw", proxy.discovery); err == nil {
		var d struct {
			Issuer string `json:"issuer"`
		}
		if json.Unmarshal(raw, &d) == nil {
			o.ServedIssuer = d.Issuer
		}
	}
}

type serviceProxy struct{ keys, discovery string }

// serviceProxyPath maps https://SVC.NS.svc[.cluster.local][:PORT]/PATH to
// the API server's Service proxy paths for PATH and the discovery document.
func serviceProxyPath(raw string) (serviceProxy, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" {
		return serviceProxy{}, false
	}
	host := strings.TrimSuffix(u.Hostname(), ".cluster.local")
	parts := strings.Split(host, ".")
	if len(parts) != 3 || parts[2] != "svc" || parts[0] == "" || parts[1] == "" {
		return serviceProxy{}, false
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	base := "/api/v1/namespaces/" + parts[1] + "/services/https:" + parts[0] + ":" + port + "/proxy"
	return serviceProxy{keys: base + u.EscapedPath(), discovery: base + "/.well-known/openid-configuration"}, true
}

// launcherAtespaceList is every atespace of substrate.launcher_atespaces,
// sorted and once each.
func launcherAtespaceList(byProfile map[string][]string) []string {
	var out []string
	for _, spaces := range byProfile {
		for _, a := range spaces {
			if !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	slices.Sort(out)
	return out
}

// actorStateCounts is " (2 running, 1 suspended, 1 crashed)": running and
// suspended first, then the other states by name; "" with no actors.
func actorStateCounts(states map[string]int) string {
	order := func(s string) string {
		switch s {
		case "running":
			return "0"
		case "suspended":
			return "1"
		}
		return "2" + s
	}
	names := make([]string, 0, len(states))
	for s := range states {
		names = append(names, s)
	}
	slices.SortFunc(names, func(a, b string) int { return strings.Compare(order(a), order(b)) })
	parts := make([]string, 0, len(names))
	for _, s := range names {
		parts = append(parts, strconv.Itoa(states[s])+" "+s)
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

func imageTag(image string) string {
	if i := strings.IndexByte(image, '@'); i >= 0 {
		image = image[:i]
	}
	if i := strings.LastIndexByte(image, ':'); i >= 0 && !strings.Contains(image[i:], "/") {
		return strings.TrimPrefix(image[i+1:], "v")
	}
	return ""
}

func newSubstrateVerifyCmd() *cobra.Command {
	var (
		out substrateOutput
		cf  substrateClusterFlags
		com = &substrateCommon{}
	)
	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Check the cluster setup: issuer, snapshot bucket, access grants, callout and version",
		Long: `For administrators. Checks that the cluster is set up as DefenseClaw needs it: Substrate's version is
one DefenseClaw is tested on, the cluster has its own sign-in issuer, the snapshot bucket is private and
encrypted, DefenseClaw holds the right access grants, the egress callout is registered and nobody else
can reach agents through the router, and no agent is in policy_conflict. It reads the cluster with kubectl,
the snapshot bucket with your own aws or gcloud CLI, and the agents in policy_conflict with your DefenseClaw
sign-in (--context; sign in as an administrator, or the count is unknown and the check warns).

Exit 0: every check passed or warned. Exit 1: a check failed. Exit 2: wrong arguments. Exit 75: the cluster
could not be reached; there is no document, retry later. With --json it prints the verify document.`,
		Example: "defenseclaw substrate verify --install-file install.yaml\ndefenseclaw substrate verify --install-file install.yaml --json",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runSubstrateFleet(cmd, "verify", &out, &cf, com)
		},
	}
	out.add(cmd)
	com.add(cmd)
	cf.addKube(cmd)
	return cmd
}

// runSubstrateFleet prints the verify or status document of the cluster.
func runSubstrateFleet(cmd *cobra.Command, kind string, out *substrateOutput, cf *substrateClusterFlags, com *substrateCommon) error {
	asJSON, err := out.wantJSON()
	if err != nil {
		return cliusage.WithExitCode(err, 2)
	}
	ctx, stop := substrateContext(cmd)
	defer stop()
	var doc any
	var checks []fleet.Check
	var ok = true
	var header string
	cf.everyone = substrateFleetEveryone(cmd, com)
	o, r, err := collectFleet(ctx, cf)
	if err != nil {
		var un *errClusterUnreachable
		if errors.As(err, &un) {
			return cliusage.WithExitCode(err, substrateExitUnreachable)
		}
		return err
	}
	if kind == "verify" {
		d := fleet.BuildVerify(o, r.ProductVersion, r.Now)
		doc, checks, ok, header = d, d.Checks, d.OK, d.Cluster.Name
	} else {
		d := fleet.BuildStatus(o, r)
		doc, checks, header = d, d.Checks, d.Cluster.Name
	}
	w := cmd.OutOrStdout()
	if asJSON {
		if err := writeSubstrateJSON(w, doc); err != nil {
			return err
		}
	} else {
		printSubstrateFleet(w, kind, header, doc, checks, ok, r.InventoryNote)
		for _, g := range r.GlobOverlaps {
			fmt.Fprintf(w, "  warn  %-22s %s\n", "atespace_globs", safetext.Line(g))
		}
		// verify has no sign-in, so only the config-alone form check runs.
		for _, g := range fleet.GroupFormMismatches(r.AssignmentGroups, nil) {
			fmt.Fprintf(w, "  warn  %-22s %s\n", "group_forms", safetext.Line(g))
		}
	}
	if kind == "verify" && !ok {
		return cliusage.WithExitCode(errors.New("a cluster check failed"), 1)
	}
	return nil
}

// printSubstrateFleet prints the document as text. Every line shows a
// reading (GAP-0216): when the actors could not be read, the Agents line
// says why and no count is printed.
func printSubstrateFleet(w io.Writer, kind, cluster string, doc any, checks []fleet.Check, ok bool, inventoryNote string) {
	fmt.Fprintf(w, "Cluster %s\n", substrateDash(cluster))
	if st, isStatus := doc.(fleet.StatusDocument); isStatus {
		h := st.Health
		fmt.Fprintf(w, "Health:      %s\n", h.State)
		fmt.Fprintf(w, "Gateway:     %d of %d ready\n", h.Gateway.Ready, h.Gateway.Desired)
		fmt.Fprintf(w, "Leader:      ready=%t lease held=%t\n", h.Leader.Ready, h.Leader.LeaseHeld)
		fmt.Fprintf(w, "Controller:  %d of %d ready\n", h.Controller.Ready, h.Controller.Desired)
		fmt.Fprintf(w, "Callout:     %d of %d ready, registered=%t, %s\n", h.Callout.Ready, h.Callout.Desired, h.Callout.Registered, h.Callout.BodyMode)
		if inv := st.Inventory; inv == nil {
			fmt.Fprintf(w, "Agents:      not read: %s\n", substrateDash(inventoryNote))
		} else {
			fmt.Fprintf(w, "Agents:      %d in the cluster%s\n", inv.Actors, actorStateCounts(inv.States))
			fmt.Fprintf(w, "Templates:   %d\n", inv.Templates)
			for _, a := range st.Atespaces {
				role := "managed"
				if a.Launcher {
					role = "launcher"
				}
				conflicts := ""
				if a.Conflicts != nil && *a.Conflicts > 0 {
					conflicts = fmt.Sprintf(", %d in policy_conflict", *a.Conflicts)
				}
				fmt.Fprintf(w, "  %-24s %-8s %d%s%s\n", a.Name, role, a.Actors, actorStateCounts(a.States), conflicts)
			}
		}
		fmt.Fprintln(w)
	}
	failed := 0
	for _, c := range checks {
		fmt.Fprintf(w, "  %-5s %-22s %s\n", c.Status, c.ID, c.Message)
		if c.Status == fleet.Fail {
			failed++
		}
	}
	if kind == "verify" {
		if ok {
			fmt.Fprintln(w, "cluster verified")
		} else {
			fmt.Fprintf(w, "not verified: %d check(s) failed\n", failed)
		}
	}
}

// relayCASecretOf is the Secret the gateway mounts as its relay-ca volume
// (Helm gateway.relayCASecret), or def when the workload has none.
func relayCASecretOf(it kubeItem, def string) string {
	for _, v := range it.Spec.Template.Spec.Volumes {
		if v.Name == "relay-ca" && v.Secret != nil && v.Secret.SecretName != "" {
			return v.Secret.SecretName
		}
	}
	return def
}

// readRelayCA fills o.RelayCA: whether the relay CA Secret exists (B3.5).
// Only its name is read, never its data.
func readRelayCA(ctx context.Context, f *substrateClusterFlags, o *fleet.Observed, secret string) {
	ca := &fleet.RelayCA{Secret: secret}
	o.RelayCA = ca
	out, err := substrateKubectl(ctx, f, "get", "secret", secret, "-n", f.namespace, "-o", "name", "--ignore-not-found")
	switch {
	case err != nil:
		ca.Note = firstLineOf(err.Error())
	default:
		ca.Present = strings.TrimSpace(string(out)) != ""
	}
}
