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

// Package image builds DefenseClaw's OpenShell overlay images: a
// deterministic docker build context (Dockerfile plus the connector's
// rendered artifacts and the harness launcher, with modes and ownership in
// the tar headers) streamed to `docker build -t <tag> -` on top of the
// digest-pinned community base, tagged by a content hash over every build
// input. A post-build probe (--network none) verifies the in-image bytes,
// modes and owners and records the harness realpaths, versions and digests
// in <data_dir>/sandboxes/images.json; a hook-fire probe, which Build runs
// before it returns an image, drives the harness against a built-in mock LLM
// and a stand-in hook ingress and proves the managed hooks actually fire,
// deny a blocked tool call and let an allowed one run.
package image

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/harness"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
)

// DefaultRepository names overlay images when BuildSpec.Repository is empty.
const DefaultRepository = "defenseclaw/sandbox"

// contextSchema versions image admission and the Dockerfile layout; bump it
// when either changes so older records stop matching.
const contextSchema = 9

// The VM resolver check runs this pinned caller against the completed
// image's libc and NSS configuration.
const microVMResolverPath = "/usr/local/lib/defenseclaw/localhost-resolver"

//go:embed testdata/localhost-resolver.c
var microVMResolverSource []byte

// Image labels. The content hash is attached with `docker build --label`
// because it is computed over the context itself.
const (
	LabelSandboxImage   = "io.defenseclaw.sandbox-image"
	LabelContentHash    = "io.defenseclaw.content-hash"
	LabelConnector      = "io.defenseclaw.connector"
	LabelHarnessVersion = "io.defenseclaw.harness-version"
	LabelHookContract   = "io.defenseclaw.hook-contract"
	LabelUID            = "io.defenseclaw.uid"
	LabelGID            = "io.defenseclaw.gid"
	LabelIngressPort    = "io.defenseclaw.ingress-port"
	LabelVersion        = "io.defenseclaw.defenseclaw-version"
	// LabelOwner is the Store.Owner of the data dir that built the image.
	LabelOwner = "io.defenseclaw.owner"
	// LabelTrustedCAs is the digest of the trusted CAs an image carries
	// (BuildSpec.TrustedCAs); absent without any.
	LabelTrustedCAs = "io.defenseclaw.trusted-cas"
)

// ErrUnknownContract is returned when the pinned harness version has no
// reviewed hook contract for sandboxes; the build never starts.
var ErrUnknownContract = harness.ErrUnknownContract

// BuildSpec is every input of one overlay image.
type BuildSpec struct {
	Harness *harness.Spec
	// StagedClaude is the pinned vendor executable imported by stage-images.
	// Offline requires it for a Claude Code build.
	StagedClaude []byte
	Offline      bool
	// HarnessVersion defaults to Harness.DefaultVersion.
	HarnessVersion string
	// BaseImage defaults to openshell.DefaultBaseImage and must be
	// digest-pinned or an immutable local image ID.
	BaseImage string
	// ResolverToolBase is the mirrored community image used to compile the
	// MicroVM localhost resolver when the selected base is a custom image.
	ResolverToolBase string
	// UID/GID are the sandbox run-as identity (the host user in mount mode);
	// /sandbox is chowned to them. Root is refused.
	UID int
	GID int
	// IngressPort is baked into the hooks.
	IngressPort int
	// FailMode must be empty or "closed": sandbox hooks always fail closed,
	// and any other value is refused (see connector.SandboxRenderTarget).
	FailMode string
	// DefenseClawVersion is part of the content hash.
	DefenseClawVersion string
	// Repository defaults to DefaultRepository.
	Repository string
	// Owner is the Store.Owner of the data dir the image belongs to
	// (Builder fills it in). It is part of the content hash, so it names
	// the tag, and the LabelOwner label, which is applied with --label so
	// data dirs sharing a daemon still share every build layer.
	Owner string
	// MicroVM marks an image for the vm compute driver. Its exported hosts
	// file is checked against the completed image's resolver before the
	// image is recorded. It is part of the content hash only when set.
	MicroVM bool
	// TrustedCAs is the PEM bundle of sandbox.openshell.trusted_ca_bundle
	// (openshell.ParseTrustedCAs): CA certificates the image's system store
	// takes, so programs in the sandbox trust a TLS-inspecting proxy's
	// re-signed certificates (the shells add them to OpenShell's bundle,
	// harness trustedCAScript). The build adds them before any download, so
	// the image's own installs trust them too. They are build-context
	// files, so the content hash covers them;
	// an image without any has the Dockerfile and the content hash it had
	// before.
	TrustedCAs []byte
}

// MicroVMTarget reports whether d is the vm compute driver. An unknown
// driver uses the docker driver's image.
func MicroVMTarget(d openshell.Driver) bool {
	return d.Name == openshell.DriverVM
}

// ContextFile is one build-context entry. UID/GID record the in-image owner
// in the tar header (the Dockerfile COPY --chown/--chmod applies them).
type ContextFile struct {
	Name string
	Mode os.FileMode
	UID  int
	GID  int
	Data []byte
}

// ImageFile is one file the overlay installs, with its in-image owner.
type ImageFile struct {
	Path  string
	Mode  os.FileMode
	UID   int
	GID   int
	Data  []byte
	Owner connector.SandboxOwner
}

// Context is a fully rendered, deterministic build context.
type Context struct {
	Spec           BuildSpec
	HarnessVersion string
	Contract       string
	// TrustedCAs are the parsed BuildSpec.TrustedCAs (Spec.TrustedCAs is
	// their normalized PEM).
	TrustedCAs openshell.TrustedCAs
	Artifacts  connector.SandboxArtifacts
	// ImageFiles are the connector artifacts plus the harness launcher and
	// its shell environment files (harness.Spec.ShellFiles).
	ImageFiles []ImageFile
	// Dirs are the DefenseClaw-owned directories that must be root 0755.
	Dirs []string
	// ImageBinaries are programs from the base image that DefenseClaw's
	// in-image files exec by absolute path and that the post-build probe
	// cannot see run: the supervisor's interpreter, which only an
	// interactive launch in an orphaned terminal session starts. An image
	// may lack one (the launcher then does without it), but one the
	// workload could replace fails verification.
	ImageBinaries []string
	// UserDirs are the directories below the image HOME that hold
	// user-owned artifacts; the Dockerfile creates them (owned by the run-as
	// uid, 0755) before copying, because COPY --chmod would give the
	// directories it creates the file mode and make them untraversable.
	UserDirs   []string
	Dockerfile []byte
	// Files are the context entries (Dockerfile first, then files/...).
	Files       []ContextFile
	ContentHash string
	Tag         string
	Labels      map[string]string
}

var (
	digestRE     = lazyregexp.New(`^(?:[a-z0-9][a-z0-9._/:-]*@)?sha256:[0-9a-f]{64}$`)
	repositoryRE = lazyregexp.New(`^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$`)
	versionRE    = lazyregexp.New(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$`)
	safePathRE   = lazyregexp.New(`^/[A-Za-z0-9._/-]+$`)
)

// systemDirs are never re-owned or re-moded by the overlay.
var systemDirs = map[string]bool{
	"/": true, "/etc": true, "/etc/profile.d": true, "/usr": true, "/usr/local": true, "/usr/local/lib": true, "/opt": true,
	connector.SandboxHomeDir: true,
}

// NewContext renders the build context for spec without touching docker.
func NewContext(spec BuildSpec) (*Context, error) {
	if spec.Harness == nil {
		return nil, errors.New("openshell image: harness is required")
	}
	if spec.BaseImage == "" {
		spec.BaseImage = openshell.DefaultBaseImage
	}
	if !digestRE.MatchString(spec.BaseImage) {
		return nil, fmt.Errorf("openshell image: base image %q is not digest-pinned: name it name@sha256:<digest> or use its local sha256 image ID (docker image inspect --format '{{.Id}}' <image>)", spec.BaseImage)
	}
	if spec.Repository == "" {
		spec.Repository = DefaultRepository
	}
	if !repositoryRE.MatchString(spec.Repository) || len(spec.Repository) > 200 {
		return nil, fmt.Errorf("openshell image: invalid repository %q", spec.Repository)
	}
	if spec.UID <= 0 || spec.GID <= 0 || spec.UID > 1<<31-1 || spec.GID > 1<<31-1 {
		return nil, fmt.Errorf("openshell image: run-as %d:%d must be a non-root uid/gid", spec.UID, spec.GID)
	}
	if !versionRE.MatchString(spec.DefenseClawVersion) {
		return nil, fmt.Errorf("openshell image: DefenseClaw version %q is invalid", spec.DefenseClawVersion)
	}
	if !ownerRE.MatchString(spec.Owner) {
		return nil, fmt.Errorf("openshell image: owner %q is not a store owner (16 lowercase hex digits)", spec.Owner)
	}
	switch strings.TrimSpace(spec.FailMode) {
	case "", connector.SandboxFailMode:
		spec.FailMode = connector.SandboxFailMode
	default:
		return nil, fmt.Errorf("openshell image: sandbox hooks always fail closed; fail mode %q is refused", spec.FailMode)
	}
	var trusted openshell.TrustedCAs
	if len(spec.TrustedCAs) != 0 {
		cas, err := openshell.ParseTrustedCAs(spec.TrustedCAs)
		if err != nil {
			return nil, fmt.Errorf("openshell image: the trusted CAs (%s): %w", openshell.TrustedCAKey, err)
		}
		trusted, spec.TrustedCAs = cas, cas.PEM
	}
	version := strings.TrimSpace(spec.HarnessVersion)
	if version == "" {
		version = spec.Harness.DefaultVersion
	}
	spec.HarnessVersion = version
	steps, err := spec.Harness.InstallSteps(version)
	if err != nil {
		return nil, fmt.Errorf("openshell image: %w", err)
	}
	if spec.Harness.Name == "claudecode" && spec.Offline && len(spec.StagedClaude) == 0 {
		return nil, errors.New("openshell image: offline Claude Code build needs a staged vendor binary; run `defenseclaw sandbox stage-images --from DIR`")
	}
	if len(spec.StagedClaude) != 0 {
		_, want, ok := harness.ClaudeCodeStagedBinary(stagedClaudeArch())
		got := sha256.Sum256(spec.StagedClaude)
		if spec.Harness.Name != "claudecode" {
			return nil, errors.New("openshell image: a staged Claude Code binary cannot be used for this harness")
		}
		if (!ok || hex.EncodeToString(got[:]) != want) && spec.Offline {
			return nil, errors.New("openshell image: staged Claude Code binary is not the pinned release for this architecture")
		}
		if !ok || hex.EncodeToString(got[:]) != want {
			// A release upgrade can change the pin. Online builds use the
			// normal verified vendor download instead of a stale local file.
			spec.StagedClaude = nil
		}
	}
	artifacts, err := spec.Harness.Provider.SandboxArtifacts(connector.SandboxRenderTarget{
		IngressPort:  spec.IngressPort,
		FailMode:     spec.FailMode,
		AgentVersion: version,
	})
	if err != nil {
		return nil, fmt.Errorf("openshell image: %w", err)
	}
	if artifacts.Connector != spec.Harness.Name {
		return nil, fmt.Errorf("openshell image: harness %s rendered %s artifacts", spec.Harness.Name, artifacts.Connector)
	}

	c := &Context{Spec: spec, HarnessVersion: version, Contract: artifacts.HookContract, Artifacts: artifacts,
		TrustedCAs: trusted, ImageBinaries: []string{harness.SupervisorInterpreter}}
	sources := append([]connector.SandboxFile(nil), artifacts.Files...)
	sources = append(sources, spec.Harness.Launcher())
	sources = append(sources, spec.Harness.ShellFiles()...)
	dirSet := map[string]bool{}
	userDirSet := map[string]bool{}
	for _, f := range sources {
		if !safePathRE.MatchString(f.Path) || path.Clean(f.Path) != f.Path {
			return nil, fmt.Errorf("openshell image: artifact path %q is not a safe absolute path", f.Path)
		}
		file := ImageFile{Path: f.Path, Mode: f.Mode.Perm(), Data: f.Data, Owner: f.Owner}
		switch f.Owner {
		case connector.SandboxOwnerRoot:
			for dir := path.Dir(f.Path); !systemDirs[dir]; dir = path.Dir(dir) {
				dirSet[dir] = true
			}
		case connector.SandboxOwnerUser:
			file.UID, file.GID = spec.UID, spec.GID
			for dir := path.Dir(f.Path); dir != connector.SandboxHomeDir && strings.HasPrefix(dir, connector.SandboxHomeDir+"/"); dir = path.Dir(dir) {
				userDirSet[dir] = true
			}
		default:
			return nil, fmt.Errorf("openshell image: artifact %s has unknown owner %q", f.Path, f.Owner)
		}
		c.ImageFiles = append(c.ImageFiles, file)
	}
	sort.Slice(c.ImageFiles, func(i, j int) bool { return c.ImageFiles[i].Path < c.ImageFiles[j].Path })
	for i := 1; i < len(c.ImageFiles); i++ {
		if c.ImageFiles[i].Path == c.ImageFiles[i-1].Path {
			return nil, fmt.Errorf("openshell image: duplicate image file %s", c.ImageFiles[i].Path)
		}
	}
	for dir := range dirSet {
		c.Dirs = append(c.Dirs, dir)
	}
	sort.Strings(c.Dirs)
	for dir := range userDirSet {
		c.UserDirs = append(c.UserDirs, dir)
	}
	sort.Strings(c.UserDirs)

	c.Dockerfile = renderDockerfile(c, steps)
	c.Files = append(c.Files, ContextFile{Name: "Dockerfile", Mode: 0o644, Data: c.Dockerfile})
	if len(spec.StagedClaude) != 0 {
		c.Files = append(c.Files, ContextFile{Name: "staged-claude", Mode: 0o644, Data: spec.StagedClaude})
	}
	if spec.MicroVM {
		c.Files = append(c.Files, ContextFile{Name: "localhost-resolver.c", Mode: 0o644, Data: microVMResolverSource})
	}
	for i, data := range c.TrustedCAs.Files() {
		c.Files = append(c.Files, ContextFile{Name: trustedCAContextName(i), Mode: 0o644, Data: data})
	}
	for _, f := range c.ImageFiles {
		c.Files = append(c.Files, ContextFile{Name: contextName(f.Path), Mode: f.Mode, UID: f.UID, GID: f.GID, Data: f.Data})
	}
	c.ContentHash, err = contentHash(c)
	if err != nil {
		return nil, err
	}
	c.Tag = fmt.Sprintf("%s:%s-%s-u%d", spec.Repository, spec.Harness.Name, c.ContentHash[:16], spec.UID)
	c.Labels = map[string]string{
		LabelSandboxImage:   "1",
		LabelContentHash:    c.ContentHash,
		LabelConnector:      spec.Harness.Name,
		LabelHarnessVersion: version,
		LabelHookContract:   c.Contract,
		LabelUID:            strconv.Itoa(spec.UID),
		LabelGID:            strconv.Itoa(spec.GID),
		LabelIngressPort:    strconv.Itoa(spec.IngressPort),
		LabelVersion:        spec.DefenseClawVersion,
		LabelOwner:          spec.Owner,
	}
	if d := trusted.Digest(); d != "" {
		c.Labels[LabelTrustedCAs] = d
	}
	return c, nil
}

func stagedClaudeArch() string {
	if runtime.GOARCH == "arm64" {
		return "aarch64"
	}
	return "x86_64"
}

// StagedClaudePath is the account-local path stage-images writes and image
// builds read. The file's digest is checked again by NewContext.
func StagedClaudePath(dataDir string) string {
	return filepath.Join(dataDir, "sandbox-vendor", "claude-"+stagedClaudeArch())
}

func LoadStagedClaude(dataDir string) ([]byte, error) {
	p := StagedClaudePath(dataDir)
	info, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 500<<20 {
		return nil, errors.New("openshell image: staged Claude Code binary must be a regular file under 500 MiB")
	}
	return os.ReadFile(p)
}

// trustedCAContextName is the build-context entry of trusted CA i, and
// trustedCAImageName its file in openshell.SandboxTrustedCADir.
func trustedCAContextName(i int) string { return "trusted-ca/" + trustedCAImageName(i) }

func trustedCAImageName(i int) string { return fmt.Sprintf("defenseclaw-trusted-ca-%02d.crt", i+1) }

// trustedCAStep is the Dockerfile part of an image with trusted CAs
// (BuildSpec.TrustedCAs): one root-owned file per certificate in
// openshell.SandboxTrustedCADir, then update-ca-certificates, and a check
// that every one reached the system bundle. It comes right
// after USER root, before any download. A base without
// update-ca-certificates fails the build: an image that silently left the
// CAs out would fail every intercepted TLS connection with no word why.
func trustedCAStep(c *Context) string {
	dir, bundle := openshell.SandboxTrustedCADir, openshell.SandboxSystemCABundle
	var b strings.Builder
	b.WriteString("# The trusted CAs of " + openshell.TrustedCAImageKey + " (a TLS-inspecting proxy's root): in the system store, which\n" +
		"# this build's downloads use and the sandbox shells add to OpenShell's bundle.\n")
	fmt.Fprintf(&b, "RUN install -d -o root -g root -m 0755 %s\n", dir)
	for i := range c.TrustedCAs.Certs {
		fmt.Fprintf(&b, "COPY --chown=0:0 --chmod=0644 %s %s/%s\n", trustedCAContextName(i), dir, trustedCAImageName(i))
	}
	b.WriteString(`RUN set -eu; PATH=` + connector.SandboxHookPATH + `; ` +
		`command -v update-ca-certificates >/dev/null 2>&1 || { echo "` + openshell.TrustedCAImageKey + `: the base image has no update-ca-certificates (the ca-certificates package), so its system store cannot take the trusted CAs" >&2; exit 1; }; ` +
		`update-ca-certificates >/dev/null; ` +
		`for f in ` + dir + `/*.crt; do line="$(sed -n 2p "$f")"; grep -qxF -- "$line" ` + bundle + ` || { echo "update-ca-certificates did not add $f to ` + bundle + `" >&2; exit 1; }; done` + "\n")
	b.WriteString("# The build's own downloads (npm, uv, pip, curl) go through the proxy too, and Node, npm, pip and uv do not\n" +
		"# read the system store: every one is pointed at it for this build only (ARG, not ENV: the sandbox shells\n" +
		"# point them at the bundle that also holds OpenShell's CA).\n")
	for _, name := range BuildCAEnv {
		fmt.Fprintf(&b, "ARG %s=%s\n", name, bundle)
	}
	return b.String()
}

// BuildCAEnv are the variables the build steps of an image with trusted CAs
// (trustedCAStep) take as ARGs naming the system bundle, so that every
// download of the build trusts a TLS-inspecting proxy's root: Node and npm
// (the npm harness installs) use their own root list and add only
// NODE_EXTRA_CA_CERTS or npm's cafile, pip its certifi copy unless PIP_CERT
// or REQUESTS_CA_BUNDLE, uv its bundled roots unless SSL_CERT_FILE, and Deno
// DENO_CERT (GAP-0192: the pinned @openai/codex install failed with
// UNABLE_TO_VERIFY_LEAF_SIGNATURE behind an inspecting proxy, though the
// system store held the CA). ARG and not ENV: a sandbox never sees them in
// its image environment, where npm's cafile would replace Node's roots with
// a bundle that lacks OpenShell's CA; the sandbox shells set the runtime
// values (harness trustedCAScript).
var BuildCAEnv = []string{
	"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO",
	"NODE_EXTRA_CA_CERTS", "npm_config_cafile", "PIP_CERT", "DENO_CERT",
}

// contextName maps an in-image path to its build-context entry.
func contextName(imagePath string) string {
	return "files" + imagePath
}

func renderDockerfile(c *Context, steps []harness.InstallStep) []byte {
	spec := c.Spec
	var b bytes.Buffer
	fmt.Fprintf(&b, "# DefenseClaw OpenShell overlay: %s %s, hook contract %s.\n", spec.Harness.DisplayName, c.HarnessVersion, c.Contract)
	b.WriteString("# Generated by DefenseClaw; the image tag is a content hash of this context. Do not edit.\n")
	if spec.MicroVM {
		b.WriteString(microVMResolverToolStage(spec))
	}
	fmt.Fprintf(&b, "FROM %s\n", spec.BaseImage)
	// Static labels only: the content hash is added with docker build --label.
	fmt.Fprintf(&b, "LABEL %s=\"1\" %s=%q %s=%q %s=%q %s=\"%d\" %s=\"%d\" %s=\"%d\" %s=%q\n",
		LabelSandboxImage, LabelConnector, spec.Harness.Name, LabelHarnessVersion, c.HarnessVersion,
		LabelHookContract, c.Contract, LabelUID, spec.UID, LabelGID, spec.GID, LabelIngressPort, spec.IngressPort,
		LabelVersion, spec.DefenseClawVersion)
	b.WriteString("USER root\n")
	if len(spec.StagedClaude) != 0 {
		b.WriteString("COPY staged-claude /opt/defenseclaw-staged/claude\n")
	}
	if !c.TrustedCAs.Empty() {
		b.WriteString(trustedCAStep(c))
	}
	jqRequired := spec.Harness.Name == "devin" || spec.Harness.Name == "antigravity"
	jqFallback := ""
	if !jqRequired {
		// Hooks use _dc_jq's python3 fallback and launchers fall back to /usr/bin/python3,
		// so offline builds on a base image without jq do not need apt-get when python3 is present.
		jqFallback = `if [ "$missing" = " jq" ] && command -v python3 >/dev/null 2>&1; then missing=""; fi; `
	}
	b.WriteString("# The hooks need curl and jq (or python3) on the baked hook PATH, not just the image PATH.\n")
	if spec.Offline {
		b.WriteString(`RUN set -eu; PATH=` + connector.SandboxHookPATH + `; missing=""; for tool in jq curl; do command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool"; done; ` +
			jqFallback +
			`if [ -n "$missing" ]; then echo "offline build: base image lacks$missing on ` + connector.SandboxHookPATH + `" >&2; exit 1; fi` + "\n")
	} else {
		b.WriteString(`RUN set -eu; PATH=` + connector.SandboxHookPATH + `; missing=""; for tool in jq curl; do command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool"; done; ` +
			jqFallback +
			`if [ -n "$missing" ]; then apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends $missing && rm -rf /var/lib/apt/lists/*; fi` + "\n")
	}
	for _, step := range []harness.InstallStep{harness.WorkloadMakeStep()} {
		fmt.Fprintf(&b, "# %s\nRUN %s\n", step.Comment, step.Run)
	}
	for _, step := range steps {
		fmt.Fprintf(&b, "# %s\n", step.Comment)
		fmt.Fprintf(&b, "RUN %s\n", step.Run)
	}
	// After the harness's own steps, which keep the base image's python3.
	shim := harness.WorkloadPythonShimStep()
	fmt.Fprintf(&b, "# %s\nRUN %s\n", shim.Comment, shim.Run)
	// p2-render-9: fail if the base image has managed-settings.d files that
	// could override DC's drop-in (files are loaded alphabetically).
	b.WriteString("RUN set -eu; " +
		"if [ -f /etc/claude-code/managed-settings.json ]; then " +
		"echo 'Base image has /etc/claude-code/managed-settings.json that would be deep-merged with DC drop-in' >&2; " +
		"exit 1; fi; " +
		"if [ -d /etc/claude-code/managed-settings.d ]; then " +
		"for f in /etc/claude-code/managed-settings.d/*.json; do " +
		"[ ! -e \"$f\" ] || { echo \"Base image has managed-settings.d file $f that could override DC drop-in\" >&2; exit 1; }; " +
		"done; fi\n")
	b.WriteString("# DefenseClaw artifacts: root-owned and read-only to the workload unless under HOME.\n")
	if len(c.UserDirs) > 0 {
		fmt.Fprintf(&b, "RUN install -d -o %d -g %d -m 0755 %s\n", spec.UID, spec.GID, strings.Join(c.UserDirs, " "))
	}
	for _, f := range c.ImageFiles {
		fmt.Fprintf(&b, "COPY --chown=%d:%d --chmod=%04o %s %s\n", f.UID, f.GID, uint32(f.Mode), contextName(f.Path), f.Path)
	}
	dirs := strings.Join(c.Dirs, " ")
	fmt.Fprintf(&b, "RUN set -eu; for d in %s; do chown root:root \"$d\"; chmod 0755 \"$d\"; done; "+
		"install -d -o root -g root -m 0755 %s; chown -R %d:%d %s\n",
		dirs, harness.WorkRoot, spec.UID, spec.GID, connector.SandboxHomeDir)
	b.WriteString("RUN " + runAsUserStep(spec.UID, spec.GID, "/etc/passwd", "/etc/group") + "\n")
	if spec.MicroVM {
		b.WriteString(microVMResolverCopyStep())
	}
	b.WriteString("USER sandbox\n")
	return b.Bytes()
}

func microVMResolverCopyStep() string {
	return fmt.Sprintf(`USER root
RUN set -eu; fail() { echo 'MicroVM image resolver caller location is not root-owned and read-only' >&2; exit 1; }; \
    for d in / /usr /usr/local /usr/local/lib; do \
      [ ! -L "$d" ] && [ -d "$d" ] && [ "$(stat -c %%u "$d")" = 0 ] || fail; \
      mode=$(stat -c %%a "$d"); [ $((0$mode & 022)) -eq 0 ] || fail; \
    done; \
    d=/usr/local/lib/defenseclaw; \
    if [ ! -e "$d" ] && [ ! -L "$d" ]; then install -d -o root -g root -m 0755 "$d"; fi; \
    [ ! -L "$d" ] && [ -d "$d" ] && [ "$(stat -c %%u "$d")" = 0 ] || fail; \
    mode=$(stat -c %%a "$d"); [ $((0$mode & 022)) -eq 0 ] || fail; \
    [ ! -e %[1]s ] && [ ! -L %[1]s ] || fail
COPY --from=dc-localhost-tool --chown=0:0 --chmod=0755 /tmp/localhost-resolver %[1]s
RUN set -eu; [ -f %[1]s ] && [ ! -L %[1]s ] && [ "$(stat -c %%u %[1]s)" = 0 ]; \
    mode=$(stat -c %%a %[1]s); [ $((0$mode & 022)) -eq 0 ]
`, microVMResolverPath)
}

func microVMResolverToolBase(spec BuildSpec) string {
	// A mirrored community base keeps the same pinned path and digest.
	// Custom online bases may lack gcc, so use the community tool image.
	// Offline builds have no second registry source and use their selected
	// local base for the resolver tool as well.
	if spec.BaseImage != "" && (spec.Offline || spec.BaseImage == openshell.DefaultBaseImage ||
		strings.HasSuffix(spec.BaseImage, "/"+strings.TrimPrefix(openshell.DefaultBaseImage, "ghcr.io/"))) {
		return spec.BaseImage
	}
	if spec.ResolverToolBase != "" {
		return spec.ResolverToolBase
	}
	return openshell.DefaultBaseImage
}

func microVMResolverToolStage(specs ...BuildSpec) string {
	base := openshell.DefaultBaseImage
	if len(specs) > 0 {
		base = microVMResolverToolBase(specs[0])
	}
	return microVMResolverToolStageWithBase(base)
}

func microVMResolverToolStageWithBase(base string) string {
	return fmt.Sprintf(`FROM %s AS dc-localhost-tool
USER root
COPY localhost-resolver.c /tmp/localhost-resolver.c
RUN gcc -O2 -Wall -Wextra -Werror -o /tmp/localhost-resolver /tmp/localhost-resolver.c
`, base)
}

// microVMResolverStep checks the completed image's name service with the
// exported /etc/hosts overlaid. The shell tools come from the pinned tool
// stage; only the resolver's libc and NSS configuration come from the image.
// The caller asks libc for every family (unspec, inet, inet6) without
// AI_ADDRCONFIG, which BuildKit's network=none would empty, and passes only
// when every answer is loopback and only libc's files and dns sources gave
// them; awk accepts only that exact report.
func microVMResolverStep(baseImage string) string {
	return strings.Replace(`FROM dc-localhost-tool AS dc-resolver-check
USER root
RUN --network=none --mount=type=bind,from=dc-complete,source=/,target=/tmp/dc-root,ro set -eu; \
    root=/tmp/dc-root; hosts="$root/etc/hosts"; \
    fail() { echo 'MicroVM image localhost check failed for BASE_IMAGE: leave its hosts file empty or make its resolver return a loopback address for localhost' >&2; exit 1; }; \
    for d in "$root" "$root/usr" "$root/usr/local" "$root/usr/local/lib" "$root/usr/local/lib/defenseclaw"; do \
      [ ! -L "$d" ] && [ -d "$d" ] && [ "$(/usr/bin/stat -c %u "$d")" = 0 ] || fail; \
      mode=$(/usr/bin/stat -c %a "$d") || fail; [ $((0$mode & 022)) -eq 0 ] || fail; \
    done; \
    caller="$root/usr/local/lib/defenseclaw/localhost-resolver"; \
    [ -f "$caller" ] && [ ! -L "$caller" ] && [ "$(/usr/bin/stat -c %u "$caller")" = 0 ] || fail; \
    mode=$(/usr/bin/stat -c %a "$caller") || fail; [ $((0$mode & 022)) -eq 0 ] || fail; \
    /usr/bin/cmp -s /tmp/localhost-resolver "$caller" || fail; \
    if [ ! -e "$hosts" ] && [ ! -L "$hosts" ]; then exit 0; fi; \
    if [ -f "$hosts" ] && [ ! -L "$hosts" ] && [ ! -s "$hosts" ]; then exit 0; fi; \
    answer=$(/usr/sbin/chroot "$root" /usr/local/lib/defenseclaw/localhost-resolver) || fail; \
    [ ${#answer} -le 4096 ] && [ -n "$answer" ] || fail; \
    printf '%s\n' "$answer" | /usr/bin/awk 'done { bad = 1 } $0 == "loopback-only" { done = 1; next } $0 == "unspec 127.0.0.1" || $0 == "unspec ::1" { if (rank > 0 || seen[$0]++) bad = 1; unspec = 1; next } $0 == "inet 127.0.0.1" { if (rank > 1 || seen[$0]++) bad = 1; rank = 1; next } $0 == "inet6 ::1" { if (seen[$0]++) bad = 1; rank = 2; next } { bad = 1 } END { exit bad || !done || !unspec }' || fail
USER sandbox
`, "BASE_IMAGE", baseImage, 1)
}

// runAsUserStep names the run-as uid and gid in the image: the workload
// runs as the host uid, which the base image's sandbox user does not have,
// so whoami and every tool that looks up the uid failed. The sandbox
// user takes it even if the base image has another account with that uid,
// and comes first in passwd so name lookups resolve to sandbox. File owners
// are numbers and stay as they are. The sandbox group takes the gid and comes first in the group file, so that id names the
// group "sandbox" even where the base image gives the gid to another
// group: a Mac's primary gid 20 is dialout in a Debian image, and the
// workload read as a member of the serial-device group.
func runAsUserStep(uid, gid int, passwd, group string) string {
	return fmt.Sprintf(`set -eu; `+
		`sed -i -E 's#^sandbox:([^:]*):[0-9]+:[0-9]+:([^:]*):[^:]*:#sandbox:\1:%[1]d:%[2]d:\2:%[5]s:#' %[3]s; `+
		`grep -q '^sandbox:[^:]*:%[2]d:' %[4]s || { sed -i -E 's#^sandbox:([^:]*):[0-9]+:#sandbox:\1:%[2]d:#' %[4]s; `+
		`{ grep '^sandbox:' %[4]s || true; grep -v '^sandbox:' %[4]s || true; } > %[4]s.new; cat %[4]s.new > %[4]s; rm -f %[4]s.new; }; `+
		`grep -q '^sandbox:[^:]*:%[1]d:%[2]d:' %[3]s || { echo "the base image has no sandbox user in %[3]s to give the run-as uid %[1]d" >&2; exit 1; }; `+
		`{ grep '^sandbox:' %[3]s; grep -v '^sandbox:' %[3]s || true; } > %[3]s.new; cat %[3]s.new > %[3]s; rm -f %[3]s.new`,
		uid, gid, passwd, group, connector.SandboxHomeDir)
}

// hashInput is the canonical description of every build input.
type hashInput struct {
	Schema             int    `json:"schema"`
	DefenseClawVersion string `json:"defenseclaw_version"`
	BaseImage          string `json:"base_image"`
	Connector          string `json:"connector"`
	Contract           string `json:"contract"`
	HarnessVersion     string `json:"harness_version"`
	UID                int    `json:"uid"`
	GID                int    `json:"gid"`
	IngressPort        int    `json:"ingress_port"`
	FailMode           string `json:"fail_mode"`
	Owner              string `json:"owner"`
	// MicroVM is left out when unset, so a docker-driver image's hash input
	// has no MicroVM field (contextSchema still changes every hash).
	MicroVM bool        `json:"microvm,omitempty"`
	Files   []hashEntry `json:"files"`
}

type hashEntry struct {
	Name   string `json:"name"`
	Mode   string `json:"mode"`
	UID    int    `json:"uid"`
	GID    int    `json:"gid"`
	SHA256 string `json:"sha256"`
}

func contentHash(c *Context) (string, error) {
	in := hashInput{
		Schema:             contextSchema,
		DefenseClawVersion: c.Spec.DefenseClawVersion,
		BaseImage:          c.Spec.BaseImage,
		Connector:          c.Spec.Harness.Name,
		Contract:           c.Contract,
		HarnessVersion:     c.HarnessVersion,
		UID:                c.Spec.UID,
		GID:                c.Spec.GID,
		IngressPort:        c.Spec.IngressPort,
		FailMode:           c.Spec.FailMode,
		Owner:              c.Spec.Owner,
		MicroVM:            c.Spec.MicroVM,
	}
	for _, f := range c.Files {
		sum := sha256.Sum256(f.Data)
		in.Files = append(in.Files, hashEntry{Name: f.Name, Mode: fmt.Sprintf("%04o", uint32(f.Mode)), UID: f.UID, GID: f.GID, SHA256: hex.EncodeToString(sum[:])})
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return "", fmt.Errorf("openshell image: hash inputs: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
