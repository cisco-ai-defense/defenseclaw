// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

// Package destinations assembles generation-owned observability-v8 log
// adapters from one detached compiled destination. It performs no routing,
// worker activation, or exporter-environment discovery.
package destinations

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/netguard"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/observability/delivery"
	"github.com/defenseclaw/defenseclaw/internal/observability/destinations/galileo"
	"github.com/defenseclaw/defenseclaw/internal/observability/destinations/local"
	"github.com/defenseclaw/defenseclaw/internal/observability/destinations/localobservability"
	"github.com/defenseclaw/defenseclaw/internal/observability/destinations/managedaid"
	"github.com/defenseclaw/defenseclaw/internal/observability/destinations/otlp"
	"github.com/defenseclaw/defenseclaw/internal/observability/destinations/push"
	"github.com/defenseclaw/defenseclaw/internal/observability/redaction"
	observabilityruntime "github.com/defenseclaw/defenseclaw/internal/observability/runtime"
	"github.com/defenseclaw/defenseclaw/internal/telemetry"
)

const (
	maxQueueItems     = 65_536
	minQueueBytes     = 4_198_400
	maxQueueBytes     = 256 * 1024 * 1024
	maxBatchItems     = 8_192
	minBatchBytes     = 4_263_936
	maxBatchBytes     = 64 * 1024 * 1024
	maxBatchDelayMS   = 600_000
	maxHeaderBytes    = 16_384
	maxSecretBytes    = 64 * 1024
	maxCABundleBytes  = 4 * 1024 * 1024
	maxWireValueBytes = 512
)

var secretReferencePattern = lazyregexp.New(`^[A-Za-z_][A-Za-z0-9_]{0,255}$`)

type ErrorCode string

const (
	ErrorInvalidDependencies ErrorCode = "invalid_dependencies"
	ErrorInvalidDestination  ErrorCode = "invalid_destination"
	ErrorUnsupportedKind     ErrorCode = "unsupported_kind"
	ErrorSecretUnavailable   ErrorCode = "secret_unavailable"
	ErrorCALoadFailed        ErrorCode = "ca_load_failed"
	ErrorAdapterPrepare      ErrorCode = "adapter_prepare_failed"
	ErrorUnsupportedPolicy   ErrorCode = "unsupported_policy"
)

// Error is safe for mandatory health reporting. Its Error text never includes
// a destination name, path, endpoint, secret reference, secret value, or
// wrapped dependency error. problem is the operator line the factory writes
// to stderr (it may name the administrator's own path); summary is the same
// cause without a path or endpoint, for the gateway's bootstrap error
// (GAP-0272).
type Error struct {
	code    ErrorCode
	problem string
	summary string
}

func (err *Error) Error() string {
	if err == nil {
		return "observability destination preparation failed"
	}
	return "observability destination preparation failed: " + string(err.code)
}

func (err *Error) Code() ErrorCode {
	if err == nil {
		return ""
	}
	return err.code
}

func IsError(err error, code ErrorCode) bool {
	var target *Error
	return errors.As(err, &target) && target.code == code
}

func newError(code ErrorCode) error { return &Error{code: code} }

type ConsoleStream string

const (
	ConsoleStdout ConsoleStream = "stdout"
	ConsoleStderr ConsoleStream = "stderr"
)

// CAFileLoader reads an already trust-checked configured CA path. The factory
// copies and bounds returned bytes before passing them to a push adapter.
type CAFileLoader interface {
	LoadObservabilityCA(context.Context, string) ([]byte, error)
}

type CAFileLoaderFunc func(context.Context, string) ([]byte, error)

func (function CAFileLoaderFunc) LoadObservabilityCA(ctx context.Context, path string) ([]byte, error) {
	return function(ctx, path)
}

// Options are process-stable dependencies. Secret values and CA bytes are not
// resolved until PrepareDestination, so a new generation observes legitimate
// rotation without the factory caching prior material.
type Options struct {
	SecureClient bool
	// ManagedService is a managed enterprise gateway (a system service):
	// OTLP destinations named like the bundled local stack are the
	// administrator collector, not this account stack (GAP-2608).
	ManagedService bool
	ConsoleStream  ConsoleStream
	Stdout         io.Writer
	Stderr         io.Writer
	Secrets        config.ObservabilityV8SecretResolver
	CALoader       CAFileLoader
	Resolver       netguard.V8Resolver
	Dialer         netguard.V8Dialer
	Warnings       push.WarningObserver
	// Canonical trace projection dependencies are process-stable so every
	// generation uses the same central redaction key and bounded health seams.
	// The OTLP observer is required by general trace destinations; the Galileo
	// observer is required only by that compatibility preset.
	RedactionEngine       *redaction.Engine
	DeliveryObserver      delivery.Observer
	OTLPCanonicalObserver otlp.CanonicalObserver
	GalileoObserver       galileo.CanonicalObserver
	LocalObserver         localobservability.Observer
	// ManagedAIDProvider is release-owned and resolved only by the generated
	// managed-enterprise adapter during delivery. It is never sourced from an
	// observability destination or consulted during graph preparation.
	ManagedAIDProvider managedaid.ProviderResolver
}

// Factory owns no generation resource. Every successful preparation returns a
// distinct adapter and retryable, idempotent cleanup closure.
type Factory struct {
	secureClient     bool
	managedService   bool
	console          io.Writer
	stderr           io.Writer
	secrets          config.ObservabilityV8SecretResolver
	caLoader         CAFileLoader
	resolver         netguard.V8Resolver
	dialer           netguard.V8Dialer
	warnings         push.WarningObserver
	redaction        *redaction.Engine
	deliveryObserver delivery.Observer
	otlpObserver     otlp.CanonicalObserver
	galileoObserver  galileo.CanonicalObserver
	localObserver    localobservability.Observer
	managedProvider  managedaid.ProviderResolver
	canaryMu         sync.RWMutex
	canary           map[uint64]*otlpGenerationCanaryRegistry
	// noteMu guards the operator lines already written and the last
	// preparation failure (destination_notes.go).
	noteMu      sync.Mutex
	noted       map[string]struct{}
	lastFailure string
}

var _ observabilityruntime.DestinationAdapterFactory = (*Factory)(nil)

func NewFactory(options Options) (*Factory, error) {
	var console io.Writer
	switch options.ConsoleStream {
	case ConsoleStdout:
		console = options.Stdout
	case ConsoleStderr:
		console = options.Stderr
	default:
		return nil, newError(ErrorInvalidDependencies)
	}
	if nilInterface(console) || nilInterface(options.Secrets) || nilInterface(options.CALoader) ||
		nilInterface(options.Resolver) || nilInterface(options.Dialer) || nilInterface(options.Warnings) {
		return nil, newError(ErrorInvalidDependencies)
	}
	return &Factory{
		secureClient: options.SecureClient, managedService: options.ManagedService,
		console: console, stderr: options.Stderr, secrets: options.Secrets, caLoader: options.CALoader,
		resolver: options.Resolver, dialer: options.Dialer, warnings: options.Warnings,
		redaction: options.RedactionEngine, deliveryObserver: options.DeliveryObserver,
		otlpObserver: options.OTLPCanonicalObserver, galileoObserver: options.GalileoObserver,
		localObserver: options.LocalObserver, managedProvider: options.ManagedAIDProvider,
	}, nil
}

// PrepareDestination prepares one log adapter. A failure also writes one
// line that names the destination, the cause and the fix, and is kept for
// LastPreparationFailure: the runtime reduces it to a content-free code, and
// the gateway stopped with only runtime_unavailable (GAP-0890, GAP-0272).
func (factory *Factory) PrepareDestination(
	ctx context.Context,
	destination config.ObservabilityV8EffectiveDestination,
	resourceContext telemetry.V8ResourceContext,
) (delivery.Adapter, observabilityruntime.DestinationAdapterCleanup, error) {
	adapter, cleanup, err := factory.prepareDestination(ctx, destination, resourceContext)
	if err != nil {
		factory.noteFailure(ctx, destination, err)
	}
	return adapter, cleanup, err
}

func (factory *Factory) prepareDestination(
	ctx context.Context,
	destination config.ObservabilityV8EffectiveDestination,
	resourceContext telemetry.V8ResourceContext,
) (delivery.Adapter, observabilityruntime.DestinationAdapterCleanup, error) {
	cleanup := noopCleanup()
	if factory == nil || ctx == nil || nilInterface(factory.console) || nilInterface(factory.secrets) ||
		nilInterface(factory.caLoader) || nilInterface(factory.resolver) || nilInterface(factory.dialer) ||
		nilInterface(factory.warnings) {
		return nil, cleanup, newError(ErrorInvalidDependencies)
	}
	if err := ctx.Err(); err != nil {
		return nil, cleanup, err
	}
	if !factoryOwns(destination.Kind) {
		return nil, cleanup, newError(ErrorUnsupportedKind)
	}
	if destination.Kind == config.ObservabilityV8DestinationOTLP && !effectiveDestinationSelectsLogs(destination) {
		return nil, cleanup, newError(ErrorUnsupportedKind)
	}
	if destination.Kind == config.ObservabilityV8DestinationOTLP &&
		(resourceContext.SchemaURL() == "" || len(resourceContext.Values()) == 0) {
		return nil, cleanup, newError(ErrorInvalidDependencies)
	}
	if !validCompiledDestination(destination) {
		return nil, cleanup, newError(ErrorInvalidDestination)
	}

	switch destination.Kind {
	case config.ObservabilityV8DestinationJSONL:
		rotation := destination.Transport.Rotation
		adapter, err := local.NewJSONL(local.JSONLConfig{
			Path: destination.Transport.Path, MaxSizeMB: rotation.MaxSizeMB,
			MaxBackups: rotation.MaxBackups, MaxAgeDays: rotation.MaxAgeDays,
			Compress: rotation.Compress, FailOnOpenError: factory.secureClient,
		})
		if err != nil {
			// The destination, the path and the rule: start failed with only
			// runtime_unavailable (GAP-0890). PrepareDestination writes it.
			reason := local.JSONLPathProblem(destination.Transport.Path)
			if reason == "" {
				reason = "cannot be opened safely: the file or its folder belongs to an account the gateway does not trust, or the folder cannot be created"
			}
			return nil, cleanup, &Error{
				code:    ErrorAdapterPrepare,
				problem: destination.Transport.Path + " " + reason + "; fix the path",
				// The reason may name folders; the summary names none.
				summary: "its jsonl path cannot be opened safely; fix the path",
			}
		}
		if adapter.OpenDeferred() && !nilInterface(factory.stderr) {
			// The administrator's own destination name and file path: the one
			// line that says why this destination delivers nothing.
			_, _ = fmt.Fprintf(factory.stderr,
				"defenseclaw: observability destination %q cannot open %s for writing; the gateway runs without it and retries the file on every delivery\n",
				destination.Name, destination.Transport.Path)
		}
		cleanup = retryableCleanup(adapter.Close)
		if err := ctx.Err(); err != nil {
			return nil, cleanup, err
		}
		return adapter, cleanup, nil
	case config.ObservabilityV8DestinationConsole:
		adapter, err := local.NewConsole(factory.console)
		if err != nil {
			return nil, cleanup, newError(ErrorAdapterPrepare)
		}
		cleanup = retryableCleanup(adapter.Close)
		if err := ctx.Err(); err != nil {
			return nil, cleanup, err
		}
		return adapter, cleanup, nil
	case config.ObservabilityV8DestinationSplunkHEC:
		return factory.prepareSplunk(ctx, destination, cleanup)
	case config.ObservabilityV8DestinationHTTPJSONL:
		return factory.prepareHTTPJSONL(ctx, destination, cleanup)
	case config.ObservabilityV8DestinationOTLP:
		if isManagedAIDDestination(destination) {
			return factory.prepareManagedAID(ctx, destination, resourceContext, cleanup)
		}
		return factory.prepareOTLPLogs(ctx, destination, resourceContext, cleanup)
	default:
		return nil, cleanup, newError(ErrorUnsupportedKind)
	}
}

func (factory *Factory) prepareManagedAID(
	ctx context.Context,
	destination config.ObservabilityV8EffectiveDestination,
	resourceContext telemetry.V8ResourceContext,
	noResource observabilityruntime.DestinationAdapterCleanup,
) (delivery.Adapter, observabilityruntime.DestinationAdapterCleanup, error) {
	contentHash, ok := config.ObservabilityV8ManagedAIDSourceContentHash(destination)
	if !ok {
		return nil, noResource, newError(ErrorInvalidDestination)
	}
	adapter, err := managedaid.New(ctx, managedaid.Config{
		Destination: destination.Name, Endpoint: destination.Transport.Endpoint,
		LoggerName: destination.Transport.LoggerName, ContentHash: contentHash,
		Timeout: time.Duration(destination.Transport.TimeoutMS) * time.Millisecond,
		Resource: otlp.LogResourceSnapshot{
			SchemaURL: resourceContext.SchemaURL(), Values: resourceContext.Values(),
			DroppedAttributesCount: resourceContext.ResourceDroppedAttributesCount(),
		},
		DeploymentAliases: config.ObservabilityV8ManagedAIDDeploymentAliases(destination),
		DiscoveryV2:       config.ObservabilityV8ManagedAIDDiscoveryV2(destination),
		Network:           push.NetworkOptions{Resolver: factory.resolver, Dialer: factory.dialer},
		Warnings:          factory.warnings,
	}, factory.managedProvider)
	if err != nil {
		return nil, noResource, newError(ErrorAdapterPrepare)
	}
	cleanup := retryableCleanup(func(context.Context) error {
		adapter.CloseIdleConnections()
		return nil
	})
	if err := ctx.Err(); err != nil {
		return nil, cleanup, err
	}
	return adapter, cleanup, nil
}

func (factory *Factory) prepareOTLPLogs(
	ctx context.Context,
	destination config.ObservabilityV8EffectiveDestination,
	resourceContext telemetry.V8ResourceContext,
	noResource observabilityruntime.DestinationAdapterCleanup,
) (delivery.Adapter, observabilityruntime.DestinationAdapterCleanup, error) {
	headers, err := factory.resolveHeaders(destination.Transport.Headers)
	if err != nil {
		return nil, noResource, err
	}
	tlsConfig, err := factory.loadOTLPTLS(ctx, destination.Transport.TLS)
	if err != nil {
		return nil, noResource, err
	}
	overrides := make(map[observability.Signal]otlp.SignalOverride, 1)
	if source, ok := destination.Transport.SignalOverrides[observability.SignalLogs]; ok {
		overrides[observability.SignalLogs] = otlp.SignalOverride{Endpoint: source.Endpoint, Path: source.Path}
	}
	batch := destination.Transport.Batch
	network := destination.Transport.NetworkSafety
	prepared, prepareErr := prepareOTLPSafely(ctx, otlp.Config{
		Destination:    destination.Name,
		Protocol:       destination.Transport.Protocol,
		Endpoint:       destination.Transport.Endpoint,
		Selected:       []observability.Signal{observability.SignalLogs},
		SignalOverride: overrides,
		Headers:        headers,
		LoggerName:     destination.Transport.LoggerName,
		Timeout:        time.Duration(destination.Transport.TimeoutMS) * time.Millisecond,
		TLS:            tlsConfig,
		NetworkSafety: otlp.NetworkSafety{
			AllowPrivateNetworks: network.AllowPrivateNetworks,
			AllowCGNAT:           network.AllowCGNAT,
		},
		Batch: otlp.BatchConfig{
			MaxQueueSize:        batch.MaxQueueSize,
			MaxQueueBytes:       batch.MaxQueueBytes,
			MaxExportBatchSize:  batch.MaxExportBatchSize,
			MaxExportBatchBytes: batch.MaxExportBatchBytes,
			ScheduledDelay:      time.Duration(batch.ScheduledDelayMS) * time.Millisecond,
		},
		ManagedService: factory.managedService,
		// Secure Client keeps the start refusal (GAP-1018); elsewhere a
		// refused DNS answer starts the destination deferred (GAP-0272).
		DeferProhibitedAnswer: !factory.secureClient,
	}, otlp.Dependencies{Resolver: factory.resolver, Dialer: factory.dialer})
	if prepareErr != nil {
		return nil, noResource, adapterPrepareError(prepareErr)
	}
	factory.noteOTLPDeferrals(destination, prepared)
	adapter, adapterErr := newOTLPLogAdapterSafely(ctx, prepared, otlp.LogResourceSnapshot{
		SchemaURL: resourceContext.SchemaURL(), Values: resourceContext.Values(),
		DroppedAttributesCount: resourceContext.ResourceDroppedAttributesCount(),
	})
	if adapterErr != nil {
		return nil, noResource, newError(ErrorAdapterPrepare)
	}
	cleanup := retryableCleanup(adapter.Close)
	if err := ctx.Err(); err != nil {
		return nil, cleanup, err
	}
	factory.emitOTLPWarnings(destination, hasSecretHeaderReferences(destination.Transport.Headers) || hasAuthenticationLikeHeader(headers))
	return adapter, cleanup, nil
}

func prepareOTLPSafely(ctx context.Context, config otlp.Config, dependencies otlp.Dependencies) (factory *otlp.Factory, err error) {
	defer func() {
		if recover() != nil {
			factory, err = nil, newError(ErrorAdapterPrepare)
		}
	}()
	return otlp.Prepare(ctx, config, dependencies)
}

func newOTLPLogAdapterSafely(
	ctx context.Context,
	factory *otlp.Factory,
	resource otlp.LogResourceSnapshot,
) (adapter *otlp.LogAdapter, err error) {
	defer func() {
		if recover() != nil {
			adapter, err = nil, newError(ErrorAdapterPrepare)
		}
	}()
	if factory == nil {
		return nil, newError(ErrorAdapterPrepare)
	}
	return factory.NewLogAdapter(ctx, resource)
}

func (factory *Factory) prepareSplunk(
	ctx context.Context,
	destination config.ObservabilityV8EffectiveDestination,
	noResource observabilityruntime.DestinationAdapterCleanup,
) (delivery.Adapter, observabilityruntime.DestinationAdapterCleanup, error) {
	token, ok := factory.resolveTokenReference(destination.Transport.TokenEnv, destination.Transport.TokenCredential)
	if !ok {
		return nil, noResource, newError(ErrorSecretUnavailable)
	}
	tlsOptions, err := factory.loadTLS(ctx, destination.Transport.TLS)
	if err != nil {
		return nil, noResource, err
	}
	overrides := make(map[string]string, len(destination.Transport.SourceTypeOverrides))
	for key, value := range destination.Transport.SourceTypeOverrides {
		overrides[string(key)] = value
	}
	network := destination.Transport.NetworkSafety
	adapter, prepareErr := newSplunkSafely(ctx, push.SplunkHECConfig{
		Destination: destination.Name, Endpoint: destination.Transport.Endpoint,
		Token: token, Index: destination.Transport.Index, Source: destination.Transport.Source,
		SourceType: destination.Transport.SourceType, SourceTypeOverrides: overrides,
		TLS: tlsOptions, LocalStack: config.ObservabilityV8LocalStackSink(destination),
		Network: push.NetworkOptions{
			AllowPrivateNetworks: network.AllowPrivateNetworks,
			AllowCGNAT:           network.AllowCGNAT,
			Resolver:             factory.resolver, Dialer: factory.dialer,
			DeferProhibitedAnswer: !factory.secureClient,
		},
		Observer: factory.destinationWarnings(destination),
	})
	if prepareErr != nil {
		return nil, noResource, adapterPrepareError(prepareErr)
	}
	cleanup := retryableCleanup(func(context.Context) error {
		adapter.CloseIdleConnections()
		return nil
	})
	if err := ctx.Err(); err != nil {
		return nil, cleanup, err
	}
	return adapter, cleanup, nil
}

func (factory *Factory) prepareHTTPJSONL(
	ctx context.Context,
	destination config.ObservabilityV8EffectiveDestination,
	noResource observabilityruntime.DestinationAdapterCleanup,
) (delivery.Adapter, observabilityruntime.DestinationAdapterCleanup, error) {
	headers, err := factory.resolveHeaders(destination.Transport.Headers)
	if err != nil {
		return nil, noResource, err
	}
	bearer := ""
	if destination.Transport.BearerEnv != "" || destination.Transport.BearerCredential != "" {
		var ok bool
		bearer, ok = factory.resolveTokenReference(destination.Transport.BearerEnv, destination.Transport.BearerCredential)
		if !ok {
			return nil, noResource, newError(ErrorSecretUnavailable)
		}
	}
	tlsOptions, err := factory.loadTLS(ctx, destination.Transport.TLS)
	if err != nil {
		return nil, noResource, err
	}
	network := destination.Transport.NetworkSafety
	adapter, prepareErr := newHTTPJSONLSafely(ctx, push.HTTPJSONLConfig{
		Destination: destination.Name, Endpoint: destination.Transport.Endpoint,
		Method: destination.Transport.Method, Headers: headers, BearerToken: bearer,
		SecretHeaders: hasSecretHeaderReferences(destination.Transport.Headers),
		TLS:           tlsOptions,
		Network: push.NetworkOptions{
			AllowPrivateNetworks: network.AllowPrivateNetworks,
			AllowCGNAT:           network.AllowCGNAT,
			Resolver:             factory.resolver, Dialer: factory.dialer,
			DeferProhibitedAnswer: !factory.secureClient,
		},
		Observer: factory.destinationWarnings(destination),
	})
	if prepareErr != nil {
		return nil, noResource, adapterPrepareError(prepareErr)
	}
	cleanup := retryableCleanup(func(context.Context) error {
		adapter.CloseIdleConnections()
		return nil
	})
	if err := ctx.Err(); err != nil {
		return nil, cleanup, err
	}
	return adapter, cleanup, nil
}

func hasSecretHeaderReferences(source map[string]config.ObservabilityV8HeaderValue) bool {
	for _, value := range source {
		if value.Secret != nil {
			return true
		}
	}
	return false
}

func newSplunkSafely(ctx context.Context, config push.SplunkHECConfig) (adapter *push.SplunkHEC, err error) {
	defer func() {
		if recover() != nil {
			adapter, err = nil, newError(ErrorAdapterPrepare)
		}
	}()
	return push.NewSplunkHEC(ctx, config)
}

func newHTTPJSONLSafely(ctx context.Context, config push.HTTPJSONLConfig) (adapter *push.HTTPJSONL, err error) {
	defer func() {
		if recover() != nil {
			adapter, err = nil, newError(ErrorAdapterPrepare)
		}
	}()
	return push.NewHTTPJSONL(ctx, config)
}

func (factory *Factory) resolveHeaders(
	source map[string]config.ObservabilityV8HeaderValue,
) (map[string]string, error) {
	names := make([]string, 0, len(source))
	for name := range source {
		names = append(names, name)
	}
	sort.Strings(names)
	result := make(map[string]string, len(source))
	for _, name := range names {
		value := source[name]
		switch {
		case value.Static != nil && value.Secret == nil:
			if !validHeaderValue(*value.Static) {
				return nil, newError(ErrorInvalidDestination)
			}
			result[name] = *value.Static
		case value.Static == nil && value.Secret != nil && value.Secret.Credential == "" && validSecretReference(value.Secret.Env):
			resolved, ok := factory.resolveReference(value.Secret.Env)
			if !ok || !validHeaderValue(resolved) || strings.TrimSpace(resolved) == "" {
				return nil, newError(ErrorSecretUnavailable)
			}
			result[name] = resolved
		case value.Static == nil && value.Secret != nil && value.Secret.Env == "" && value.Secret.Credential != "":
			resolved, ok := factory.resolveCredential(value.Secret.Credential)
			if !ok || !validHeaderValue(resolved) || strings.TrimSpace(resolved) == "" {
				return nil, newError(ErrorSecretUnavailable)
			}
			result[name] = resolved
		default:
			return nil, newError(ErrorInvalidDestination)
		}
	}
	return result, nil
}

func (factory *Factory) resolveToken(reference string) (string, bool) {
	if !validSecretReference(reference) {
		return "", false
	}
	value, ok := factory.resolveReference(reference)
	return value, ok && validToken(value)
}

// resolveTokenReference resolves a token named by an env reference or by a
// protected credential; the plan carries at most one of them.
func (factory *Factory) resolveTokenReference(env, credential string) (string, bool) {
	if credential == "" {
		return factory.resolveToken(env)
	}
	value, ok := factory.resolveCredential(credential)
	return value, ok && validToken(value)
}

func (factory *Factory) resolveReference(reference string) (value string, ok bool) {
	defer func() {
		if recover() != nil {
			value, ok = "", false
		}
	}()
	return factory.secrets.ResolveObservabilitySecret(reference)
}

func (factory *Factory) resolveCredential(name string) (value string, ok bool) {
	defer func() {
		if recover() != nil {
			value, ok = "", false
		}
	}()
	if !config.ValidEnterpriseCredentialName(name) {
		return "", false
	}
	return config.ResolveObservabilityV8Credential(factory.secrets, name)
}

func (factory *Factory) loadTLS(
	ctx context.Context,
	source *config.ObservabilityV8TLSSource,
) (push.TLSOptions, error) {
	if source == nil || source.Insecure {
		return push.TLSOptions{}, newError(ErrorInvalidDestination)
	}
	if err := ctx.Err(); err != nil {
		return push.TLSOptions{}, err
	}
	result := push.TLSOptions{InsecureSkipVerify: source.InsecureSkipVerify}
	if source.CACert == "" {
		return result, nil
	}
	bundle, ok := factory.loadCABundle(ctx, source.CACert)
	if !ok || len(bundle) == 0 || len(bundle) > maxCABundleBytes {
		return push.TLSOptions{}, newError(ErrorCALoadFailed)
	}
	if err := ctx.Err(); err != nil {
		return push.TLSOptions{}, err
	}
	result.CABundle = append([]byte(nil), bundle...)
	return result, nil
}

func (factory *Factory) loadOTLPTLS(
	ctx context.Context,
	source *config.ObservabilityV8TLSSource,
) (otlp.TLSConfig, error) {
	if source == nil || source.InsecureSkipVerify || (source.Insecure && source.CACert != "") {
		return otlp.TLSConfig{}, newError(ErrorInvalidDestination)
	}
	if err := ctx.Err(); err != nil {
		return otlp.TLSConfig{}, err
	}
	result := otlp.TLSConfig{Insecure: source.Insecure}
	if source.CACert == "" {
		return result, nil
	}
	bundle, ok := factory.loadCABundle(ctx, source.CACert)
	if !ok || len(bundle) == 0 || len(bundle) > maxCABundleBytes {
		return otlp.TLSConfig{}, newError(ErrorCALoadFailed)
	}
	if err := ctx.Err(); err != nil {
		return otlp.TLSConfig{}, err
	}
	result.CABundle = append([]byte(nil), bundle...)
	return result, nil
}

func (factory *Factory) loadCABundle(ctx context.Context, path string) (bundle []byte, ok bool) {
	defer func() {
		if recover() != nil {
			bundle, ok = nil, false
		}
	}()
	result, err := factory.caLoader.LoadObservabilityCA(ctx, path)
	return result, err == nil
}

func factoryOwns(kind config.ObservabilityV8DestinationKind) bool {
	switch kind {
	case config.ObservabilityV8DestinationJSONL,
		config.ObservabilityV8DestinationConsole,
		config.ObservabilityV8DestinationSplunkHEC,
		config.ObservabilityV8DestinationHTTPJSONL,
		config.ObservabilityV8DestinationOTLP:
		return true
	default:
		return false
	}
}

func validCompiledDestination(destination config.ObservabilityV8EffectiveDestination) bool {
	if !destination.Enabled || !observability.IsStableToken(destination.Name) ||
		!validQueue(destination.Transport.Batch) {
		return false
	}
	switch destination.Kind {
	case config.ObservabilityV8DestinationJSONL:
		return exactLogOnlyDestination(destination) && validJSONLTransport(destination.Transport)
	case config.ObservabilityV8DestinationConsole:
		return exactLogOnlyDestination(destination) && validConsoleTransport(destination.Transport)
	case config.ObservabilityV8DestinationSplunkHEC:
		return exactLogOnlyDestination(destination) && validSplunkTransport(destination.Transport)
	case config.ObservabilityV8DestinationHTTPJSONL:
		return exactLogOnlyDestination(destination) && validHTTPJSONLTransport(destination.Transport)
	case config.ObservabilityV8DestinationOTLP:
		if isManagedAIDDestination(destination) {
			return validManagedAIDDestination(destination)
		}
		return effectiveDestinationSelectsLogs(destination) && destination.Capabilities.Supports(observability.SignalLogs) &&
			validOTLPTransport(destination.Transport, []observability.Signal{observability.SignalLogs})
	default:
		return false
	}
}

func isManagedAIDDestination(destination config.ObservabilityV8EffectiveDestination) bool {
	return destination.Name == config.ObservabilityV8ManagedAIDDestinationName
}

func validManagedAIDDestination(destination config.ObservabilityV8EffectiveDestination) bool {
	transport := destination.Transport
	_, contentHashOK := config.ObservabilityV8ManagedAIDSourceContentHash(destination)
	if !destination.Generated || destination.Kind != config.ObservabilityV8DestinationOTLP ||
		!exactLogOnlyDestination(destination) || destination.PolicyForm != config.ObservabilityV8PolicyImplicitLocal ||
		!destination.FirstMatchPerSignal || !contentHashOK || !validManagedAIDRoutes(destination.Routes) {
		return false
	}
	// Sensitive-profile check runs on the send-all fallback route,
	// which is now at index 1 (the middle "drop-managed-inventory-
	// components" route was removed under the v8-only contract).
	for _, profile := range destination.Routes[1].RedactionProfileByBucket {
		if profile != "sensitive" {
			return false
		}
	}
	return transport.Endpoint != "" && strings.HasSuffix(transport.Endpoint, config.ObservabilityV8ManagedAIDIngestPath) &&
		transport.Protocol == "http/json" && transport.Method == http.MethodPost &&
		transport.LoggerName == "defenseclaw" && transport.TimeoutMS > 0 && transport.TimeoutMS <= 10_000 &&
		len(transport.Headers) == 0 && transport.TokenEnv == "" && transport.BearerEnv == "" &&
		transport.TokenCredential == "" && transport.BearerCredential == "" &&
		transport.Path == "" && transport.Rotation == nil && transport.Listen == "" &&
		transport.Index == "" && transport.Source == "" && transport.SourceType == "" &&
		len(transport.SourceTypeOverrides) == 0 && transport.TLS == nil && transport.NetworkSafety == nil &&
		len(transport.SignalOverrides) == 0 && validManagedAIDBatch(transport.Batch)
}

func validManagedAIDRoutes(routes []config.ObservabilityV8EffectiveRoute) bool {
	// v8-only contract (Vineet's [P1]): the managed AID destination
	// now carries exactly TWO generated routes — the local-diagnostic
	// drop plus the send-all fallback. The middle
	// "drop-managed-inventory-components" route existed only to
	// suppress raw v8 records while the managedaid compatibility
	// projector emitted them as v7 gatewaylog.Event wrappers on this
	// destination; under v8-only every ai.discovery record now flows
	// through as its original canonical v8 OTLP log, so a drop route
	// here would silently strip inventory content.
	if len(routes) != 2 {
		return false
	}
	for index := range routes {
		if !routes[index].Generated || routes[index].Index != index ||
			len(routes[index].Signals) != 1 || routes[index].Signals[0] != observability.SignalLogs {
			return false
		}
	}
	local := routes[0]
	if local.Name != "drop-local-inventory-diagnostics" || local.Action != config.ObservabilityV8RouteDrop ||
		local.Selector.BucketWildcard || len(local.Selector.Buckets) != 1 ||
		local.Selector.Buckets[0] != observability.BucketAIDiscovery || len(local.Selector.Actions) != 1 ||
		local.Selector.Actions[0] != config.ObservabilityV8LocalInventoryDiagnosticAction ||
		len(local.Selector.EventNames) != 0 || len(local.RedactionProfileByBucket) != 0 {
		return false
	}
	send := routes[1]
	return send.Name == "all-collected-logs" && send.Action == config.ObservabilityV8RouteSend &&
		send.Selector.BucketWildcard && len(send.Selector.Buckets) > 0 &&
		len(send.Selector.Actions) == 0 && len(send.Selector.EventNames) == 0 &&
		len(send.RedactionProfileByBucket) > 0
}

func validManagedAIDBatch(batch *config.ObservabilityV8BatchSource) bool {
	return validQueue(batch) && batch.MaxExportBatchSize > 0 && batch.MaxExportBatchSize <= maxBatchItems &&
		batch.MaxExportBatchSize <= batch.MaxQueueSize && batch.MaxExportBatchBytes >= minBatchBytes &&
		batch.MaxExportBatchBytes <= maxBatchBytes && batch.ScheduledDelayMS > 0 &&
		batch.ScheduledDelayMS <= maxBatchDelayMS
}

func effectiveDestinationSelectsLogs(destination config.ObservabilityV8EffectiveDestination) bool {
	for _, signal := range destination.SelectedSignals {
		if signal == observability.SignalLogs {
			return true
		}
	}
	return false
}

func exactLogOnlyDestination(destination config.ObservabilityV8EffectiveDestination) bool {
	return len(destination.SelectedSignals) == 1 && destination.SelectedSignals[0] == observability.SignalLogs &&
		len(destination.Capabilities.Signals) == 1 && destination.Capabilities.Signals[0] == observability.SignalLogs
}

func validQueue(batch *config.ObservabilityV8BatchSource) bool {
	return batch != nil && batch.MaxQueueSize >= 1 && batch.MaxQueueSize <= maxQueueItems &&
		batch.MaxQueueBytes >= minQueueBytes && batch.MaxQueueBytes <= maxQueueBytes
}

func validJSONLTransport(transport config.ObservabilityV8TransportPlan) bool {
	return transport.Path != "" && filepath.IsAbs(transport.Path) &&
		transport.Rotation != nil && transport.Rotation.MaxSizeMB > 0 &&
		transport.Rotation.MaxBackups >= 0 && transport.Rotation.MaxAgeDays >= 0 &&
		queueOnlyBatch(transport.Batch) && noCommonRemoteFields(transport)
}

func validConsoleTransport(transport config.ObservabilityV8TransportPlan) bool {
	return queueOnlyBatch(transport.Batch) && transport.Path == "" && transport.Rotation == nil &&
		noCommonRemoteFields(transport)
}

func noCommonRemoteFields(transport config.ObservabilityV8TransportPlan) bool {
	return transport.Listen == "" && transport.Endpoint == "" && transport.Protocol == "" &&
		transport.Method == "" && transport.Headers == nil && transport.TokenEnv == "" &&
		transport.BearerEnv == "" && transport.TokenCredential == "" && transport.BearerCredential == "" &&
		transport.Index == "" && transport.Source == "" &&
		transport.SourceType == "" && transport.SourceTypeOverrides == nil &&
		transport.LoggerName == "" && transport.TimeoutMS == 0 && transport.TLS == nil &&
		transport.NetworkSafety == nil && transport.SignalOverrides == nil
}

func queueOnlyBatch(batch *config.ObservabilityV8BatchSource) bool {
	return batch != nil && batch.MaxExportBatchSize == 0 && batch.MaxExportBatchBytes == 0 &&
		batch.ScheduledDelayMS == 0
}

func validPushTransport(transport config.ObservabilityV8TransportPlan) bool {
	if transport.Path != "" || transport.Rotation != nil || transport.Listen != "" ||
		transport.Protocol != "" || transport.LoggerName != "" || transport.SignalOverrides != nil ||
		transport.Endpoint == "" || transport.TimeoutMS <= 0 || transport.TLS == nil ||
		transport.TLS.Insecure || len(transport.TLS.CACert) > 4_096 ||
		(transport.TLS.CACert != "" && !filepath.IsAbs(transport.TLS.CACert)) ||
		transport.NetworkSafety == nil || !validPushBatch(transport.Batch) {
		return false
	}
	maxDurationMilliseconds := int64(^uint64(0)>>1) / int64(time.Millisecond)
	return int64(transport.TimeoutMS) <= maxDurationMilliseconds
}

func validPushBatch(batch *config.ObservabilityV8BatchSource) bool {
	return validQueue(batch) && batch.MaxExportBatchSize >= 1 && batch.MaxExportBatchSize <= maxBatchItems &&
		batch.MaxExportBatchSize <= batch.MaxQueueSize &&
		batch.MaxExportBatchBytes >= minBatchBytes && batch.MaxExportBatchBytes <= maxBatchBytes &&
		batch.ScheduledDelayMS >= 1 && batch.ScheduledDelayMS <= maxBatchDelayMS
}

func validSplunkTransport(transport config.ObservabilityV8TransportPlan) bool {
	if !validPushTransport(transport) || transport.Method != "" || transport.Headers != nil ||
		transport.BearerEnv != "" || transport.BearerCredential != "" ||
		!validTokenReference(transport.TokenEnv, transport.TokenCredential) {
		return false
	}
	if len(transport.Index) > maxWireValueBytes || len(transport.Source) > maxWireValueBytes ||
		len(transport.SourceType) > maxWireValueBytes || len(transport.SourceTypeOverrides) > 1_024 {
		return false
	}
	for action, sourceType := range transport.SourceTypeOverrides {
		if !observability.IsStableToken(string(action)) || sourceType == "" || len(sourceType) > 256 {
			return false
		}
	}
	return true
}

func validHTTPJSONLTransport(transport config.ObservabilityV8TransportPlan) bool {
	if !validPushTransport(transport) || transport.TokenEnv != "" || transport.TokenCredential != "" || transport.Index != "" ||
		transport.Source != "" || transport.SourceType != "" || transport.SourceTypeOverrides != nil {
		return false
	}
	if transport.Method != "POST" && transport.Method != "PUT" && transport.Method != "PATCH" {
		return false
	}
	if (transport.BearerEnv != "" || transport.BearerCredential != "") &&
		!validTokenReference(transport.BearerEnv, transport.BearerCredential) {
		return false
	}
	return len(transport.Headers) <= 1_024
}

func validOTLPTransport(transport config.ObservabilityV8TransportPlan, requiredSignals []observability.Signal) bool {
	if transport.Path != "" || transport.Rotation != nil || transport.Listen != "" ||
		transport.Method != "" || transport.TokenEnv != "" || transport.BearerEnv != "" ||
		transport.TokenCredential != "" || transport.BearerCredential != "" ||
		transport.Index != "" || transport.Source != "" || transport.SourceType != "" ||
		transport.SourceTypeOverrides != nil || transport.TimeoutMS <= 0 || transport.TLS == nil ||
		transport.TLS.InsecureSkipVerify || len(transport.TLS.CACert) > 4_096 ||
		(transport.TLS.CACert != "" && !filepath.IsAbs(transport.TLS.CACert)) ||
		(transport.TLS.Insecure && transport.TLS.CACert != "") || transport.NetworkSafety == nil ||
		!validPushBatch(transport.Batch) || len(transport.Headers) > 128 {
		return false
	}
	if transport.Protocol != otlp.ProtocolGRPC && transport.Protocol != otlp.ProtocolGRPCProtobuf &&
		transport.Protocol != otlp.ProtocolHTTP && transport.Protocol != otlp.ProtocolHTTPProtobuf {
		return false
	}
	maxDurationMilliseconds := int64(^uint64(0)>>1) / int64(time.Millisecond)
	if int64(transport.TimeoutMS) > maxDurationMilliseconds {
		return false
	}
	for _, signal := range requiredSignals {
		override, hasOverride := transport.SignalOverrides[signal]
		if transport.Endpoint == "" && (!hasOverride || override.Endpoint == "") {
			return false
		}
	}
	if transport.Protocol == otlp.ProtocolGRPC || transport.Protocol == otlp.ProtocolGRPCProtobuf {
		for _, override := range transport.SignalOverrides {
			if override.Path != "" {
				return false
			}
		}
	}
	return true
}

func hasAuthenticationLikeHeader(headers map[string]string) bool {
	for name := range headers {
		normalized := strings.ToLower(name)
		if normalized == "authorization" || normalized == "proxy-authorization" ||
			strings.Contains(normalized, "api-key") || strings.Contains(normalized, "apikey") ||
			strings.Contains(normalized, "token") || strings.Contains(normalized, "secret") {
			return true
		}
	}
	return false
}

func (factory *Factory) emitOTLPWarnings(destination config.ObservabilityV8EffectiveDestination, credentials bool) {
	transport := destination.Transport
	if transport.TLS != nil && transport.TLS.Insecure {
		emitFactoryWarning(factory.warnings, push.Warning{Destination: destination.Name, Code: push.WarningTLSVerificationDisabled})
	}
	if transport.NetworkSafety != nil && transport.NetworkSafety.AllowPrivateNetworks {
		emitFactoryWarning(factory.warnings, push.Warning{Destination: destination.Name, Code: push.WarningPrivateNetworksAllowed})
	}
	if transport.NetworkSafety != nil && transport.NetworkSafety.AllowCGNAT {
		emitFactoryWarning(factory.warnings, push.Warning{Destination: destination.Name, Code: push.WarningCGNATAllowed})
	}
	if transport.TLS != nil && transport.TLS.Insecure && credentials {
		emitFactoryWarning(factory.warnings, push.Warning{Destination: destination.Name, Code: push.WarningPlaintextCredentials})
	}
}

func emitFactoryWarning(observer push.WarningObserver, warning push.Warning) {
	if observer == nil {
		return
	}
	defer func() { _ = recover() }()
	observer.ObservePushWarning(warning)
}

func validSecretReference(reference string) bool {
	return secretReferencePattern.MatchString(reference)
}

// validTokenReference accepts exactly one of an env reference and a
// protected credential name.
func validTokenReference(env, credential string) bool {
	if credential != "" {
		return env == "" && config.ValidEnterpriseCredentialName(credential)
	}
	return validSecretReference(env)
}

func validHeaderValue(value string) bool {
	if len(value) > maxHeaderBytes || !utf8.ValidString(value) {
		return false
	}
	for _, character := range value {
		if character == '\r' || character == '\n' || character == 0 || character == 0x7f {
			return false
		}
	}
	return true
}

func validToken(value string) bool {
	if value == "" || len(value) > maxSecretBytes || !utf8.ValidString(value) {
		return false
	}
	for _, character := range value {
		if character <= 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

func noopCleanup() observabilityruntime.DestinationAdapterCleanup {
	return func(context.Context) error { return nil }
}

func retryableCleanup(
	operation func(context.Context) error,
) observabilityruntime.DestinationAdapterCleanup {
	var mutex sync.Mutex
	complete := false
	return func(ctx context.Context) error {
		mutex.Lock()
		defer mutex.Unlock()
		if complete {
			return nil
		}
		if operation == nil {
			return newError(ErrorInvalidDependencies)
		}
		if err := operation(ctx); err != nil {
			return err
		}
		complete = true
		return nil
	}
}

func nilInterface(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
