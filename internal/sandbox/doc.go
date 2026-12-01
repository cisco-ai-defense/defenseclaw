// Package sandbox is the root of DefenseClaw's sandbox layer. It holds no
// code yet: it documents the layout and guards it (layout_test.go).
//
// Layout:
//
//   - Backend-neutral packages sit directly under internal/sandbox: packs
//     (the pack loader and resolver; packs.Effective is the resolved sandbox
//     policy of one run), egress (the DefenseClaw egress proxy, its feeds and
//     the network-safety guard), workspace (mount snapshot/review/undo and
//     copy stage/pull/apply), nestguard (the nested-repository guard),
//     wrapper (agent command wrappers), harness (the harness catalog),
//     sandboxapi (the /api/v1/sandbox wire contract) and sandboxcli (the
//     `defenseclaw sandbox` command tree).
//   - Each backend has its own subtree: internal/sandbox/openshell (NVIDIA
//     OpenShell: client, manager, images, policy rendering, triage, OCSF).
//
// Rules, checked by TestSandboxLayout:
//
//   - A neutral package does not import a backend package, except the
//     imports recorded in backendDebt, which only shrinks: the copy-mode
//     transport in workspace, and the OpenShell setup, doctor and image
//     flows in sandboxcli and harness, still use the OpenShell client.
//   - A backend package does not import another backend.
//
// The registry, bindings, relay and runtime names stay in internal/sandboxreg,
// internal/sandboxauth, internal/sandboxrelay and internal/sandboxruntime.
package sandbox
