<!--
Copyright 2026 Cisco Systems, Inc. and its affiliates

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

SPDX-License-Identifier: Apache-2.0
-->

# DefenseClaw for macOS

Native SwiftUI companion app for [Cisco DefenseClaw](https://github.com/cisco-ai-defense/defenseclaw). The app provides a menu-bar status view, native dashboards and setup flows, and one-click install and update through the release's `install.sh`.

![Overview dashboard](images/overview.png)

## Release package

The DefenseClaw release workflow publishes two Apple Silicon artifacts containing the same app:

- `DefenseClawMac-<version>-macos-arm64.dmg` — the drag-to-Applications installer. Mount it, drag `DefenseClawMac.app` to `/Applications`, launch it, then select **Install DefenseClaw Runtime** on first run.
- `DefenseClawMac-<version>-macos-arm64.zip` — the app with `DefenseClawMac.app` at the archive root. The release's `install.sh` unpacks it with `ditto -xk` when it updates the app.

The app does not embed the runtime. **Install DefenseClaw Runtime** (first run) installs the release matching the app's version, and **Update** installs the latest release. Both download that release's `install.sh` and `checksums.txt`, verify the script's SHA-256, and run `install.sh --yes` with `DEFENSECLAW_APP_PATH` set to the running app. The installer installs or upgrades the CLI and gateway, replaces the app bundle, and rolls back automatically if a step fails; output streams to the Activity panel, and the app restarts into the new bundle when it changed. Configuration, tokens, and the audit database are preserved.

The production GitHub release workflow Developer ID signs and notarizes the app
when all Apple credentials are available. If all five are absent, it publishes
ad-hoc-signed artifacts under the same names and reports them as unverified. A
partial credential group, or any invalid configured credential, stops the
release instead of silently falling back.

### Optional production Apple verification

Add these secrets to the GitHub `release` environment:

- `MACOS_DEVELOPER_ID_P12_BASE64`: base64-encoded Developer ID Application certificate and private key (`.p12`).
- `MACOS_DEVELOPER_ID_P12_PASSWORD`: password for that `.p12`.
- `MACOS_SIGNING_IDENTITY`: optional explicit `Developer ID Application: ...` identity; the script discovers it from the imported certificate when omitted.
- `MACOS_NOTARY_KEY_BASE64`: base64-encoded App Store Connect API private key (`.p8`).
- `MACOS_NOTARY_KEY_ID`: App Store Connect API key ID.
- `MACOS_NOTARY_ISSUER_ID`: App Store Connect issuer ID.

All five signing/notary values produce notarized release assets. Production,
local, and pull-request builds may omit all five to produce ad-hoc-signed,
unverified assets; partial credentials fail in every mode. Certificates are
imported into a temporary keychain, sensitive temporary files are removed on
exit, and the original user keychain search list is restored.

## Files the administrator repair holds

When the administrator repair hands a root-owned file back to your account, it first moves the file into a root-only holding folder, `/private/var/db/com.cisco.defenseclaw.macos.GatewayAdmin`, changes it there and moves it back under its own name. A file that cannot go back stays in that folder with a record of where it came from, and the repair summary names the folder and the file. The next repair of the same folder returns it. If something else already uses the file's name, the file goes back next to it as `<name>.defenseclaw-kept`.

The holding folder is on the startup disk with the account homes. A file in a home on another volume cannot be moved into it, so the repair does not hand that file over and lists it as refused.

When a repair ends with nothing held, it removes the holding folder. Before you remove DefenseClawMac, run the repair once more: it returns every held file or lists the ones it could not. If the folder is still there afterward, its files are the ones the summary named; move each back by hand as root, then remove the folder with `sudo rmdir`.

## Requirements

- Apple Silicon Mac (`arm64`)
- macOS 14 or newer
- Network access to GitHub and, while `install.sh` runs, PyPI/uv/Python distribution endpoints
- Xcode 16 or newer to build from source

## Build and test

From the DefenseClaw repository root:

```bash
make macos-app-test
make macos-app-build
```

To reproduce the release package locally:

```bash
make macos-app-release
```

The target writes the DMG and zip to `dist/`. Local invocations without Apple
credentials produce ad-hoc, unverified artifacts under the release names. The
production workflow signs and notarizes when the complete credential set is
available.

## Runtime connections

The app reads these sources from the local DefenseClaw installation.

| Source | Path / address |
|---|---|
| Gateway REST API | `http://127.0.0.1:<gateway.api_port>` (default 18970) |
| Audit DB (read-only) | `~/.defenseclaw/audit.db` |
| Event stream | `~/.defenseclaw/gateway.jsonl` |
| Logs | `~/.defenseclaw/gateway.log`, `~/.defenseclaw/watchdog.log` |
| Configuration | `~/.defenseclaw/config.yaml`, `~/.defenseclaw/.env` |
| Actions | `defenseclaw`, `defenseclaw-gateway` |

Read-only state is loaded from local files or the gateway. State-changing operations run through the DefenseClaw CLI and appear in the Activity panel. Secrets are sent over hidden standard input rather than command-line arguments.

## Codex Computer Use Review (Preview)

In the signed, per-user app at `/Applications/DefenseClawMac.app`, open **Protect** → **Computer Use** and select **Request Codex review**. The gateway checks that the installed Codex clients can load the dedicated fail-closed hook before it enables it. Relaunch Codex Desktop to read the current registration. **Requested** shows that the preference is saved.

A matching action-mode confirmation policy can hold a Computer Use call. **Authenticate to approve** releases that call, which may contain several desktop actions. **Stop computer use** denies the pending call and further Computer Use calls in the same Codex turn. Other Codex tools and actions already in progress follow their own controls. Closing the review denies the held call. An interrupted hook can leave Computer Use blocked until the next turn. Use **Authenticate to clear review** to turn the request off, then relaunch Codex Desktop.

An authenticated action review waits for DefenseClaw capture and upload work to finish before opening. If that work has not cleared within two seconds, the held action is denied. Automatic monitoring pauses during review. Start a new manual monitoring session after review if you still need it.

## Request Skydive Stop

In the per-user app, open **Protect** → **Computer Use**, then expand **Skydive task controls**. Grant Accessibility when prompted. Select **Request Skydive Stop** when **Stop control** shows **Available**. Skydive can expose Stop while a draft is still unsent. DefenseClaw checks the signed Skydive process and its native Stop controls immediately before dispatch. **Stop requested in Skydive** means macOS accepted the Accessibility request. Actions already sent to the target app can still complete.

The control runs independently of Screen Monitoring and TypeSafe. It depends on Skydive's native Accessibility controls. Use the provider's Stop if DefenseClaw cannot confirm that Stop is available.

## Screen Monitoring (Preview)

Screen Monitoring is available in the unmanaged macOS app and starts off. Under **Visual Rules**, add conditions in natural language and switch on the rules you want to use. **Save rules** stores the rule choices without enabling capture. Rule editing is available after monitoring stops. To enable automatic monitoring, enter a TypeSafe API key, select **Enable Skydive Monitoring and Send to TypeSafe**, and grant macOS screen recording access. DefenseClaw stores the key in macOS Keychain.

Automatic monitoring follows the entire display under the pointer while the signed OpenAI Skydive app is running. DefenseClaw verifies the running app before starting capture and verifies any new instance when Skydive relaunches. It works with regular Chrome and other visible apps. Capture can include the user's own activity while Skydive is idle. Quit Skydive or turn off automatic monitoring to stop. Outside a desktop hold, automatic monitoring continues after a Stop request while the app stays open. If capture is interrupted, check the status in the app and select **Resume Monitoring** when available. Turn off automatic monitoring before starting a manual session for Codex Computer Use.

**Hold foreground clicks on a Skydive rule match** starts off. Select it under **TypeSafe Jev**, then enable monitoring or select **Save Skydive Settings** if monitoring is already enabled. Manual monitoring has its own **Hold foreground clicks when a manual rule matches** setting.

1. Open **Settings** → **Screen Monitoring**, expand **Manual screen session**, then select **Preview Display**. Grant macOS screen recording permission if prompted, then move the pointer to the display you want to preview during the countdown.
2. Check the local preview. Once monitoring starts, later requests can contain the visible content of any display the pointer moves onto.
3. Enter your TypeSafe API key and make at least one visual rule active. The app stores the key in macOS Keychain.
4. Start the session using the explicit TypeSafe consent button. See its status in Settings or the menu bar and stop it when the task ends. A manual session can see both agent and user activity on the display.

When rules match and the hold is enabled, DefenseClaw pauses screen capture and TypeSafe uploads before opening one review with the matching rules and the image that triggered it. The review covers connected displays to intercept ordinary clicks and requests keyboard focus. Direct Accessibility actions, file operations, and background automation can continue.

**Approve and continue task** authenticates with macOS, releases the hold, and returns focus to the app that was being monitored when possible. **Cancel task** checks for the native Stop control before authentication and verifies the same signed Skydive process before dispatch. A different task can start within that process while authentication is pending. The request runs locally while capture and uploads are paused.

After authentication, DefenseClaw releases the hold when the same Skydive app returns to idle. The notification says whether Skydive accepted Stop or was already idle by the time authentication finished. If DefenseClaw cannot confirm that Skydive is idle, the hold stays open. Choose **Return to desktop** to release it, or **Stop monitoring and release** to end the session and release it. Either choice requires macOS authentication while the hold is active.

The app compares frames locally and keeps screenshots in memory. It sends a new image when the display changes and keeps the latest changed frame while a request is in flight. Brief intermediate changes can be missed. While desktop holds are enabled, continued display changes can defer a hold until the display settles. Switching displays discards frames from the previous display. After a connection error or timeout, the app makes one retry within the same monitoring session. If the connection fails again or TypeSafe rejects the request, the app stops monitoring and shows the error. TypeSafe may have processed a request that timed out.

Each request sends one display image and the entered conditions to `https://api.typesafe.ai/v1/systemone` for classification by `jev-1.16.0`. A screenshot can include personal information visible on the display. TypeSafe's image support is experimental. Use **Forget saved key** to remove the credential from Keychain.

This optional feature needs HTTPS access to `api.typesafe.ai` on port 443. Requests use your TypeSafe account and incur its API charges. See [TypeSafe pricing](https://typesafe.ai/pricing) and [how TypeSafe handles request data](https://help.typesafe.ai/articles/5974925716).

## Action Review (Preview)

A compatible executor can hold a proposed action and launch `DefenseClawMac --action-review-stdio` to present it for review. **Approve action** lets the executor recheck and execute that action once. **Cancel action** asks the executor to cancel. When the executor supports handoff, **Take control** transfers control of its managed surface to the operator. **Return control** transfers it back. The executor should discard the pending action on takeover and review again if the agent retries after handback.

The executor owns the pending action, expiry, and outcome. It starts the app as a subprocess with private pipes and writes one JSON object per line to standard input. Each update contains `state`, `message`, and a unique `revision`. The supported states are `preparing`, `pending`, `manual`, `stale`, and `terminal`. The app writes the selected `action` and matching `revision` on standard output. Treat a closed pipe before an accepted decision as cancellation. The review mode runs independently of Screen Monitoring and only receives the description the executor sends.

Use `--require-operator-authentication` for an executor on the same desktop as the agent. This mode offers Approve and Cancel. While a decision is pending, the app covers connected displays and keeps Action Review available. Approval requires macOS owner authentication. The cover clears when the decision is resolved, expires, or closes. The executor continues to own the held action.

After **Take control**, the executor can include its target's process ID as `foregroundProcessID` in the `manual` update. The app requests a cooperative focus handoff to that process. macOS decides whether to grant focus. The executor enforces the control transfer independently of the focus request.

## Maintaining the imported app

The source was imported from the standalone macOS repository. See [UPSTREAM.md](UPSTREAM.md) for provenance and [UPDATING.md](UPDATING.md) for the exact refresh, licensing, build, and review procedure.

All source is licensed under the repository's Apache License 2.0. See [LICENSE](../../LICENSE), [NOTICE](../../NOTICE), and [ASSET_LICENSES.md](ASSET_LICENSES.md).
