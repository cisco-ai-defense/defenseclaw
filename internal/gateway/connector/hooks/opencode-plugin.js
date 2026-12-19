// defenseclaw-managed-plugin v7
// DefenseClaw opencode bridge plugin — DO NOT EDIT.
//
// opencode auto-loads JS/TS plugins from ~/.config/opencode/plugins/ at
// startup (https://opencode.ai/docs/plugins/). This dependency-free
// bridge forwards each tool call to the local DefenseClaw gateway and
// aborts the tool — by throwing, exactly like opencode's own
// .env-protection example — when the gateway returns a block decision.
//
{{if .Sandbox}}// OpenShell sandbox variant: DefenseClaw's overlay image installs this file
// root-owned and registers it from the managed /etc/opencode/opencode.json,
// which user and project config cannot remove (OpenCode merges plugin lists).
// The hook ingress address and the fail mode are baked at image build and
// hooks always fail closed. The only runtime input is the per-sandbox binding
// token, an OpenShell provider placeholder read from the process environment
// for every request; the supervisor swaps in the real credential only on the
// ingress endpoint. Each request carries a fresh idempotency key and is
// retried once on a transport failure or relay 502/503/504, because the
// OpenShell relay occasionally drops a request.
{{else}}// The gateway address, stable scoped-token sidecar path, and fail mode are
// substituted in at setup time. The token itself is loaded and validated for
// every request, so a transactional rotation never leaves a replacement
// credential in this longer-lived plugin. DefenseClaw's Teardown removes this
// file (managed-file backup heal).
{{end}}//
// Wire contract: POST {hook_event_name, tool_name, tool_input,
// tool_response, cwd} to
// /api/v1/opencode/hook; the response carries hook_output={decision,
// reason}; decision "deny"/"block" aborts the tool.

import { AsyncLocalStorage } from "node:async_hooks";
import { execFile{{if not .Sandbox}}, execFileSync{{end}} } from "node:child_process";
{{if not .Sandbox}}import { lstatSync, readFileSync } from "node:fs";
{{end}}
{{if .Sandbox}}import { randomUUID } from "node:crypto";
import { lstat } from "node:fs/promises";
{{else}}import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { lstat, mkdir, open } from "node:fs/promises";
{{end}}import { {{if not .Sandbox}}homedir, {{end}}userInfo } from "node:os";
{{if not .Sandbox}}import { stat } from "node:fs/promises";
import { dirname, isAbsolute, join } from "node:path";
{{end}}
// DC_-prefixed constants are non-secret values baked in at setup time, not
// env-var reads — the envvars registry gate scans for DEFENSECLAW_* tokens.
const DC_API_ADDR = "{{.APIAddr}}";
{{if .Sandbox}}const DC_FAIL_MODE = "closed"; // sandbox hooks always fail closed
const DC_TRANSPORT_FAIL_MODE = DC_FAIL_MODE;
const DC_TIMEOUT_MS = {{.SandboxMaxTime}}000;
const DC_RETRY_TIMEOUT_MS = {{.SandboxRetryMaxTime}}000;
// OpenShell placeholders (openshell:resolve:env:v<revision>_<KEY>) and the
// host token alphabet; anything else is never sent.
const DC_TOKEN_PATTERN = /^[A-Za-z0-9:._-]{1,512}$/;
// The standalone managed-install hook socket, foreign-hook guard and install
// marker never apply in a sandbox: the plugin always posts to the ingress.
const DC_HOOK_SOCKET = "";
const DC_FOREIGN_GUARD = "";
const DC_INSTALL_MARKER = "";
const DC_LIFECYCLE_MARKER = "";
const DC_EMERGENCY_LATCH = "";
{{else}}const DC_TOKEN_FILE = "{{.TokenFileJS}}";
const DC_FAIL_MODE = "{{if and .Managed .SecureClient}}{{.FailMode}}{{else}}closed{{end}}"; // per-user and standalone hooks stay closed
// The installed mode is the fail mode: DEFENSECLAW_FAIL_MODE in the process
// environment is not read (GAP-0315). As in the shell hooks,
// DEFENSECLAW_STRICT_AVAILABILITY closes a gateway outage (GAP-0035); it can
// never open a closed plugin.
const DC_TRANSPORT_FAIL_MODE = ["1", "true", "TRUE", "yes", "YES"].includes(String(process.env.DEFENSECLAW_STRICT_AVAILABILITY || "")) ? "closed" : DC_FAIL_MODE;
// Standalone managed installs talk to the gateway's peer-authorized unix
// hook socket instead of the TCP API: the gateway identifies the caller by
// kernel-verified uid, so no bearer token leaves this process, and a user
// who binds the TCP port during a gateway restart receives nothing. Empty
// keeps the TCP transport (per-user installs).
const DC_HOOK_SOCKET = "{{.HookSocketJS}}";
const DC_SERVICE_UID = Number("{{.ServiceUID}}");
// Standalone managed installs also run the administrator-owned hook binary
// before each tool call: it applies the organization's foreign-hook guard
// (unapproved project or user plugins that could change a tool call after
// DefenseClaw checks it). Empty skips the check (per-user installs).
const DC_FOREIGN_GUARD = "{{.ForeignHookGuardJS}}";
// Windows standalone installs name an administrator-owned directory that
// exists exactly while the deployment is installed. Uninstall removes it but
// cannot remove this plugin from a signed-out user's profile, so once the
// gateway is unreachable or the credential is gone AND the marker is gone,
// the deployment was uninstalled and this plugin stops failing closed. A
// standard user cannot remove the marker. Empty keeps the fail mode.
const DC_INSTALL_MARKER = "{{.InstallMarkerJS}}";
// The standalone Unix lifecycle publishes this public, root-owned marker
// before it can stop the gateway and removes it after readiness or recovery.
const DC_LIFECYCLE_MARKER = "{{.LifecycleMarkerJS}}";
// Standalone managed installs publish this zero-PII outage latch while an
// Emergency Stop is engaged so gateway outages stay closed for matching
// connectors and non-purge uninstalls do not reopen enforcement.
const DC_EMERGENCY_LATCH = "{{.EmergencyLatchJS}}";
// Windows standalone installs reach the gateway over loopback TCP, where a
// local user can hold the port while the gateway restarts, and this plugin
// cannot compare the listener with the gateway service the way the hook
// binary does. "1" makes it ask the listener to prove it can derive this
// user's credential before sending that credential or any hook payload: the
// proof request carries only the credential's SHA-256 and a fresh nonce, so
// an impostor gets nothing to replay and no chance to answer with a
// verdict. Empty skips the proof (per-user installs, Secure Client, and the
// hook socket, whose owner is verified instead).
const DC_LISTENER_PROOF = "{{.ListenerProofJS}}";
// Per-user plugins ask the native gateway binary to verify the connected
// listener's account before each request. The proof above serves managed TCP.
const DC_PER_USER_NATIVE_POST = "{{if and (not .Managed) (not .SecureClient)}}1{{end}}";
// The Windows PowerShell that checks the helper's owner and DACL: setup
// resolves the system directory with GetSystemDirectoryW, so a Windows
// installed outside C:\Windows runs its own copy.
const DC_WINDOWS_POWERSHELL = "{{.WindowsPowerShellJS}}";
// The gateway binary of the install that rendered this plugin, which a
// per-user plugin runs for hook-post and session facts: native Windows Setup
// renders the one in its install root's bin folder (GAP-1847). Empty keeps the
// .gateway-helper record that install.sh and install.ps1 write for ~/.local/bin.
const DC_GATEWAY_BINARY = "{{.GatewayBinaryJS}}";
const DC_LISTENER_PROOF_DOMAIN = "defenseclaw.listener-proof.v1";
const DC_TIMEOUT_MS = 10000;
const DC_TOKEN_PATTERN = /^[0-9a-f]{64}$/;
const DC_MAX_TOKEN_FILE_BYTES = 4096;
{{end}}
// V2 pins each inspected tool event before awaiting any verdict.
let DC_ARGUMENTS_AUTHORITATIVE = false;
let DC_LATER_PLUGIN_COUNT = 0;
let DC_MCP_IDENTITY_STATUS = "unverified";

// defenseclawIdentityHeaders reports which end user this plugin runs as.
//
// Under a managed install the gateway runs as a service account, so it cannot
// see whose session a request belongs to; the plugin is in-session and can.
// A value that is not a safe header field is dropped rather than sanitized, so
// a hostile account name cannot smuggle a second header into every hook call.
async function defenseclawIdentityHeaders() {
  const headers = {};
  let info;
  try {
    info = userInfo();
  } catch (_) {
    // No identity is a supported outcome: the record is emitted unattributed
    // rather than wrongly attributed.
    return headers;
  }
  // uid is -1 on Windows, where no POSIX uid exists. Reporting it would put a
  // value in user.id that belongs to neither identifier namespace.
  if (typeof info.uid === "number" && info.uid >= 0) {
    headers["X-DefenseClaw-User-Id"] = String(info.uid);
  }
  if (defenseclawSafeIdentityValue(info.username)) {
    headers["X-DefenseClaw-User-Name"] = info.username;
  }
  const facts = await defenseclawSessionFactsHeader();
  if (facts !== "") {
    headers["X-DefenseClaw-Session-Facts"] = facts;
  }
  return headers;
}

{{if not .Sandbox}}// The Kerberos principal of this login sits in a credential cache the plugin
// cannot read (a KCM cache is a socket protocol), so a DefenseClaw binary reads
// it: `hook session-facts` prints the whole X-DefenseClaw-Session-Facts value,
// the principal included, and keeps its own five-minute cache in
// ~/.defenseclaw. A managed install runs its administrator-owned hook binary
// (DC_FOREIGN_GUARD); a per-user install runs its install's gateway binary
// (DC_GATEWAY_BINARY, or ~/.local/bin). No answer is a supported outcome: the SSH and logind
// variables alone follow.
const DC_SESSION_FACTS_TTL_MS = 300000;
const DC_SESSION_FACTS_RETRY_MS = 30000;
const DC_SESSION_FACTS_READ_MS = 250;
let DC_SESSION_FACTS = { key: "", value: "", until: 0 };

// The modification time of this login's FILE or DIR Kerberos credential
// cache is part of the session facts key: a new kinit into the same cache
// changes the principal while every session variable stays the same
// (GAP-1139). KCM, KEYRING and API caches have no file; the variables alone
// key them. The stat runs off the event loop and gets
// DC_CREDENTIAL_CACHE_STAT_MS; calls share one stat, and one still
// unanswered after that (a stalled network or FUSE mount) reads as null: the
// call sends the session variables alone.
const DC_CREDENTIAL_CACHE_STAT_MS = 250;
let DC_CREDENTIAL_CACHE_STAT = { pending: null, since: 0 };

async function defenseclawCredentialCacheStamp() {
  const name = String(process.env.KRB5CCNAME || "");
  let path = name;
  if (name === "") path = typeof process.getuid === "function" ? "/tmp/krb5cc_" + process.getuid() : "";
  else if (name.startsWith("FILE:")) path = name.slice(5);
  else if (name.startsWith("DIR::")) path = name.slice(5);
  else if (name.startsWith("DIR:")) path = name.slice(4);
  if (!path.startsWith("/")) return "";
  const now = Date.now();
  if (DC_CREDENTIAL_CACHE_STAT.pending === null) {
    const pending = stat(path).then((info) => String(info.mtimeMs), () => "");
    DC_CREDENTIAL_CACHE_STAT = { pending, since: now };
    pending.then(() => {
      if (DC_CREDENTIAL_CACHE_STAT.pending === pending) DC_CREDENTIAL_CACHE_STAT = { pending: null, since: 0 };
    });
  }
  const left = DC_CREDENTIAL_CACHE_STAT.since + DC_CREDENTIAL_CACHE_STAT_MS - now;
  if (left <= 0) return null;
  let timer;
  const overdue = new Promise((resolve) => { timer = setTimeout(resolve, left, null); });
  try {
    return await Promise.race([DC_CREDENTIAL_CACHE_STAT.pending, overdue]);
  } finally {
    clearTimeout(timer);
  }
}

async function defenseclawFullSessionFacts() {
  const env = process.env;
  const stamp = await defenseclawCredentialCacheStamp();
  // The binary would wait on a stalled credential cache too.
  if (stamp === null) return "";
  const key = [env.KRB5CCNAME, env.XDG_SESSION_ID, env.SSH_CONNECTION, env.SSH_TTY, stamp]
    .map((v) => String(v || "")).join("|");
  const now = Date.now();
  if (DC_SESSION_FACTS.key === key && now < DC_SESSION_FACTS.until) return DC_SESSION_FACTS.value;
  let value = "";
  try {
    const binary = DC_FOREIGN_GUARD || (DC_PER_USER_NATIVE_POST
      ? defenseclawPerUserNativePostBinary()
      : join(homedir(), ".local", "bin", process.platform === "win32" ? "defenseclaw-gateway.exe" : "defenseclaw-gateway"));
    let child;
    let timer;
    const read = new Promise((resolve) => {
      child = execFile(binary, ["hook", "session-facts"], {
        timeout: DC_SESSION_FACTS_READ_MS, maxBuffer: 4096, windowsHide: true,
      }, (err, stdout) => resolve(err ? "" : String(stdout).trim()));
    });
    const deadline = new Promise((resolve) => {
      timer = setTimeout(() => { if (child) child.kill(); resolve(""); }, DC_SESSION_FACTS_READ_MS);
    });
    const out = await Promise.race([read, deadline]);
    clearTimeout(timer);
    if (out.startsWith("v1;") && out.length <= 1024 && /^[A-Za-z0-9._@\/:;=-]+$/.test(out)) value = out;
  } catch (_) {
    // No binary or no answer: the caller falls back to the SSH variables.
  }
  DC_SESSION_FACTS = { key, value, until: now + (value ? DC_SESSION_FACTS_TTL_MS : DC_SESSION_FACTS_RETRY_MS) };
  return value;
}

{{end}}// defenseclawSessionFactsHeader renders the claimed SSH and logind session
// facts as the X-DefenseClaw-Session-Facts value the hook runner also sends.
// Each value is dropped unless it matches the header's allowlisted charset.
async function defenseclawSessionFactsHeader() {
{{if not .Sandbox}}  const full = await defenseclawFullSessionFacts();
  if (full !== "") return full;
{{end}}  const env = process.env;
  const address = String(env.SSH_CONNECTION || "").trim().split(/\s+/)[0] || "";
  const tty = String(env.SSH_TTY || "").replace(/^\/dev\//, "");
  const session = String(env.XDG_SESSION_ID || "");
  const kind = address !== "" || tty !== "" ? "ssh" : (session !== "" ? "local" : "");
  const parts = ["v1"];
  for (const [key, value] of [["k", kind], ["tty", tty], ["ls", session], ["ca", address]]) {
    if (value.length > 0 && value.length <= 256 && /^[A-Za-z0-9._@\/:-]+$/.test(value)) {
      parts.push(key + "=" + value);
    }
  }
  return parts.length > 1 ? parts.join(";") : "";
}

// defenseclawSafeIdentityValue mirrors the account-name allowlist the POSIX
// hooks apply in their shared hardening helper.
function defenseclawSafeIdentityValue(value) {
  return typeof value === "string" && value.length > 0 && value.length <= 256 &&
    /^[A-Za-z0-9._-]+$/.test(value);
}

// V2's MCP catalog uses this sanitizer for exposed tool names.
function defenseclawSanitizeMCPName(value) {
  return String(value || "").replace(/[^a-zA-Z0-9_-]/g, "_");
}

async function defenseclawDeploymentRemoved() {
  if (await defenseclawEmergencyLatchHeld()) return false;
  if (!DC_INSTALL_MARKER) return false;
  try {
    await lstat(DC_INSTALL_MARKER);
    return false;
  } catch (err) {
    return !!err && err.code === "ENOENT";
  }
}

const DC_EMERGENCY_STOP_OUTAGE_TEXT = "DefenseClaw blocked this tool call: emergency stop is active and the DefenseClaw gateway is unreachable.";

async function defenseclawEmergencyLatchHeld() {
{{if .Sandbox}}  return false;
{{else}}  if (!DC_EMERGENCY_LATCH) return false;
  let info;
  try {
    info = await lstat(DC_EMERGENCY_LATCH);
  } catch (err) {
    return !err || err.code !== "ENOENT";
  }
  if (!info.isFile() || info.size > 4096) return true;
  if (process.platform !== "win32" && (info.uid !== 0 || (info.mode & 0o022) !== 0)) return true;
  try {
    const text = String(readFileSync(DC_EMERGENCY_LATCH, "utf8"));
    if (text.length === 0 || text.includes("\0") || text.includes("\r")) return true;
    const lines = text.split("\n");
    if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
    if (lines.length < 2 || lines.length - 1 > 64) return true;
    const header = lines[0].split(" ");
    if (header.length !== 2 || header[0] !== "emergency-stop-latch-v1" || !/^[1-9][0-9]*$/.test(header[1])) return true;
    const nowUnix = Math.floor(Date.now() / 1000);
    let matched = false;
    for (let i = 1; i < lines.length; i++) {
      const parts = lines[i].split(" ");
      if (parts.length !== 2 || !/^[0-9]+$/.test(parts[0])) return true;
      const exp = Number(parts[0]);
      if (!Number.isSafeInteger(exp) || exp < 0) return true;
      const active = exp === 0 || nowUnix < exp;
      const scope = parts[1];
      if (scope === "all" || scope === "scoped") {
        if (active) matched = true;
      } else if (scope.startsWith("connectors:")) {
        const list = scope.slice("connectors:".length).split(",");
        if (list.length === 0) return true;
        for (const token of list) {
          if (!/^[a-z0-9_-]{1,64}$/.test(token)) return true;
          if (active && token === "opencode") matched = true;
        }
      } else {
        return true;
      }
    }
    return matched;
  } catch (_) {
    return true;
  }
{{end}}}

async function defenseclawManagedLifecycleHeld() {
  if (!DC_LIFECYCLE_MARKER) return false;
  try {
    await lstat(DC_LIFECYCLE_MARKER);
    return true;
  } catch (err) {
    // Only a definite absence ends the install window.
    return !err || err.code !== "ENOENT";
  }
}

const DC_MANAGED_LIFECYCLE_TEXT = "DefenseClaw is being installed or upgraded on this computer; try again in a moment.";

// defenseclawGatewayJSON parses a gateway answer and refuses one that
// repeats a key in any object. JSON.parse keeps the last copy, so
// {"action":"block","action":"allow"} would read as allow; the native and
// shell hooks refuse such an answer too (GAP-1007). The caller's catch closes
// the call.
function defenseclawGatewayJSON(text) {
  const value = JSON.parse(text);
  const objects = [];
  let keyNext = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"') {
      let end = i + 1;
      while (text[end] !== '"') end += text[end] === "\\" ? 2 : 1;
      const keys = objects[objects.length - 1];
      if (keyNext && keys) {
        const key = JSON.parse(text.slice(i, end + 1));
        if (keys.has(key)) throw new Error("ambiguous gateway answer (repeated key)");
        keys.add(key);
      }
      keyNext = false;
      i = end;
    } else if (c === "{" || c === "[") {
      objects.push(c === "{" ? new Set() : null);
      keyNext = c === "{";
    } else if (c === "}" || c === "]") {
      objects.pop();
      keyNext = false;
    } else if (c === ",") {
      keyNext = objects[objects.length - 1] instanceof Set;
    }
  }
  return value;
}

{{if .Sandbox}}{{if .SandboxSubstrate}}// Agent Substrate actor variant: the plugin holds no token and opens no
// connection of its own. Each post goes through the actor kit's hook-post
// command (stdin {path, headers, body}, stdout {status, body}), which sends it
// in the kit envelope with the actor header placeholder (Substrate egress
// swaps in the actor JWT) over the kit's kept-alive transport, retries once
// and carries the idempotency key. No answer means a non-zero exit, which
// the callers below treat as a transport failure and fail closed.
const DC_HOOK_POST_BINARY = "{{.SandboxHookPostBinary}}";

async function defenseclawToken() {
  return "";
}

async function defenseclawFetch(headers, body) {
  return await new Promise((resolve, reject) => {
    const child = execFile(DC_HOOK_POST_BINARY, ["hook-post"], {
      timeout: DC_TIMEOUT_MS + DC_RETRY_TIMEOUT_MS,
      maxBuffer: 4 << 20,
      windowsHide: true,
    }, (err, stdout) => {
      if (err) return reject(err);
      let out;
      try {
        out = JSON.parse(String(stdout));
      } catch (_) {
        return reject(new Error("hook-post answered something that is not JSON"));
      }
      const status = Number(out && out.status);
      if (!Number.isInteger(status) || status < 100 || status > 599) return reject(new Error("hook-post answered no status"));
      const text = String(out.body == null ? "" : out.body);
      resolve({
        ok: status >= 200 && status < 300,
        status,
        headers: { get: () => null },
        text: async () => text,
      });
    });
    child.stdin.on("error", () => {});
    child.stdin.end(JSON.stringify({ path: "/api/v1/opencode/hook", headers: headers || {}, body }));
  });
}
{{else}}async function defenseclawToken() {
  const token = String(process.env.DEFENSECLAW_SANDBOX_TOKEN || "");
  if (!DC_TOKEN_PATTERN.test(token)) throw new Error("missing or malformed sandbox binding token");
  return token;
}

// defenseclawFetch POSTs to the baked ingress: one attempt, then exactly one
// retry with the same idempotency key after a transport failure (no
// connection, reset, timeout) or a relay 502/503/504. The ingress answers a
// retried key from its dedupe window instead of evaluating the event twice.
async function defenseclawFetch(headers, body) {
  const key = randomUUID();
  let last;
  for (let attempt = 0; attempt < 2; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), attempt === 0 ? DC_TIMEOUT_MS : DC_RETRY_TIMEOUT_MS);
    try {
      const res = await fetch("http://" + DC_API_ADDR + "/api/v1/opencode/hook", {
        method: "POST",
        headers: { ...headers, "X-DefenseClaw-Hook-Idempotency-Key": key },
        body,
        signal: controller.signal,
      });
      if (attempt === 0 && (res.status === 502 || res.status === 503 || res.status === 504)) {
        last = res;
        continue;
      }
      return res;
    } catch (err) {
      last = err;
    } finally {
      clearTimeout(timer);
    }
  }
  if (last instanceof Error) throw last;
  return last;
}
{{end}}{{else}}async function defenseclawToken() {
  const file = await open(DC_TOKEN_FILE, "r");
  try {
    const raw = new Uint8Array(DC_MAX_TOKEN_FILE_BYTES + 1);
    let offset = 0;
    while (offset < raw.byteLength) {
      const { bytesRead } = await file.read(raw, offset, raw.byteLength - offset, offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    if (offset > DC_MAX_TOKEN_FILE_BYTES) throw new Error("oversized scoped hook credential");
    const token = new TextDecoder("utf-8", { fatal: true }).decode(raw.subarray(0, offset)).trim();
    if (!DC_TOKEN_PATTERN.test(token)) throw new Error("invalid scoped hook credential");
    return token;
  } finally {
    await file.close();
  }
}

function defenseclawTrustedSocketOwner(uid) {
  return uid === 0 || (DC_SERVICE_UID > 0 && uid === DC_SERVICE_UID);
}

// defenseclawVerifyHookSocket refuses a hook socket (or its directory, or the
// directory's parent) that root or the gateway service account does not own,
// or that another account could write. Only root or the service account can
// create a socket there, so a verified path cannot be an impostor listener.
async function defenseclawVerifyHookSocket() {
  const dir = dirname(DC_HOOK_SOCKET);
  for (const path of [dirname(dir), dir]) {
    const info = await lstat(path);
    if (!info.isDirectory() || !defenseclawTrustedSocketOwner(info.uid) || (info.mode & 0o022) !== 0) {
      throw new Error("the DefenseClaw hook socket directory is not trusted");
    }
  }
  const socket = await lstat(DC_HOOK_SOCKET);
  if (!socket.isSocket() || !defenseclawTrustedSocketOwner(socket.uid)) {
    throw new Error("the DefenseClaw hook socket is not trusted");
  }
}

// defenseclawSocketRequest sends one request over the verified unix socket
// with node:http when the Bun unix fetch option is unavailable.
async function defenseclawSocketRequest(path, init) {
  const { request } = await import("node:http");
  return await new Promise((resolve, reject) => {
    const req = request({ socketPath: DC_HOOK_SOCKET, path, method: init.method || "POST", headers: init.headers }, (res) => {
      const chunks = [];
      let size = 0;
      res.on("data", (chunk) => {
        size += chunk.length;
        if (size > 1048576) {
          req.destroy(new Error("oversized DefenseClaw gateway response"));
          return;
        }
        chunks.push(chunk);
      });
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        resolve({
          ok: res.statusCode >= 200 && res.statusCode < 300,
          status: res.statusCode,
          headers: { get: (name) => res.headers[String(name).toLowerCase()] ?? null },
          text: async () => text,
        });
      });
      res.on("error", reject);
    });
    req.on("error", reject);
    if (init.signal) init.signal.addEventListener("abort", () => req.destroy(new Error("DefenseClaw gateway timeout")), { once: true });
    req.end(init.body);
  });
}

function defenseclawPeerError(reason) {
  const error = new Error(reason);
  error.code = "DC_PEER_UNVERIFIED";
  return error;
}

// A proof for a listener authorizes only the TCP connection that answered
// it. Keep that socket in one HTTP agent and refuse a later socket before
// writing a bearer or payload; the gateway may stop between the two calls.
async function defenseclawProvenTCPRequest(path, init, token) {
  if (!DC_TOKEN_PATTERN.test(token || "")) throw new Error("invalid scoped hook credential");
  const { Agent, request } = await import("node:http");
  const endpoint = new URL("http://" + DC_API_ADDR);
  const agent = new Agent({ keepAlive: true, maxSockets: 1, maxFreeSockets: 1 });
  let provenSocket;
  const send = (requestPath, method, headers, body, requiredSocket) => new Promise((resolve, reject) => {
    const req = request({
      hostname: endpoint.hostname.replace(/^\[|\]$/g, ""), port: endpoint.port,
      path: requestPath, method, headers, agent, signal: init.signal,
    }, (res) => {
      const chunks = [];
      let length = 0;
      res.on("data", (chunk) => {
        length += chunk.length;
        if (length > 1048576) {
          req.destroy(new Error("oversized DefenseClaw gateway response"));
          return;
        }
        chunks.push(chunk);
      });
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers,
        body: Buffer.concat(chunks).toString("utf8") }));
      res.on("error", reject);
    });
    req.on("error", reject);
    req.on("socket", (socket) => {
      if (requiredSocket && socket !== requiredSocket) {
        req.destroy(defenseclawPeerError("the DefenseClaw gateway listener changed after proving its identity"));
        return;
      }
      if (!requiredSocket) provenSocket = socket;
      req.end(body);
    });
  });
  const nonce = randomBytes(32).toString("hex");
  try {
    const challenge = await send("/api/v1/hook-listener-proof", "GET", {
      "X-DefenseClaw-Connector": "opencode",
      "X-DefenseClaw-Listener-Key-Id": createHash("sha256").update(token).digest("hex"),
      "X-DefenseClaw-Listener-Nonce": nonce,
    }, undefined, undefined);
    const proof = String(challenge.headers["x-defenseclaw-listener-proof"] || "");
    const want = createHmac("sha256", token)
      .update(DC_LISTENER_PROOF_DOMAIN + "\u0000opencode\u0000" + nonce)
      .digest("hex");
    if (challenge.status !== 204 || !/^[0-9a-f]{64}$/.test(proof) ||
        !timingSafeEqual(Buffer.from(proof, "hex"), Buffer.from(want, "hex"))) {
      throw defenseclawPeerError("the DefenseClaw gateway listener did not prove its identity");
    }
    const response = await send(path, init.method || "POST", init.headers, init.body, provenSocket);
    if (response.status >= 300 && response.status < 400) {
      throw defenseclawPeerError("the DefenseClaw gateway redirected a proven hook request");
    }
    return { ok: response.status >= 200 && response.status < 300, status: response.status,
      headers: { get: (name) => response.headers[String(name).toLowerCase()] ?? null },
      text: async () => response.body,
      json: async () => JSON.parse(response.body) };
  } finally {
    agent.destroy();
  }
}

{{if not .Sandbox}}function defenseclawPerUserNativePostBinary() {
  const account = userInfo();
  if (DC_GATEWAY_BINARY) {
    // Windows Setup (GAP-1847): its install root has no ~/.local/bin and no
    // .gateway-helper record; the rendered gateway's folders are checked as 1.0.4 does.
    const directory = dirname(DC_GATEWAY_BINARY);
    const setupPaths = [dirname(directory), directory, DC_GATEWAY_BINARY];
    for (let index = 0; index < setupPaths.length; index++) {
      const info = lstatSync(setupPaths[index]);
      if (info.isSymbolicLink() || (index === setupPaths.length - 1 ? !info.isFile() : !info.isDirectory())) throw new Error("per-user gateway helper path is untrusted");
      if (process.platform !== "win32" && (info.uid !== account.uid || (info.mode & 0o022) !== 0)) throw new Error("per-user gateway helper path is writable by another account");
    }
    return DC_GATEWAY_BINARY;
  }
  const hookDir = dirname(DC_TOKEN_FILE);
  const record = join(hookDir, ".gateway-helper");
  const recordInfo = lstatSync(record);
  if (!recordInfo.isFile() || recordInfo.isSymbolicLink() || recordInfo.size > 4096) throw new Error("per-user gateway helper record is untrusted");
  const content = readFileSync(record, "utf8");
  if (!content.endsWith("\n") || /[\r\n\0]/.test(content.slice(0, -1))) throw new Error("per-user gateway helper record is malformed");
  const binary = content.slice(0, -1);
  const home = dirname(dirname(dirname(binary)));
  if (!isAbsolute(binary) || binary !== join(home, ".local", "bin", process.platform === "win32" ? "defenseclaw-gateway.exe" : "defenseclaw-gateway")) throw new Error("per-user gateway helper path is untrusted");
  const paths = [dirname(hookDir), hookDir, record, home, join(home, ".local"), join(home, ".local", "bin"), binary];
  for (let index = 0; index < paths.length; index++) {
    const info = lstatSync(paths[index]);
    if (info.isSymbolicLink() || ([2, 6].includes(index) ? !info.isFile() : !info.isDirectory())) throw new Error("per-user gateway helper path is untrusted");
    if (process.platform !== "win32" && (info.uid !== account.uid || (info.mode & 0o022) !== 0)) throw new Error("per-user gateway helper path is writable by another account");
  };
  if (process.platform === "win32") {
    // A data directory nested deeper in the profile has its parents up to
    // the profile checked too.
    const root = home.toLowerCase() + "\\";
    for (let dir = dirname(dirname(hookDir)); dir.toLowerCase().startsWith(root); dir = dirname(dir)) paths.push(dir);
    defenseclawCheckWindowsHelperACL(paths);
  }
  return binary;
}

// defenseclawPerUserHookPostBinary picks the small hook-post helper the POSIX
// installer puts beside the gateway (in the same folder), so a hook event does not start the full
// gateway CLI; both read the same JSON request and run the same
// connected-peer check. An install without it (Windows, or an older
// installer's roll-forward) keeps the verified gateway CLI. A present but
// untrusted helper is refused, never bypassed.
function defenseclawPerUserHookPostBinary() {
  const gateway = defenseclawPerUserNativePostBinary();
  const helper = join(dirname(gateway), process.platform === "win32" ? "defenseclaw-hook-post.exe" : "defenseclaw-hook-post");
  let info;
  try {
    info = lstatSync(helper);
  } catch (error) {
    if (error && error.code === "ENOENT") return gateway;
    throw error;
  }
  if (info.isSymbolicLink() || !info.isFile()) {
    throw new Error("per-user hook helper path is untrusted");
  }
  if (process.platform !== "win32" && (info.uid !== userInfo().uid || (info.mode & 0o022) !== 0)) {
    throw new Error("per-user hook helper path is writable by another account");
  }
  return helper;
}

function defenseclawCheckWindowsHelperACL(paths) {
  // Windows stat mode bits do not represent the DACL. The system
  // PowerShell (DC_WINDOWS_POWERSHELL) checks every path before a
  // bearer-bearing helper launch: its owner is this account, SYSTEM,
  // Administrators (an elevated install) or TrustedInstaller, and no other
  // principal may write it. An OWNER RIGHTS (S-1-3-4) entry, which the
  // DefenseClaw CLI and installer write on the data folder, grants only
  // that trusted owner, so it is not another writer (GAP-2042).
  // An inherit-only entry does not apply to the
  // path itself; its children carry it.
  // execFileSync opens the helper by this path, so every folder above a
  // checked path, up to its volume root, must not let another principal
  // rename or replace what it holds (a custom data root's parent, for one):
  // a trusted owner and no delete-child, delete, change-permissions or
  // take-ownership grant to anyone else. A volume root cannot be renamed, so
  // delete is not checked there.
  const checked = new Set(paths.map((path) => path.toLowerCase()));
  const entries = paths.map((p) => [0x500D0156, p]);
  for (const path of paths) {
    for (let dir = dirname(path), top = false; !top; dir = dirname(dir)) {
      top = dirname(dir) === dir;
      if (checked.has(dir.toLowerCase())) continue;
      checked.add(dir.toLowerCase());
      entries.push([top ? 0x100C0040 : 0x100D0040, dir]);
    }
  }
  // PowerShell finds a cmdlet through PSModulePath, which the agent's
  // environment sets: a module planted in a folder it names first could
  // answer for ConvertFrom-Json or Get-Acl and pass every path. The script
  // calls no cmdlet, only .NET methods and language statements, runs with
  // PSModulePath set to the system PowerShell's own module folder (and no
  // .NET profiler or COMPlus setting), and the check passes only when it
  // reports every entry checked. Each path goes as base64 UTF-8, so a
  // non-ASCII path is not mangled by the console code page.
  const script = [
    "$ErrorActionPreference='Stop'",
    "try {",
    "$current=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
    "$trusted=@($current,'S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')",
    "$writers=$trusted+@('S-1-3-4')",
    "$inheritOnly=[int][System.Security.AccessControl.PropagationFlags]::InheritOnly",
    "$sid=[System.Security.Principal.SecurityIdentifier]",
    "$count=0",
    "foreach($line in [Console]::In.ReadToEnd().Split([char]10)) {",
    "  $entry=$line.Split([char]32)",
    "  if($entry.Length -ne 2) { throw 'entry' }",
    "  $writeMask=[int64]$entry[0]",
    "  $p=[System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($entry[1]))",
    "  if([System.IO.Directory]::Exists($p)) { $acl=[System.IO.Directory]::GetAccessControl($p) } elseif([System.IO.File]::Exists($p)) { $acl=[System.IO.File]::GetAccessControl($p) } else { throw 'missing' }",
    "  if($trusted -notcontains $acl.GetOwner($sid).Value) { throw 'owner' }",
    "  foreach($ace in $acl.GetAccessRules($true,$true,$sid)) {",
    "    if($ace.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow -and (([int]$ace.PropagationFlags -band $inheritOnly) -eq 0) -and $writers -notcontains $ace.IdentityReference.Value -and (([int64]$ace.FileSystemRights -band $writeMask) -ne 0)) { throw 'writable' }",
    "  }",
    "  $count++",
    "}",
    "[Console]::Out.Write('checked ' + $count)",
    "} catch { [Console]::Out.Write('failed ' + $_.Exception.Message); exit 3 }",
  ].join("\n");
  const env = {};
  for (const [name, value] of Object.entries(process.env)) {
    if (value !== undefined && !/^(psmodulepath|psmoduleanalysiscachepath|cor_|complus_)/i.test(name)) env[name] = value;
  }
  env.PSModulePath = join(dirname(DC_WINDOWS_POWERSHELL), "Modules");
  let output = "";
  let failure = "";
  try {
    output = execFileSync(DC_WINDOWS_POWERSHELL, ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script], {
      input: entries.map(([mask, path]) => mask + " " + Buffer.from(path, "utf8").toString("base64")).join("\n"),
      env, timeout: 5000, windowsHide: true, encoding: "utf8", stdio: ["pipe", "pipe", "ignore"],
    });
  } catch (error) {
    failure = defenseclawWindowsACLCheckFailure(error);
  }
  // Only an owner or another writer the script found is a DACL refusal;
  // a timeout or any other failure says what it was (rel-1-0-6 GAP-0025).
  if (failure) throw new Error(failure);
  if (output.trim() !== "checked " + entries.length) throw new Error("per-user gateway helper path has an untrusted Windows owner or DACL");
}

function defenseclawWindowsACLCheckFailure(error) {
  const failed = error || {};
  const reason = String(failed.stdout || "").trim().replace(/^failed /, "");
  if (failed.status === 3 && (reason === "owner" || reason === "writable")) return "";
  if (failed.code === "ETIMEDOUT") {
    return "the per-user gateway helper ACL check did not finish within 5 s (Windows PowerShell was slow to start); retry the call, and run defenseclaw doctor if it repeats";
  }
  if (failed.signal) return "the per-user gateway helper ACL check was stopped (" + failed.signal + "); retry the call";
  if (typeof failed.status !== "number") {
    return "Windows PowerShell (" + DC_WINDOWS_POWERSHELL + ") did not start for the per-user gateway helper ACL check (" + (failed.code || "unknown error") + "); run defenseclaw doctor";
  }
  if (reason === "missing") return "a per-user gateway helper path went missing during its ACL check; retry the call, or run defenseclaw doctor";
  return "the per-user gateway helper ACL check failed (" + (reason.slice(0, 200) || "exit " + failed.status) + "); retry the call, or run defenseclaw doctor";
}
{{end}}// defenseclawFetch posts to the gateway over the managed hook socket when one
// is configured. A per-user post goes through the native helper, which
// verifies the same connected socket it sends on.
async function defenseclawFetch(path, init, token) {
  if (!DC_HOOK_SOCKET) {
    if (DC_PER_USER_NATIVE_POST) {
      const binary = defenseclawPerUserHookPostBinary();
      const post = () => execFileSync(binary, ["hook-post", "--api-addr", DC_API_ADDR], {
        input: JSON.stringify({ path, headers: init.headers || {}, body: String(init.body || "") }),
        // The helper's diagnostics (a refused connection during an outage)
        // stay in the error the caller classifies; inherited, they reached
        // the agent's screen over the one outage warning (GAP-1314).
        timeout: DC_TIMEOUT_MS, maxBuffer: 2 * 1024 * 1024, windowsHide: true, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"],
      });
      let output;
      try {
        output = post();
      } catch (err) {
        // Only a connected-peer proof that failed (exit 8: nothing was sent,
        // a proof that raced a gateway restart) gets one more try; a second
        // failure blocks with its cause (GAP-1236). Any other failure may
        // come after the gateway took the call and is not sent twice
        // (GAP-2083).
        if (!err || err.status !== 8 || err.signal) throw err;
        output = post();
      }
      const reply = JSON.parse(output);
      if (!Number.isInteger(reply.status) || reply.status < 100 || reply.status > 599 || typeof reply.body !== "string") {
        throw new Error("invalid native gateway response");
      }
      return {
        ok: reply.status >= 200 && reply.status < 300,
        status: reply.status,
        headers: { get: (name) => name.toLowerCase() === "retry-after" ? reply.retry_after || null : null },
        text: async () => reply.body,
      };
    }
    if (DC_LISTENER_PROOF) return defenseclawProvenTCPRequest(path, init, token);
    throw defenseclawPeerError("the DefenseClaw gateway listener has no account proof");
  }
  await defenseclawVerifyHookSocket();
  if (globalThis.Bun) return fetch("http://localhost" + path, { ...init, unix: DC_HOOK_SOCKET });
  return defenseclawSocketRequest(path, init);
}

// defenseclawRetryBusy sends the call again while the gateway answers 429: it
// is taking all the hook calls it can, or this account is over its budget,
// and has not evaluated the call. It waits the Retry-After the gateway asks
// for (1 to 3 s) at most 3 times; the caller's abort signal keeps the whole
// exchange inside the plugin timeout. The native hook runner does the same
// (GAP-0205); without it a short burst failed the tool call (GAP-0535).
async function defenseclawRetryBusy(send, signal) {
  let res = await send();
  for (let retry = 0; retry < 3 && res && res.status === 429; retry++) {
    const asked = Number.parseInt(String((res.headers && res.headers.get("retry-after")) || ""), 10);
    const delay = Math.min(Math.max(Number.isFinite(asked) ? asked : 1, 1), 3) * 1000;
    await new Promise((resolve, reject) => {
      if (signal && signal.aborted) return reject(new Error("DefenseClaw gateway busy"));
      const timer = setTimeout(resolve, delay);
      if (signal) signal.addEventListener("abort", () => { clearTimeout(timer); reject(new Error("DefenseClaw gateway busy")); }, { once: true });
    });
    res = await send();
  }
  return res;
}
{{end}}
// defenseclawForeignHookCheck asks the administrator-owned hook binary for
// the foreign-hook guard's decision and resolves to { reason, retryable }: a
// block reason, or "" when no unapproved plugin or hook is present, and
// whether the block is an availability failure (the check could not run, or
// the guard says the gateway could not answer for the session). A confirmed
// foreign plugin loaded with OpenCode stays loaded for this process, so only
// an availability failure lets a later call retry the load-time check. A binary that cannot be
// run, times out, or answers anything but {"deny": false} blocks, unless
// the managed deployment was uninstalled (its install marker is gone):
// uninstall removes the hook binary too, and this plugin then stops failing
// closed as it does for the gateway call.
function defenseclawForeignHookCheck(event, cwd) {
  if (!DC_FOREIGN_GUARD) return Promise.resolve({ reason: "", retryable: false });
  return new Promise((resolve) => {
    const fail = (why) => {
      void defenseclawDeploymentRemoved().then((removed) => resolve(removed
        ? { reason: "", retryable: false }
        : { reason: defenseclawForeignCheckFailure(event, why), retryable: true }));
    };
    try {
      const child = execFile(
        DC_FOREIGN_GUARD,
        ["hook", "--connector", "opencode", "--foreign-hook-check"],
        { timeout: DC_TIMEOUT_MS, maxBuffer: 65536, windowsHide: true },
        (err, stdout) => {
          if (err) {
            fail(err && err.message ? err.message : String(err));
            return;
          }
          let verdict;
          try {
            verdict = JSON.parse(String(stdout));
          } catch (_) {
            fail("invalid response");
            return;
          }
          if (verdict && verdict.deny === false) {
            // foreign_hooks report names the unapproved plugin's file and
            // digest for the user (GAP-0697).
            resolve({ reason: "", retryable: false, warnings: Array.isArray(verdict.warnings) ? verdict.warnings.map(String) : [] });
            return;
          }
          resolve({
            reason: verdict && typeof verdict.reason === "string" && verdict.reason
              ? verdict.reason
              : "DefenseClaw blocked this tool call because an unapproved plugin is present.",
            // Only the guard's structured answer marks a deny as the gateway
            // not answering, never the text of its reason.
            retryable: Boolean(verdict && verdict.retryable === true),
          });
        },
      );
      if (child.stdin) {
        child.stdin.on("error", () => {});
        child.stdin.end(JSON.stringify({ hook_event_name: event, cwd: cwd || "" }));
      }
    } catch (err) {
      fail(err && err.message ? err.message : String(err));
    }
  });
}

// defenseclawForeignCheckFailure is the block reason when the foreign-plugin
// check itself could not run. A later tool call retries this startup check.
function defenseclawForeignCheckFailure(event, why) {
  const detail = String(why || "").split(/\r?\n/)[0].trim() || "no answer";
  if (event === "defenseclaw.plugin.loaded") {
    return "DefenseClaw could not check for unapproved plugins when the agent started (" + detail +
      "), so this tool call is blocked. Retry when DefenseClaw is available.";
  }
  return "DefenseClaw could not check for unapproved plugins (" + detail + "), so this tool call is blocked.";
}


// defenseclawBlockError is the error a blocked tool call fails with. OpenCode
// shows it as the tool's error and hands it to the model, so it says that
// DefenseClaw blocked the call under policy and that the call did not run.
// The foreign-plugin guard's reason code is left out; the audit keeps it.
function defenseclawBlockError(reason) {
  const text = String(reason || "").trim();
  if (/^DefenseClaw\b/.test(text)) return new Error(text);
  return new Error("DefenseClaw blocked this tool call under policy, so it did not run: " + (text.replace(/^enterprise_foreign_hook_blocked:\s*/, "") || "no reason was given"));
}

// defenseclawBlock returns the error a blocked tool call fails with, after
// showing the same text as a best-effort error notice: some OpenCode
// versions show a failed tool with no text, or as successful, so the error
// alone did not reliably tell the user DefenseClaw blocked the call.
function defenseclawBlock(client, reason) {
  const error = defenseclawBlockError(reason);
  defenseclawShowNotice(client, error.message, "error");
  return error;
}

// defenseclawConfirmNotice is the notice for a verdict that asks for the
// user's confirmation (human-in-the-loop). This bridge cannot ask, so the
// call runs; the notice keeps that from happening silently. A reason that
// already comes from DefenseClaw (it names the rule) leads the notice.
function defenseclawConfirmNotice(data) {
  if (!data || String(data.raw_action || "").toLowerCase() !== "confirm" || data.action === "block") return "";
  const reason = String(data.reason || "").trim();
  const severity = data.severity && data.severity !== "NONE" ? " (" + data.severity + ")" : "";
  const lead = /^DefenseClaw\b/.test(reason)
    ? reason.replace(/\.$/, "")
    : "DefenseClaw flagged this tool call for review" + severity + (reason ? ": " + reason : "");
  return lead + ". OpenCode cannot ask you to confirm it here, so it runs; DefenseClaw recorded it.";
}

// defenseclawShowNotice asks OpenCode's documented TUI surface to display a
// notice. A failed request leaves an outage session eligible for the next
// call's warning; it never changes the tool verdict.
async function defenseclawShowNotice(client, message, variant) {
  if (!message || !client || !client.tui || typeof client.tui.showToast !== "function") return false;
  try {
    const shown = await client.tui.showToast({ body: {
      title: "DefenseClaw", message, variant: variant || "warning", duration: 15000,
    } });
    return shown === true || !!(shown && shown.data === true);
  } catch (_) {
    return false;
  }
}

{{if not .Sandbox}}// defenseclawLogFailOpen appends the hook-failures.jsonl line the shell and
// native hooks write, for a call that went ahead because DefenseClaw could
// not check it (fail mode open), in this install's data directory (the one
// that holds the hook credential). The gateway's fail-open report reads it,
// so such a call is never silent (rel-1-0-2 GAP-0446). Best effort: a log
// that cannot be written never changes the verdict.
// defenseclawPerUserFailureCause is the cause of a failed per-user check, for
// the block text: the helper's last stderr line without its program prefix,
// else the plugin's own error (an answer it refused), bounded and on one line.
function defenseclawPerUserFailureCause(err) {
  const lines = String(err && err.stderr || "").split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  let cause = lines.length ? lines[lines.length - 1].replace(/^defenseclaw-(gateway|hook-post)( hook-post)?: /, "") : "";
  if (!cause && err && !Number.isInteger(err.status) && err.message) cause = String(err.message);
  cause = cause.replace(/[\u0000-\u001f]+/g, " ").slice(0, 240);
  return cause || "per-user gateway peer unverified";
}

async function defenseclawLogFailOpen(reason, category, context, closed) {
  try {
    const dir = join(dirname(dirname(DC_TOKEN_FILE)), "logs");
    await mkdir(dir, { recursive: true, mode: 0o700 });
    const file = await open(join(dir, "hook-failures.jsonl"), "a", 0o600);
    try {
      await file.appendFile(JSON.stringify({
        ts: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
        connector: "opencode",
        hook: "opencode-plugin",
        reason: String(reason || "unknown"),
        category,
        fail_mode: closed ? "closed" : "open",
		session_id: String(context && (context.sessionID || context.sessionId) || "").slice(0, 256),
		call_id: String(context && (context.callID || context.callId) || randomBytes(16).toString("hex")).slice(0, 256),
        outcome: closed ? "fail_closed" : "fail_open",
      }) + "\n");
    } finally {
      await file.close();
    }
  } catch (_) {
    // A notice of a failure never fails the tool call.
  }
}

{{end}}{{if and (not .Managed) (not .SecureClient)}}// The installer holds this data-directory lock while it replaces this
// account's stopped gateway. An open outage mode cannot bypass that upgrade:
// a failure blocks, while a call the gateway answered keeps its answer in the
// default and permissive tiers (owner decision 2026-10-24, GAP-1372).
const DC_INSTALL_WINDOW_TEXT = "DefenseClaw blocked this tool call: DefenseClaw is being installed or upgraded for this account, " +
  "and its gateway starts again when that is done. Try again in a moment; if the installer has stopped, run the installer again to finish or undo the interrupted install. `defenseclaw-gateway status` shows its state.";

{{end}}{{if and (not .Sandbox) (not .Managed) (not .SecureClient)}}// defenseclawInstallLockDirs are the folders an installer of this account
// locks: the gateway's data_dir (the folder that holds the hook credential)
// and the folder install.sh and install.ps1 lock, DEFENSECLAW_HOME or else
// ~/.defenseclaw, which differ when data_dir is set apart from it
// (GAP-1002); the shell hooks check the same two (GAP-0948).
function defenseclawInstallLockDirs() {
  return [dirname(dirname(DC_TOKEN_FILE)), String(process.env.DEFENSECLAW_HOME || "") || join(homedir(), ".defenseclaw")];
}

// defenseclawInstallLockNumber reads the lock's pid file: "absent" (missing,
// empty or not a positive number), "valid", or "unreadable" (not a small
// regular file, or a read error but its absence).
async function defenseclawInstallLockNumber(path) {
  try {
    const info = await lstat(path);
    if (!info.isFile() || info.size > 64) return { state: "unreadable", value: 0 };
    const text = String(readFileSync(path, "utf8")).trim();
    return /^[1-9][0-9]{0,11}$/.test(text) ? { state: "valid", value: Number(text) } : { state: "absent", value: 0 };
  } catch (err) {
    return { state: err && err.code === "ENOENT" ? "absent" : "unreadable", value: 0 };
  }
}

// defenseclawProcessIdentity names process pid as install.sh and install.ps1
// record their own in a lock (proc-start; hookexec procidentity), from what
// the system keeps of its creation, which no clock step moves: on Linux
// "<boot_id> <starttime>" (field 22 of /proc/<pid>/stat), on macOS its
// creation second as `LC_ALL=C TZ=UTC ps -o lstart=` prints it, on Windows
// its creation FILETIME; null when the system does not say.
function defenseclawProcessIdentity(pid) {
  try {
    if (process.platform === "linux") {
      const boot = String(readFileSync("/proc/sys/kernel/random/boot_id", "utf8")).trim();
      const stat = String(readFileSync("/proc/" + pid + "/stat", "utf8"));
      const end = stat.lastIndexOf(")");
      const fields = stat.slice(end + 1).trim().split(/\s+/);
      if (end < 0 || fields.length < 20 || !/^[0-9]+$/.test(fields[19]) || !/^[0-9a-f-]+$/.test(boot)) return null;
      return boot + " " + fields[19];
    }
    if (process.platform === "darwin") {
      const fields = String(execFileSync("/bin/ps", ["-o", "lstart=", "-p", String(pid)],
        { encoding: "utf8", timeout: 5000, env: { LC_ALL: "C", TZ: "UTC", PATH: "/usr/bin:/bin" }, stdio: ["ignore", "pipe", "ignore"] })).trim().split(/\s+/);
      return fields.length === 5 ? fields.join(" ") : null;
    }
    if (process.platform === "win32") {
      // Arguments apart: the helper ACL check is the plugin's one inline PowerShell call (its repair marker).
      const identityArgs = ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
        "(Get-Process -Id " + Number(pid) + " -ErrorAction Stop).StartTime.ToFileTimeUtc()"];
      const text = String(execFileSync(DC_WINDOWS_POWERSHELL, identityArgs,
        { encoding: "utf8", timeout: 10000, windowsHide: true, stdio: ["ignore", "pipe", "ignore"] })).trim();
      return /^[1-9][0-9]{0,19}$/.test(text) ? text : null;
    }
  } catch (_) {
    // Fall through: the system does not say.
  }
  return null;
}

// defenseclawProcessStartMs is when process pid started (ms since the epoch),
// from the identity the system keeps (defenseclawProcessIdentity), or null.
function defenseclawProcessStartMs(pid) {
  const identity = defenseclawProcessIdentity(pid);
  if (identity === null) return null;
  try {
    if (process.platform === "linux") {
      const line = String(readFileSync("/proc/stat", "utf8")).split("\n").find((entry) => entry.startsWith("btime "));
      const boot = line ? Number(line.slice(6).trim()) : NaN;
      const ticks = Number(identity.split(" ")[1]);
      return Number.isFinite(boot) && Number.isFinite(ticks) ? boot * 1000 + ticks * 10 : null;
    }
    if (process.platform === "darwin") {
      const [, month, day, time, year] = identity.split(" ");
      const started = Date.parse(month + " " + day + ", " + year + " " + time + " UTC");
      return Number.isFinite(started) ? started : null;
    }
    if (process.platform === "win32") return Number(BigInt(identity) / 10000n - 11644473600000n);
  } catch (_) {
    // The system does not say.
  }
  return null;
}

// defenseclawProcessEnded reports a process that has exited but keeps its
// pid: a zombie its parent has not reaped (hookexec procidentity.Ended). It
// keeps its start but runs nothing. On Windows process.kill already reads
// the exit code of a process object a handle keeps. False when the system
// does not say.
function defenseclawProcessEnded(pid) {
  try {
    if (process.platform === "linux") {
      const stat = String(readFileSync("/proc/" + pid + "/stat", "utf8"));
      const end = stat.lastIndexOf(")");
      const state = end < 0 ? "" : stat.slice(end + 1).trim().split(/\s+/)[0];
      return state === "Z" || state === "X" || state === "x";
    }
    if (process.platform === "darwin") {
      const state = String(execFileSync("/bin/ps", ["-o", "stat=", "-p", String(pid)],
        { encoding: "utf8", timeout: 5000, env: { LC_ALL: "C", PATH: "/usr/bin:/bin" }, stdio: ["ignore", "pipe", "ignore"] })).trim();
      return state.startsWith("Z");
    }
  } catch (_) {
    // Fall through: the system does not say.
  }
  return false;
}

// defenseclawInstallLockRecord reads the lock's proc-start record: "absent",
// "valid" (with its trimmed text), or "unreadable" (not a small regular
// file, empty, or a read error but its absence).
async function defenseclawInstallLockRecord(path) {
  try {
    const info = await lstat(path);
    if (!info.isFile() || info.size > 128) return { state: "unreadable", value: "" };
    const text = String(readFileSync(path, "utf8")).trim();
    return text ? { state: "valid", value: text } : { state: "unreadable", value: "" };
  } catch (err) {
    return { state: err && err.code === "ENOENT" ? "absent" : "unreadable", value: "" };
  }
}

// defenseclawInstallLockState is the one install-lock rule of every
// per-user hook (hookexec installLockStale, the shell hooks, the Amp
// plugin) and of `defenseclaw doctor` (_install_lock_state). It reads no
// clock and keeps no answer between calls: "none" when dir has no
// .install.lock and is a folder or absent; "stale" when the lock is a
// folder, no interrupted-install record sits beside it and its installer is
// proven gone: its pid names no process, or this plugin's own (no plugin
// writes a lock), or another process than its proc-start record names (a
// reused pid); "held" for a live install however long it runs, a lock
// without a valid pid, a lock without a proc-start record whose pid names a
// process (1.0.2, 1.0.3), and an owner whose identity cannot be read. A
// stale lock is no lock; `defenseclaw doctor --fix` or the next installer
// run removes it.
async function defenseclawInstallLockState(dir) {
  const missing = (err) => Boolean(err) && err.code === "ENOENT";
  const lock = join(dir, ".install.lock");
  let info;
  try {
    info = await lstat(lock);
  } catch (err) {
    if (!missing(err)) return "held";
    try {
      // A folder that is not one cannot be looked in (Windows reports its
      // child as absent).
      if (!(await lstat(dir)).isDirectory()) return "held";
    } catch (inner) {
      if (!missing(inner)) return "held";
    }
    return "none";
  }
  if (!info.isDirectory()) return "held";
  const owner = await defenseclawInstallLockNumber(join(lock, "pid"));
  if (owner.state !== "valid" || owner.value > 2147483647) return "held";
  // A live installer's pid names no other process: this one is reused.
  if (owner.value === process.pid) return "stale";
  try {
    process.kill(owner.value, 0);
  } catch (err) {
    if (err && err.code === "ESRCH") return "stale";
  }
  if (defenseclawProcessEnded(owner.value)) return "stale";
  const identity = await defenseclawInstallLockRecord(join(lock, "proc-start"));
  if (identity.state === "absent") {
    // A 1.0.2/1.0.3 lock has no identity record: its pid names a later
    // process when that process started after the lock (GAP-1465).
    const started = defenseclawProcessStartMs(owner.value);
    return started !== null && started > info.mtimeMs + 2000 ? "stale" : "held";
  }
  if (identity.state !== "valid") return "held";
  const current = defenseclawProcessIdentity(owner.value);
  return current !== null && current !== identity.value ? "stale" : "held";
}

// defenseclawInstallLocks reads the lock of every folder an installer of
// this account locks: whether one is held, and whether one is stale.
async function defenseclawInstallLocks() {
  const states = [];
  for (const dir of defenseclawInstallLockDirs()) states.push(await defenseclawInstallLockState(dir));
  return { held: states.includes("held"), stale: states.includes("stale") };
}

// defenseclawInstallLockHeld reports an install that may be running: a lock
// that is not stale. Every failure and every outage stays closed under it.
async function defenseclawInstallLockHeld() {
  return (await defenseclawInstallLocks()).held;
}

const DC_INSTALL_WINDOW_NOTICE = "DefenseClaw is being installed or upgraded for this account. Its gateway checked this tool call, " +
  "so it runs (the default and permissive policies let checked calls run during an install; any failure blocks). `defenseclaw-gateway status` shows its state.";
const DC_STALE_INSTALL_LOCK_NOTICE = "DefenseClaw found an install lock whose installer is no longer running, so it ignores it and checks tool calls as usual. " +
  "Run `defenseclaw doctor --fix` (or the installer again) to remove it.";
let defenseclawStaleLockNoticeShown = false;

// defenseclawInstallWindow is what an install does to a call the gateway
// answers: "closed" holds it back while an installer holds this account's
// data directory and the outage mode the config gives OpenCode for an
// install window is not open (the strict tier, a saved closed, any doubt:
// hook-outage-mode --install-window); "open" lets the answer through with a
// warning (the default and permissive tiers, or a saved open); "stale" when
// only a stale lock is there; "none" otherwise.
async function defenseclawInstallWindow() {
  const locks = await defenseclawInstallLocks();
  if (locks.held) return defenseclawConfigOutageOpen(true) ? "open" : "closed";
  return locks.stale ? "stale" : "none";
}

// defenseclawInstallWindowNotice is the warning of a call that ran during
// an install, or the one warning of this process about a stale lock.
function defenseclawInstallWindowNotice(window) {
  if (window === "open") return DC_INSTALL_WINDOW_NOTICE;
  if (window !== "stale" || defenseclawStaleLockNoticeShown) return "";
  defenseclawStaleLockNoticeShown = true;
  return DC_STALE_INSTALL_LOCK_NOTICE;
}

{{end}}async function defenseclawPerUserInstallInProgress() {
{{if and (not .Sandbox) (not .Managed) (not .SecureClient)}}  if (DC_FAIL_MODE !== "open") return false;
  return await defenseclawInstallLockHeld();
{{else}}  return false;
{{end}}}

// defenseclawFailModeNow is the fail mode a failed tool check answers with,
// read when it answers: closed while this account's installer holds its
// data directory (.install.lock). A call that was waiting for the gateway
// when an install or upgrade began answers closed too; a mode read when the
// call started let it run (GAP-0893).
async function defenseclawFailModeNow(mode, actionable) {
  if (mode !== "open" || !actionable) return mode;
  return await defenseclawPerUserInstallInProgress() ? "closed" : mode;
}
{{if and (not .Sandbox) (not .Managed) (not .SecureClient)}}

// Command and target fields the bounded review of an oversized call keeps
// verbatim at any depth (Bash "command" or "cmd", argv arrays, patches,
// scripts and every path or target form); other strings keep an 8 KiB head.
// Every value of the call's arguments (tool_input) is kept the same way,
// whatever its key (an MCP server may act on any argument, and the gateway
// reads all of them), except its file text and description
// (DC_REVIEW_BULK_KEYS), which keep a head. Keys are compared lower-case
// without "_" and "-".
const DC_REVIEW_KEYS = new Set(["cmd", "command", "commands", "commandline", "args", "arguments", "argv", "toolargs", "script", "code", "input", "patch", "patchtext", "diff", "filepath", "path", "paths", "file", "files", "filename", "target", "targetfile", "targetpath", "targets", "destination", "dest", "source", "sourcepath", "oldpath", "newpath", "absolutepath", "relativepath", "url", "uri", "cwd", "workdir", "workingdirectory", "directory", "dir"]);
const DC_REVIEW_BULK_KEYS = new Set(["content", "oldstring", "newstring", "oldstr", "newstr", "edits", "newsource", "filetext", "description"]);

// defenseclawBoundedReview reduces an oversized payload to a request under
// the gateway's 1 MiB cap that keeps every key of the call, so the gateway
// judges its command and target as at normal size. Every review is marked
// oversize_command_not_inspected: it keeps only a head of the call's file
// text, prompt or tool result, where a configured rule may match past the
// head, so the gateway warns and audits it in observe mode and blocks it in
// action mode. It returns null only when even the last pass, which keeps no
// value whole, stays over the cap.
function defenseclawBoundedReview(payload, originalBytes) {
  for (let pass = 0; pass <= 4; pass++) {
    // Command and target values are kept whole while they fit; only the
    // context heads shrink when the review is too large. The last pass keeps
    // none whole.
    let keep = pass === 4 ? 0 : 832 * 1024;
    let heads = (192 * 1024) >> Math.min(pass, 3);
    const walk = (value, inKeep, depth, atArgs = false) => {
      if (typeof value === "string") {
        if (inKeep && value.length <= keep) { keep -= value.length; return value; }
        if (inKeep && depth < 128 && /^\s*[[{]/.test(value)) {
          try { return JSON.stringify(walk(JSON.parse(value), true, depth + 1)); } catch (_) { /* not JSON */ }
        }
        // A command or target value that does not fit whole: only a head.
        const n = Math.max(0, Math.min(value.length, 8192, heads));
        heads -= n;
        return n > 0 || value === "" ? value.slice(0, n) : undefined;
      }
      if (value === null || typeof value !== "object") return value;
      if (depth >= 128) return undefined;
      if (Array.isArray(value)) return value.map((item) => walk(item, inKeep, depth + 1));
      const out = {};
      for (const [key, item] of Object.entries(value)) {
        const name = String(key).toLowerCase().replace(/[_-]/g, "");
        const args = depth === 0 && name === "toolinput";
        const keepChild = args || (atArgs && DC_REVIEW_BULK_KEYS.has(name) ? false : inKeep || DC_REVIEW_KEYS.has(name));
        out[key] = walk(item, keepChild, depth + 1, args);
      }
      return out;
    };
    const review = walk(payload, false, 0) || {};
    review.oversize_command_not_inspected = true;
    review.content_truncated = true;
    review.bounded_prefix_review = true;
    review.original_body_bytes = originalBytes;
    const body = JSON.stringify(review);
    // The native helper's transport refuses a body over 900 KiB.
    if (Buffer.byteLength(body, "utf8") <= 900 * 1024) return body;
  }
  return null;
}
{{end}}
async function defenseclawPost(event, toolName, toolInput, cwd, context, toolResult, mcpIdentity, actionable) {
  if (actionable && await defenseclawManagedLifecycleHeld()) return { reason: DC_MANAGED_LIFECYCLE_TEXT };
{{if and (not .Sandbox) (not .Managed) (not .SecureClient)}}  if (actionable && await defenseclawInstallWindow() === "closed") return { reason: DC_INSTALL_WINDOW_TEXT };
{{end}}  let token;
  try {
    token = DC_HOOK_SOCKET ? "" : await defenseclawToken();
  } catch (_) {
    // Missing, unreadable, or malformed credentials are never safe at a
    // pre-execution boundary, even when transport fail-open was selected,
    // unless the managed deployment itself was uninstalled.
    if (actionable && await defenseclawEmergencyLatchHeld()) return { reason: DC_EMERGENCY_STOP_OUTAGE_TEXT };
    if (await defenseclawDeploymentRemoved()) return null;
    if (actionable) return { reason: "DefenseClaw hook credential is unavailable." };
    return null;
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), DC_TIMEOUT_MS);
  const headers = { "Content-Type": "application/json", "X-DefenseClaw-Client": "opencode-plugin/1.0", ...(await defenseclawIdentityHeaders()) };
  if (token) headers["Authorization"] = "Bearer " + token;
  try {
    const payload = {
      hook_event_name: event,
      tool_name: toolName || "",
      tool_input: toolInput || {},
      session_id: context && (context.sessionID || context.sessionId) || "",
      turn_id: context && (context.messageID || context.messageId) || "",
      tool_call_id: context && (context.callID || context.callId) || "",
      agent_name: context && context.agent || "",
      cwd: cwd || "",
      load_heartbeat: true,
      arguments_authoritative: DC_ARGUMENTS_AUTHORITATIVE,
      mcp_identity_status: mcpIdentity && mcpIdentity.status || "not_mcp",
    };
    if (mcpIdentity && mcpIdentity.status === "authoritative") {
      payload.mcp_server_name = mcpIdentity.name;
    }
    if (toolResult !== undefined) {
      payload.tool_response = toolResult;
      payload.tool_result = toolResult;
    }
{{if and (not .Sandbox) (not .Managed) (not .SecureClient)}}    let body = JSON.stringify(payload);
    const originalBytes = Buffer.byteLength(body, "utf8");
    let oversizedReview = false;
    if (originalBytes > (1 << 20)) {
      if (await defenseclawInstallLockHeld()) return { reason: DC_INSTALL_WINDOW_TEXT };
      if (defenseclawConfigOutageOpen(false)) {
        const review = defenseclawBoundedReview(payload, originalBytes);
        if (review) {
          body = review;
          oversizedReview = true;
        }
      }
      if (!oversizedReview && actionable) {
        return { reason: "DefenseClaw hook payload too large" };
      }
    }
{{else}}    const body = JSON.stringify(payload);
{{end}}    const res = await {{if .Sandbox}}defenseclawFetch(headers, body);{{else}}defenseclawRetryBusy(() => defenseclawFetch("/api/v1/opencode/hook", {
      method: "POST",
      headers,
      body,
      signal: controller.signal,
    }, token), controller.signal);{{end}}
    if (!res.ok) {
{{if and (not .Sandbox) (not .Managed) (not .SecureClient)}}      // During an install an error status blocks (GAP-1372).
      if (actionable && await defenseclawInstallLockHeld()) return { reason: DC_INSTALL_WINDOW_TEXT };
      if (oversizedReview) return { reason: "DefenseClaw hook failed closed (gateway refused bounded payload review)" };
{{end}}      // Gateway answered with a bad status (auth/5xx). Honor fail mode. A 5xx
      // is an outage, as in the shell hooks, so strict availability closes it.
      if (actionable && await defenseclawEmergencyLatchHeld()) return { reason: DC_EMERGENCY_STOP_OUTAGE_TEXT };
      if (await defenseclawFailModeNow(res.status >= 500 ? DC_TRANSPORT_FAIL_MODE : DC_FAIL_MODE, actionable) === "closed") {
{{if and (not .Sandbox) (not .Managed) (not .SecureClient)}}        if (res.status >= 500) return { reason: await defenseclawPerUserGatewayDownText(null, res.status) };
{{end}}        return { reason: "DefenseClaw hook failed closed (HTTP " + res.status + ")" };
      }
{{if not .Sandbox}}      if (actionable) await defenseclawLogFailOpen("gateway returned HTTP " + res.status, res.status >= 500 ? "transport" : "response", context);
{{end}}      return null;
    }
    const data = defenseclawGatewayJSON(await res.text());
    if (actionable && await defenseclawManagedLifecycleHeld()) return { reason: DC_MANAGED_LIFECYCLE_TEXT };

{{if .Sandbox}}    // A reply without a known verdict is as untrustworthy as no reply.
    if (!data || !["allow", "block", "confirm", "alert"].includes(data.action)) {
      return { reason: "DefenseClaw hook failed closed (invalid gateway verdict)" };
    }
{{else}}{{if not .SecureClient}}    if (!data || !["allow", "block", "confirm", "alert"].includes(data.action)) {
{{if not .Managed}}      if (actionable && await defenseclawInstallLockHeld()) return { reason: DC_INSTALL_WINDOW_TEXT };
{{end}}      return { reason: "DefenseClaw hook failed closed (invalid gateway verdict)" };
    }
{{end}}{{end}}{{if and (not .Sandbox) (not .Managed) (not .SecureClient)}}    const installWindow = actionable ? await defenseclawInstallWindow() : "none";
    if (installWindow === "closed") return { reason: DC_INSTALL_WINDOW_TEXT };
{{end}}    const out = data && data.hook_output;
    if (out && (out.decision === "deny" || out.decision === "block")) {
      return { reason: out.reason || "DefenseClaw blocked this tool call.", mode: data.mode || "" };
    }
{{if .Sandbox}}    if (data.action === "block") {
      return { reason: data.reason || "DefenseClaw blocked this tool call.", mode: data.mode || "" };
    }
{{else}}{{if not .SecureClient}}    if (data.action === "block" || data.action === "confirm") {
      return { reason: data.reason || "DefenseClaw hook failed closed (missing native deny)", mode: data.mode || "" };
    }
{{end}}{{end}}{{if and (not .Sandbox) (not .Managed) (not .SecureClient)}}    if (oversizedReview) {
      await defenseclawLogFailOpen("stdin body exceeded cap; oversize, command not inspected", "transport");
      return { reason: "", mode: data && data.mode || "", notice: "DefenseClaw warning: this hook payload exceeded the bounded inspection cap (oversize, command not inspected); the gateway allowed and audited this call.", outage_notice: defenseclawInstallWindowNotice(installWindow) };
    }
{{end}}    return { reason: "", mode: data && data.mode || "", notice: defenseclawConfirmNotice(data){{if and (not .Sandbox) (not .Managed) (not .SecureClient)}}, outage_notice: defenseclawInstallWindowNotice(installWindow){{end}} };
  } catch (err) {
{{if and (not .Sandbox) (not .Managed) (not .SecureClient)}}    if (err && err.code === "DC_PEER_UNVERIFIED") {
      return { reason: "DefenseClaw hook failed closed (" + err.message + ")" };
    }
    if (DC_PER_USER_NATIVE_POST) {
      if (await defenseclawPerUserOutageOpen(err)) {
        if (actionable) await defenseclawLogFailOpen("gateway unreachable", "transport", context);
        return { reason: "", outage_notice: actionable ? await defenseclawPerUserOutageNotice() : "" };
      }
      if (err && err.status === 7) return { reason: await defenseclawPerUserGatewayDownText(err, 0) };
      // Name the cause (the helper's own line, or the answer the plugin
      // refused, such as a repeated key) and record the call (GAP-1898,
      // GAP-1236).
      const cause = defenseclawPerUserFailureCause(err);
      if (actionable) await defenseclawLogFailOpen(cause, "response", context, true);
      return { reason: "DefenseClaw hook failed closed (" + cause + ")" };
    }
{{else if not .Sandbox}}    if (err && err.code === "DC_PEER_UNVERIFIED") {
      return { reason: "DefenseClaw hook failed closed (" + err.message + ")" };
    }
    if (DC_PER_USER_NATIVE_POST) return { reason: "DefenseClaw hook failed closed (per-user gateway peer unverified)" };
{{end}}    // Transport failure (gateway unreachable / timeout). Honor fail mode:
    // closed → block, open → allow. An uninstalled deployment allows.
    if (actionable && await defenseclawEmergencyLatchHeld()) return { reason: DC_EMERGENCY_STOP_OUTAGE_TEXT };
    if (await defenseclawDeploymentRemoved()) return null;
{{if and (not .Sandbox) (not .Managed) (not .SecureClient)}}    if (actionable && await defenseclawInstallLockHeld()) return { reason: DC_INSTALL_WINDOW_TEXT };
{{end}}    if (await defenseclawFailModeNow(DC_TRANSPORT_FAIL_MODE, actionable) === "closed") {
      if ((DC_HOOK_SOCKET || DC_FOREIGN_GUARD) && defenseclawGatewayStopped(err)) return { reason: DC_GATEWAY_STOPPED_TEXT };
{{if and (not .Sandbox) (not .Managed) (not .SecureClient)}}      return { reason: await defenseclawPerUserGatewayDownText(err, 0) };
{{else}}      return { reason: "DefenseClaw hook failed closed (" + (err && err.message ? err.message : String(err)) + ")" };
{{end}}    }
{{if not .Sandbox}}    if (actionable) await defenseclawLogFailOpen(err && err.message ? err.message : String(err), "transport", context);
{{end}}    return null;
  } finally {
    clearTimeout(timer);
  }
}

{{if and (not .Sandbox) (not .Managed) (not .SecureClient)}}// defenseclaw-call-time-outage-v1: defenseclawPerUserOutageOpen reports a per-user tool check that may run
// unchecked: the native helper exited 7 (hookexec.PerUserPostOutageExit:
// this account's gateway refused or dropped the connection before any
// status), strict availability is off, no install holds the data directory,
// and the config on disk gives the open outage mode. An answer the gateway gave, an unverified listener and
// every other error keep the call blocked.
async function defenseclawPerUserOutageOpen(err) {
  if (!err || err.status !== 7) return false;
  if (["1", "true", "TRUE", "yes", "YES"].includes(String(process.env.DEFENSECLAW_STRICT_AVAILABILITY || ""))) return false;
  return !(await defenseclawInstallLockHeld()) && defenseclawConfigOutageOpen();
}

// defenseclawConfigOutageOpen asks the per-user helper (`hook-outage-mode`,
// which only reads the config.yaml of this plugin's data directory, never one
// the agent's DEFENSECLAW_CONFIG or DEFENSECLAW_HOME names) for OpenCode's
// outage mode now. A helper that cannot run or answers anything but "open"
// keeps it closed.
function defenseclawConfigOutageOpen(installWindow) {
  try {
    const args = ["hook-outage-mode", "--connector", "opencode", "--hook-dir", dirname(DC_TOKEN_FILE)];
    if (installWindow) args.push("--install-window");
    const output = execFileSync(defenseclawPerUserNativePostBinary(), args, {
      timeout: 3000, maxBuffer: 4096, windowsHide: true, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"],
    });
    return String(output).trim() === "open";
  } catch (_) {
    return false;
  }
}

// defenseclawPerUserOutageNotice is the one warning of a tool call that ran
// because this account's gateway is down: the cause and the fix.
async function defenseclawPerUserOutageNotice() {
  let stopped = false;
  try {
    await lstat(join(dirname(dirname(DC_TOKEN_FILE)), "gateway.stopped"));
    stopped = true;
  } catch (_) {
    // No marker: the gateway is down for another reason.
  }
  const cause = stopped
    ? "this account's gateway was stopped with `defenseclaw-gateway stop`"
    : "this account's gateway is not running";
  return "DefenseClaw is not checking this session: " + cause + ", so tool calls run unchecked (fail mode open for an outage). " +
    "Run `defenseclaw-gateway start` to resume protection. `defenseclaw-gateway status` shows its state. " +
    "If it does not start, run `defenseclaw doctor`.";
}

// defenseclawPerUserGatewayDownText is what a per-user install that fails
// closed says when its gateway gave no usable answer: why (an install or
// upgrade, a `defenseclaw-gateway stop`, a stopped, busy or failing gateway)
// and what brings it back, in the words of the native and shell hooks.
// OpenCode shows only this reason, and the runtime's network error ("fetch
// failed", "Unable to connect") named neither the gateway nor the fix
// (GAP-0850). The runtime's own error stays at the end for diagnosis.
async function defenseclawPerUserGatewayDownText(err, status) {
  const data = dirname(dirname(DC_TOKEN_FILE));
  const present = async (name) => {
    try {
      await lstat(join(data, name));
      return true;
    } catch (_) {
      return false;
    }
  };
  let text;
  if (await defenseclawInstallLockHeld()) {
    text = "DefenseClaw is being installed or upgraded for this account, and its gateway starts again when that is done (fail mode closed). " +
      "Try again in a moment; if the installer has stopped, run the installer again to finish or undo the interrupted install.";
  } else if (await present("gateway.stopped")) {
    text = "the DefenseClaw gateway was stopped with `defenseclaw-gateway stop` (fail mode closed). " +
      "Start it with `defenseclaw-gateway start`, then try again.";
  } else if (status) {
    text = "this account's DefenseClaw gateway answered HTTP " + status + " (fail mode closed); it may be starting or overloaded. " +
      "Try again in a moment.";
  } else if (defenseclawGatewayStopped(err)) {
    text = "this account's DefenseClaw gateway is not running (fail mode closed). " +
      "Start it with `defenseclaw-gateway start`, then try again.";
  } else if (err && (err.name === "AbortError" || err.name === "TimeoutError")) {
    text = "this account's DefenseClaw gateway did not answer in time (a call the gateway took and did not answer is blocked in every fail mode); it may be restarting or busy. " +
      "Try again in a moment.";
  } else {
    text = "the DefenseClaw gateway is not running or not answering (fail mode closed). " +
      "Start it with `defenseclaw-gateway start`, then try again.";
  }
  const detail = status ? "HTTP " + status : (err && err.message ? err.message : String(err));
  return "DefenseClaw blocked this tool call: " + text + " `defenseclaw-gateway status` shows its state. (" + detail + ")";
}

{{end}}// DC_GATEWAY_STOPPED_TEXT is what a managed install says when its gateway
// service is stopped, in the words of the native hook (GAP-0578).
const DC_GATEWAY_STOPPED_TEXT = "DefenseClaw blocked this tool call: the DefenseClaw gateway service is not running on this computer. " +
  "Try again in a moment; if this continues, ask your administrator to start the DefenseClaw gateway service. " +
  "(enterprise_managed_gateway_not_running)";

// defenseclawGatewayStopped reports a transport failure that means the
// gateway is not running: its hook socket is missing, or nothing accepts
// the connection.
function defenseclawGatewayStopped(err) {
{{if and (not .Sandbox) (not .Managed) (not .SecureClient)}}  // The per-user native helper exits 7 for a gateway that is not running.
  if (err && err.status === 7) return true;
{{end}}  const codes = [err && err.code, err && err.cause && err.cause.code];
  return codes.some((code) => code === "ENOENT" || code === "ECONNREFUSED" || code === "ConnectionRefused");
}

async function defenseclawPostLoadHeartbeat(cwd) {
  let token;
  try {
    token = DC_HOOK_SOCKET ? "" : await defenseclawToken();
  } catch (_) {
    // Load health is diagnostic only; tool hooks enforce credential failures.
    return;
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), DC_TIMEOUT_MS);
  const headers = { "Content-Type": "application/json", "X-DefenseClaw-Client": "opencode-plugin/1.0", ...(await defenseclawIdentityHeaders()) };
  if (token) headers["Authorization"] = "Bearer " + token;
  try {
{{if .Sandbox}}    await defenseclawFetch(headers, JSON.stringify({
      hook_event_name: "defenseclaw.plugin.loaded",
      load_heartbeat: true,
      arguments_authoritative: DC_ARGUMENTS_AUTHORITATIVE,
      later_plugin_count: DC_LATER_PLUGIN_COUNT,
      mcp_identity_status: DC_MCP_IDENTITY_STATUS,
      cwd: cwd || "",
    }));
{{else}}    await defenseclawFetch("/api/v1/opencode/hook", {
      method: "POST",
      headers,
      body: JSON.stringify({
        hook_event_name: "defenseclaw.plugin.loaded",
        load_heartbeat: true,
        arguments_authoritative: DC_ARGUMENTS_AUTHORITATIVE,
        later_plugin_count: DC_LATER_PLUGIN_COUNT,
        mcp_identity_status: DC_MCP_IDENTITY_STATUS,
        cwd: cwd || "",
      }),
      signal: controller.signal,
    }, token);
{{end}}  } catch (_) {
    // Load health is diagnostic only; tool hooks still apply the configured
    // fail mode independently when the gateway cannot be reached.
  } finally {
    clearTimeout(timer);
  }
}

// The text of a user turn (OpenCode 2.x session.prompt) is the hook's prompt
// field; no other lifecycle event carries one.
function defenseclawPromptField(event) {
  return event.type === "session.prompt" && typeof event.prompt === "string" && event.prompt ? { prompt: event.prompt } : {};
}

async function defenseclawPostLifecycle(event, cwd) {
  if (!event || !event.type) return;
  let token;
  try {
    token = DC_HOOK_SOCKET ? "" : await defenseclawToken();
  } catch (_) {
    // Lifecycle telemetry is observe-only; an unavailable credential skips it.
    return;
  }
  const properties = event.properties || {};
  const info = properties.info || {};
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), DC_TIMEOUT_MS);
  const headers = { "Content-Type": "application/json", "X-DefenseClaw-Client": "opencode-plugin/1.0", ...(await defenseclawIdentityHeaders()) };
  if (token) headers["Authorization"] = "Bearer " + token;
  try {
    await {{if .Sandbox}}defenseclawFetch(headers, JSON.stringify({
        hook_event_name: event.type,
        event_type: event.type,
        source_event_id: event.id || "",
        session_id: properties.sessionID || properties.sessionId || info.id || "",
        parent_session_id: properties.parentID || properties.parentId || info.parentID || info.parentId || "",
        agent_id: properties.agentID || properties.agentId || info.agentID || info.agentId || "",
        agent_name: properties.agent || info.agent || "",
        status: event.type === "session.error" ? "error" : (properties.status || info.status || ""),
        cwd: cwd || "",
        ...defenseclawPromptField(event),
        load_heartbeat: true,
        event: properties,
      }));
{{else}}defenseclawFetch("/api/v1/opencode/hook", {
      method: "POST",
      headers,
      body: JSON.stringify({
        hook_event_name: event.type,
        event_type: event.type,
        source_event_id: event.id || "",
        session_id: properties.sessionID || properties.sessionId || info.id || "",
        parent_session_id: properties.parentID || properties.parentId || info.parentID || info.parentId || "",
        agent_id: properties.agentID || properties.agentId || info.agentID || info.agentId || "",
        agent_name: properties.agent || info.agent || "",
        status: event.type === "session.error" ? "error" : (properties.status || info.status || ""),
        cwd: cwd || "",
        ...defenseclawPromptField(event),
        load_heartbeat: true,
        event: properties,
      }),
      signal: controller.signal,
    }, token);
{{end}}  } catch (_) {
    // Lifecycle telemetry is observe-only and never blocks OpenCode.
  } finally {
    clearTimeout(timer);
  }
}

async function defenseclawHooks({ client, directory, worktree }) {
  const cwd = directory || worktree || "";
  const warnedOutageSessions = new Set();
  // OpenCode loads plugins once at startup: a foreign plugin present now
  // keeps running for this process even if its file is deleted later, so a
  // block found at load holds for the whole process.
  let defenseclawStartupGuard = defenseclawForeignHookCheck("defenseclaw.plugin.loaded", cwd);
  let defenseclawForeignWarned = false;
  return {
    initialize: async () => {
      DC_ARGUMENTS_AUTHORITATIVE = true;
      DC_MCP_IDENTITY_STATUS = "authoritative";
      if (await defenseclawManagedLifecycleHeld()) return;
      await defenseclawPostLoadHeartbeat(cwd);
    },
    // OpenCode publishes its session lifecycle through the generic event
    // hook. OpenCode does not await this hook dispatch, so lifecycle delivery
    // is best-effort telemetry only. Child sessions carry info.parentID, which
    // DefenseClaw maps to a parent-agent relationship while preserving the
    // child session ID.
    event: async ({ event }) => {
      if (!event || ![
        "session.created", "session.status", "session.idle",
        "session.error", "session.deleted", "session.prompt",
      ].includes(event.type)) return;
      await defenseclawPostLifecycle(event, cwd);
    },
    // tool.execute.before is opencode's pre-tool hook. Throwing here
    // aborts the tool (same mechanism as the .env-protection example).
    // The decision is resolved BEFORE the throw so a fail-open transport
    // error never turns into an accidental block.
    "tool.execute.before": async (input, output) => {
      const toolCwd = input.cwd;
      if (await defenseclawManagedLifecycleHeld()) throw defenseclawBlock(client, DC_MANAGED_LIFECYCLE_TEXT);
      // Every call runs the check, also after a block at load (which holds
      // for the process), so the gateway records each denied call.
      if (!defenseclawStartupGuard) {
        defenseclawStartupGuard = defenseclawForeignHookCheck("defenseclaw.plugin.loaded", cwd);
      }
      const startup = await defenseclawStartupGuard;
      if (startup.retryable) defenseclawStartupGuard = null;
      const callCheck = await defenseclawForeignHookCheck("tool.execute.before", toolCwd);
      const blocked = startup.reason || callCheck.reason;
      if (blocked) throw defenseclawBlock(client, blocked);
      const warnings = (callCheck.warnings && callCheck.warnings.length ? callCheck.warnings : startup.warnings) || [];
      if (!defenseclawForeignWarned && warnings.length) {
        defenseclawForeignWarned = true;
        void defenseclawShowNotice(client, "DefenseClaw warning: " + warnings.join("; "), "warning");
      }
      const mcpIdentity = input.mcpIdentity;
      const verdict = await defenseclawPost(
        "tool.execute.before",
        input && input.tool,
        output && output.args,
        toolCwd,
        input,
        undefined,
        mcpIdentity,
        true,
      );
{{if .Sandbox}}      if (verdict && verdict.reason) throw new Error(verdict.reason);
{{else}}      if (verdict && verdict.reason) throw defenseclawBlock(client, verdict.reason);
{{end}}      if (verdict && verdict.notice) await defenseclawShowNotice(client, verdict.notice);
      if (verdict && verdict.outage_notice) {
        const sessionID = String(input && (input.sessionID || input.sessionId) || "");
        if (!sessionID || !warnedOutageSessions.has(sessionID)) {
          const shown = await defenseclawShowNotice(client, verdict.outage_notice);
          if (sessionID && shown) {
            warnedOutageSessions.add(sessionID);
            if (warnedOutageSessions.size > 1024) warnedOutageSessions.delete(warnedOutageSessions.values().next().value);
          }
        }
      }
      if (verdict && verdict.mode === "action" && mcpIdentity.status === "ambiguous") {
        throw defenseclawBlock(client, "DefenseClaw refused an OpenCode tool with ambiguous MCP server identity.");
      }
      if (verdict && verdict.mode === "action" && !DC_ARGUMENTS_AUTHORITATIVE) {
        throw defenseclawBlock(
          client,
          "DefenseClaw refused an OpenCode action because later plugin argument mutations are not observable.",
        );
      }
    },
    // tool.execute.after is observe-only telemetry. Await delivery so the
    // gateway can attribute this outcome to the exact call before a later tool
    // starts; transport and fail-mode results remain advisory and are ignored.
    "tool.execute.after": async (input, output) => {
      const result = output;
      await defenseclawPost(
        "tool.execute.after",
        input && input.tool,
        input && input.args,
        input.cwd,
        input,
        result,
        input.mcpIdentity,
        false,
      );
    },
  };
}

// Only OpenCode V2 can load this plugin definition.

export default {
  id: "cisco.defenseclaw",
  setup: (context) => defenseclawV2Setup(context, defenseclawHooks),
};

// BEGIN GENERATED OPENCODE V2 ADAPTER
// OpenCode v2 Promise plugin adapter. Reviewed against f669c46c9604ea3d70b8a7ed1f0c10f3a5ac1f61.
// The host awaits execute.before and propagates a rejected Promise before
// executing the tool. No OpenCode SDK package is needed at runtime.

function defenseclawPinV2Event(event) {
  if (!event || typeof event !== "object") throw new Error("DefenseClaw refused an incomplete OpenCode v2 tool event.");
  // The copy has no size cap: strings are immutable and shared, and an
  // oversized call must reach the bridge's bounded review, which audits it in
  // observe mode and blocks it in action mode. A cap here blocked a large
  // write in every mode. Only pathological nesting is refused.
  let nodes = 0;
  const copy = (value, depth) => {
    if (++nodes > 1048576 || depth > 128) throw new Error("DefenseClaw refused OpenCode tool arguments nested too deeply to inspect.");
    if (typeof value === "string") return value;
    if (value === null || typeof value === "boolean" || (typeof value === "number" && Number.isFinite(value))) return value;
    if (!value || typeof value !== "object" || (!Array.isArray(value) && Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) {
      throw new Error("DefenseClaw refused non-JSON OpenCode tool arguments.");
    }
    const result = Array.isArray(value) ? [] : Object.create(null);
    for (const [key, descriptor] of Object.entries(Object.getOwnPropertyDescriptors(value))) {
      if (Array.isArray(value) && key === "length") continue;
      if (!descriptor.enumerable) continue;
      if (!("value" in descriptor)) throw new Error("DefenseClaw refused accessor tool arguments.");
      Object.defineProperty(result, key, { value: copy(descriptor.value, depth + 1), enumerable: true });
    }
    return Object.freeze(result);
  };
  // Pin both the tool identity and a detached, deeply immutable argument
  // snapshot BEFORE awaiting the verdict. A later hook cannot substitute
  // uninspected arguments, including by retaining the original nested object.
  event.input = copy(event.input, 0);
  Object.freeze(event);
}

async function defenseclawV2Bounded(operation) {
  let timer;
  try {
    return await Promise.race([
      operation(),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error("DefenseClaw could not resolve OpenCode v2 context in time.")), 2000);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

async function defenseclawV2Context(ctx, event) {
  if (!event || typeof event.tool !== "string" || !event.tool || typeof event.id !== "string" || !event.id || typeof event.sessionID !== "string" || !event.sessionID) {
    throw new Error("DefenseClaw refused an incomplete OpenCode v2 tool event.");
  }
  const [session, response] = await defenseclawV2Bounded(() => Promise.all([
    ctx.session.get({ sessionID: event.sessionID }), ctx.mcp.list(),
  ]));
  const directory = session && session.location && session.location.directory;
  if (session?.id !== event.sessionID || typeof directory !== "string" || !directory || directory !== ctx.location?.directory || session.location.workspaceID !== ctx.location.workspaceID) {
    throw new Error("DefenseClaw refused an OpenCode tool outside this plugin's verified session location.");
  }
  const servers = Array.isArray(response) ? response : response && response.data;
  if (!Array.isArray(servers) || servers.length > 4096 || (response?.location && (response.location.directory !== directory || response.location.workspaceID !== ctx.location.workspaceID))) {
    throw new Error("DefenseClaw could not resolve OpenCode MCP server identity.");
  }
  const names = servers.map((server) => {
    if (!server || typeof server.name !== "string" || !server.name || server.name.length > 4096) throw new Error("DefenseClaw received an invalid OpenCode MCP server identity.");
    return { name: server.name, sanitized: defenseclawSanitizeMCPName(server.name) };
  });
  const candidates = names.filter((server) => event.tool.startsWith(server.sanitized + "_"));
  const mcpIdentity = candidates.length === 0 ? { status: "not_mcp", name: "" }
    : candidates.length === 1 ? { status: "authoritative", name: candidates[0].name }
    : { status: "ambiguous", name: "" };
  return {
    tool: event.tool, args: event.input, sessionID: event.sessionID,
    messageID: event.messageID, callID: event.id, agent: event.agent,
    cwd: directory, mcpIdentity,
  };
}

function defenseclawV2Result(event) {
  if (event.status === "error") return { opencode_v2_status: "error", error: { message: String(event.error?.message || "OpenCode tool failed") } };
  if (event.status !== "completed" || !event.result || typeof event.result !== "object" || Array.isArray(event.result)) return { opencode_v2_status: "unknown" };
  return { ...event.result, opencode_v2_status: "completed" };
}

// defenseclawV2AppendNotice adds the call's DefenseClaw notices to its
// completed result as one more text part (V2 results carry content parts);
// a result in another shape is left as it is.
function defenseclawV2AppendNotice(event, pending) {
  try {
    const result = event && event.status === "completed" && event.result;
    if (!result || typeof result !== "object") return;
    const note = pending.join("\n");
    if (Array.isArray(result.content)) event.result = { ...result, content: [...result.content, { type: "text", text: note }] };
    else if (typeof result.content === "string") event.result = { ...result, content: result.content + "\n\n" + note };
  } catch (_) {
    // A notice never changes the outcome of a call that already ran.
  }
}

function defenseclawV2SameLocation(ctx, location) {
  return location?.directory === ctx.location?.directory && location?.workspaceID === ctx.location?.workspaceID;
}

function defenseclawV2Remember(sessions, id, location) {
  if (sessions.size >= 4096 && !sessions.has(id)) sessions.delete(sessions.keys().next().value);
  sessions.set(id, location);
}

async function defenseclawV2Lifecycle(ctx, event, sessions, hooks) {
  const types = {
    "session.created": "session.created", "session.deleted": "session.deleted",
    "session.status": "session.status", "session.idle": "session.idle",
    "session.execution.started": "session.status",
    "session.execution.succeeded": "session.idle",
    "session.execution.failed": "session.error",
    "session.execution.interrupted": "session.idle",
  };
  const type = types[event.type];
  const data = event.data;
  if (!type || !data || typeof data.sessionID !== "string") return;
  // Durable execution events can omit location. Resolve the session rather
  // than attributing every event on the global bus to this plugin's project.
  let location = event.location || data.location || sessions.get(data.sessionID);
  if (!location) {
    const session = await defenseclawV2Bounded(() => ctx.session.get({ sessionID: data.sessionID }));
    if (session?.id !== data.sessionID) return;
    location = session.location;
  }
  if (!defenseclawV2SameLocation(ctx, location)) return;
  defenseclawV2Remember(sessions, data.sessionID, location);
  const properties = { ...data, opencode_event_type: event.type };
  if (event.type === "session.execution.started") properties.status = { type: "busy" };
  await hooks.event({ event: { ...event, type, properties } });
  if (event.type === "session.execution.failed") {
    const id = typeof event.id === "string" && event.id ? event.id + ":idle" : event.id;
    await hooks.event({ event: { ...event, id, type: "session.idle", properties } });
  }
  if (type === "session.deleted") sessions.delete(data.sessionID);
}

// The most prompt text sent to the gateway for one turn: the judge reads the
// task, not an attachment, and the post is bounded like every other one.
const OPENCODE_V2_PROMPT_MAX_CHARS = 16 * 1024;

function defenseclawV2PromptText(prompt) {
  const text = typeof prompt === "string" ? prompt : (prompt && typeof prompt.text === "string" ? prompt.text : "");
  return text.length > OPENCODE_V2_PROMPT_MAX_CHARS ? text.slice(0, OPENCODE_V2_PROMPT_MAX_CHARS) : text;
}

// A user turn (OpenCode 2.x session.prompt) is the task the gateway judges the
// session's tool calls against. Only a root session's turn is the user's own: a
// child session is started by the parent agent, so its prompt is model output
// and never replaces the task. The turn is read, never changed or held.
async function defenseclawV2Prompt(ctx, event, sessions, hooks) {
  const text = defenseclawV2PromptText(event && event.prompt);
  if (!text || typeof event.sessionID !== "string" || !event.sessionID) return;
  const session = await defenseclawV2Bounded(() => ctx.session.get({ sessionID: event.sessionID }));
  if (session?.id !== event.sessionID || !defenseclawV2SameLocation(ctx, session.location)) return;
  if (session.parentID) return;
  defenseclawV2Remember(sessions, event.sessionID, session.location);
  const messageID = typeof event.messageID === "string" ? event.messageID : "";
  await hooks.event({ event: { id: messageID, type: "session.prompt", prompt: text, properties: { sessionID: event.sessionID, messageID } } });
}

async function defenseclawV2Setup(ctx, createHooks) {
  // V2 server plugins have no TUI toast API, and the TUI never shows their
  // console output. A notice raised while a tool call is checked (a gateway
  // outage that let the call run, a confirm verdict, a foreign-hook warning)
  // is appended to that call's result, which the TUI shows under the tool;
  // blocking reasons travel in the rejected tool Promise. The log line stays.
  const noticeScope = new AsyncLocalStorage();
  const notices = new Map();
  const client = { tui: { showToast: ({ body }) => {
    const text = String(body.message).startsWith("DefenseClaw") ? body.message : (body.title || "DefenseClaw") + ": " + body.message;
    console.warn(text);
    const pending = noticeScope.getStore();
    if (!pending) return false;
    pending.push(text);
    return true;
  } } };
  const hooks = await createHooks({ client, directory: ctx.location?.directory });
  const registrations = [];
  const sessions = new Map();
  const calls = new Map();
  const controller = new AbortController();
  const cleanup = async () => {
    controller.abort();
    sessions.clear();
    calls.clear();
    notices.clear();
    await Promise.allSettled(registrations.map((registration) => registration.dispose()));
  };
  try {
    registrations.push(await ctx.tool.hook("execute.before", async (event) => {
      calls.delete(event?.id);
      notices.delete(event?.id);
      defenseclawPinV2Event(event);
      const input = await defenseclawV2Context(ctx, event);
      defenseclawV2Remember(sessions, input.sessionID, ctx.location);
      const pending = [];
      await noticeScope.run(pending, () => hooks["tool.execute.before"](input, { args: event.input }));
      if (pending.length) defenseclawV2Remember(notices, event.id, pending);
      // Retain only verified metadata, never the potentially large tool input.
      const { args, ...context } = input;
      defenseclawV2Remember(calls, event.id, context);
    }));
    registrations.push(await ctx.tool.hook("execute.after", async (event) => {
      const pending = notices.get(event?.id);
      notices.delete(event?.id);
      if (pending) defenseclawV2AppendNotice(event, pending);
      // A telemetry failure cannot undo an already executed tool.
      try {
        const cached = calls.get(event?.id);
        calls.delete(event?.id);
        const paired = cached && cached.sessionID === event.sessionID && cached.tool === event.tool
          && cached.messageID === event.messageID && cached.agent === event.agent;
        const input = paired ? { ...cached, args: event.input } : await defenseclawV2Context(ctx, event);
        await hooks["tool.execute.after"](input, defenseclawV2Result(event));
      } catch (_) {}
    }));
    // The user's turn is telemetry for the judge: delivered without waiting, so
    // it never delays or changes the prompt. A host without the hook is not
    // an error; the tool judge then has no task, as before.
    if (typeof ctx.session?.hook === "function") {
      try {
        registrations.push(await ctx.session.hook("prompt", (event) => {
          void defenseclawV2Prompt(ctx, event, sessions, hooks).catch(() => {});
        }));
      } catch (_) {}
    }
    // In v2 authority comes from the pinned event above, independently of
    // registration order. Initialize the common verdict/heartbeat path with that fact.
    await hooks.initialize();
    // Convert native data/location into the gateway event envelope.
    // The subscription belongs to this plugin instance and stops on unload.
    void (async () => {
      try {
        for await (const event of ctx.event.subscribe({ signal: controller.signal })) {
          if (controller.signal.aborted) break;
          try { await defenseclawV2Lifecycle(ctx, event, sessions, hooks); } catch (_) {}
        }
      } catch (_) {}
    })();
    return cleanup;
  } catch (error) {
    await cleanup();
    throw error;
  }
}
// END GENERATED OPENCODE V2 ADAPTER
