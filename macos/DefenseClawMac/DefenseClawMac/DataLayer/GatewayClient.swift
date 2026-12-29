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

// Async REST client for the DefenseClaw Go gateway sidecar (localhost only).
// Endpoint set and timeouts mirror the Python TUI's OrchestratorClient.

import Darwin
import Foundation

/// Loopback TCP does not authenticate the process on the other end. Refuse to
/// send gateway credentials, or trust health, unless the listening socket is
/// owned by this login account or by root (administrator gateway mode) and the
/// process executable is a gateway binary. This narrows the port-race window;
/// a future Unix socket with peer credentials would provide stronger binding.
enum GatewayListenerTrust {
    static func isTrusted(_ url: URL, accountUID: uid_t = getuid()) -> Bool {
        guard let port = url.port, port > 0 && port <= 65_535 else { return false }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/sbin/lsof")
        process.arguments = ["-nP", "-iTCP:\(port)", "-sTCP:LISTEN", "-Fpun"]
        process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        let output = Pipe()
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        do { try process.run() } catch { return false }
        let timeout = DispatchWorkItem {
            if process.isRunning { process.terminate() }
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + 2, execute: timeout)
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        timeout.cancel()
        guard process.terminationStatus == 0, let listing = String(data: data, encoding: .utf8) else {
            return false
        }
        return isTrusted(url, listing: listing, accountUID: accountUID)
    }

    static func executablePath(pid: pid_t) -> String? {
        var buffer = [CChar](repeating: 0, count: 4_096)
        guard proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 else { return nil }
        return String(cString: buffer)
    }

    static func isTrusted(
        _ url: URL,
        listing: String,
        accountUID: uid_t,
        executablePath: (pid_t) -> String? = { GatewayListenerTrust.executablePath(pid: $0) }
    ) -> Bool {
        guard let host = url.host?.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")),
              let port = url.port else { return false }
        var owner: uid_t?
        var pid: pid_t?
        var matched = false
        for field in listing.split(separator: "\n") {
            guard let kind = field.first else { continue }
            let value = field.dropFirst()
            switch kind {
            case "p":
                pid = pid_t(value)
                owner = nil
            case "u": owner = uid_t(value)
            case "n":
                guard let separator = value.lastIndex(of: ":"),
                      Int(value[value.index(after: separator)...]) == port else { continue }
                let boundHost = String(value[..<separator]).lowercased()
                    .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
                let addresses = host == "localhost" ? ["127.0.0.1", "::1"] : [host]
                guard addresses.contains(boundHost) || ["*", "0.0.0.0", "::"].contains(boundHost) else {
                    continue
                }
                guard let owner, owner == 0 || owner == accountUID,
                      let pid, let path = executablePath(pid),
                      URL(fileURLWithPath: path).lastPathComponent == "defenseclaw-gateway" else {
                    return false
                }
                matched = true
            default: break
            }
        }
        return matched
    }
}

private final class GatewayRedirectGuard: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

private struct GatewayMutationDenied: LocalizedError {
    let reason: String
    var errorDescription: String? { "Operation refused by the Mac app: \(reason)" }
}

struct CodexNativeReviewStatus: Sendable {
    enum State: String, Sendable {
        case off, registered, unavailable, pending
    }

    let state: State
    let message: String
}

actor GatewayClient {
    private var baseURL: URL?
    private var token: String?
    private var observabilityConfig: YAMLNode
    private var mutationsAllowed: Bool
    private var mutationDenialReason: String
    private let session: URLSession
    private let responseByteLimit: Int
    private let listenerTrust: @Sendable (URL) -> Bool
    private let redirectGuard = GatewayRedirectGuard()

    static let defaultTimeout: TimeInterval = 5
    static let scanTimeout: TimeInterval = 120
    static let maximumResponseBytes = 4 * 1024 * 1024
    private static let pathSegmentCharacters = CharacterSet.alphanumerics
        .union(CharacterSet(charactersIn: "-._~"))

    init(
        config: DefenseClawConfig = DefenseClawConfig(),
        mutationsAllowed: Bool = false,
        mutationDenialReason: String = "This installation is read only.",
        maximumResponseBytes: Int = GatewayClient.maximumResponseBytes,
        session: URLSession? = nil,
        listenerTrust: @escaping @Sendable (URL) -> Bool = { GatewayListenerTrust.isTrusted($0) }
    ) {
        self.baseURL = config.baseURL
        self.token = config.gatewayToken
        self.observabilityConfig = config.raw["observability"] ?? .mapping([:])
        self.mutationsAllowed = mutationsAllowed
        self.mutationDenialReason = mutationDenialReason
        self.responseByteLimit = max(1, maximumResponseBytes)
        self.listenerTrust = listenerTrust
        let conf = URLSessionConfiguration.ephemeral
        conf.timeoutIntervalForRequest = Self.defaultTimeout
        conf.waitsForConnectivity = false
        self.session = session ?? URLSession(configuration: conf)
    }

    func update(config: DefenseClawConfig) {
        baseURL = config.baseURL
        token = config.gatewayToken
        observabilityConfig = config.raw["observability"] ?? .mapping([:])
    }

    func update(installationContext: InstallationContext) {
        mutationsAllowed = installationContext.permitsMutation
        mutationDenialReason = installationContext.accessMode.reason ?? "This installation is read only."
    }

    // MARK: - Request plumbing

    private func request(
        _ method: String, _ path: String,
        body: [String: Any]? = nil,
        queryItems: [URLQueryItem] = [],
        timeout: TimeInterval = GatewayClient.defaultTimeout
    ) async throws -> Data {
        if method != "GET", !mutationsAllowed {
            throw GatewayMutationDenied(reason: mutationDenialReason)
        }
        guard let baseURL, Self.isLoopback(baseURL) else {
            throw GatewayError.badResponse("refusing non-loopback gateway URL")
        }
        guard let relativeURL = URL(string: path, relativeTo: baseURL),
              var components = URLComponents(url: relativeURL, resolvingAgainstBaseURL: true)
        else {
            throw GatewayError.badResponse("bad path \(path)")
        }
        if !queryItems.isEmpty { components.queryItems = queryItems }
        guard let url = components.url, Self.isLoopback(url) else {
            throw GatewayError.badResponse("refusing non-loopback request URL")
        }
        guard listenerTrust(url) else {
            throw GatewayError.badResponse("refusing an untrusted gateway listener on the configured loopback port")
        }
        var req = URLRequest(url: url, timeoutInterval: timeout)
        req.httpMethod = method
        req.setValue("macos-app", forHTTPHeaderField: "X-DefenseClaw-Client")
        if method != "GET" {
            // Token + Content-Type double as CSRF protection on the gateway.
            if let token { req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try JSONSerialization.data(withJSONObject: body ?? [:])
        } else if path != "/health", let token {
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }

        do {
            let (bytes, response) = try await session.bytes(for: req, delegate: redirectGuard)
            guard let http = response as? HTTPURLResponse else {
                throw GatewayError.badResponse("non-HTTP response")
            }
            // The sandbox API answers policy and organization refusals with
            // 403 and a {"code","error"} body; those are not token failures.
            let sandboxRefusal = http.statusCode == 403 && path.hasPrefix(Self.sandboxPrefix)
            if http.statusCode == 401 || (http.statusCode == 403 && !sandboxRefusal) {
                throw GatewayError.unauthorized
            }
            let expectedLength = http.expectedContentLength
            guard expectedLength < 0 || expectedLength <= Int64(responseByteLimit) else {
                throw GatewayError.badResponse(
                    "response exceeds the \(responseByteLimit)-byte limit"
                )
            }

            var data = Data()
            if expectedLength > 0 {
                data.reserveCapacity(Int(expectedLength))
            }
            for try await byte in bytes {
                guard data.count < responseByteLimit else {
                    throw GatewayError.badResponse(
                        "response exceeds the \(responseByteLimit)-byte limit"
                    )
                }
                data.append(byte)
            }

            switch http.statusCode {
            case 200..<300:
                return data
            default:
                throw GatewayError.degraded(
                    status: http.statusCode,
                    body: String(data: data, encoding: .utf8) ?? ""
                )
            }
        } catch let error as GatewayError {
            throw error
        } catch let err as URLError {
            switch err.code {
            case .cannotConnectToHost, .networkConnectionLost, .cannotFindHost:
                throw GatewayError.offline
            case .timedOut:
                throw GatewayError.timeout
            default:
                throw GatewayError.offline
            }
        }
    }

    private func getJSON(_ path: String, timeout: TimeInterval = GatewayClient.defaultTimeout) async throws -> Any {
        let data = try await request("GET", path, timeout: timeout)
        return try JSONSerialization.jsonObject(with: data)
    }

    private func encodedPathSegment(_ value: String) throws -> String {
        guard let encoded = value.addingPercentEncoding(withAllowedCharacters: Self.pathSegmentCharacters) else {
            throw GatewayError.badResponse("could not encode URL path segment")
        }
        return encoded
    }

    private static func isLoopback(_ url: URL) -> Bool {
        guard ["http", "https"].contains(url.scheme?.lowercased() ?? "") else { return false }
        let host = (url.host ?? "").lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        if host == "localhost" || host == "::1" { return true }
        let octets = host.split(separator: ".", omittingEmptySubsequences: false)
        guard octets.count == 4,
              octets.allSatisfy({ part in
                  guard !part.isEmpty, part.allSatisfy(\.isNumber), let value = Int(part) else { return false }
                  return (0...255).contains(value)
              })
        else { return false }
        return octets[0] == "127"
    }

    @discardableResult
    private func post(_ path: String, _ body: [String: Any] = [:], timeout: TimeInterval = GatewayClient.defaultTimeout) async throws -> Any? {
        let data = try await request("POST", path, body: body, timeout: timeout)
        return data.isEmpty ? nil : try? JSONSerialization.jsonObject(with: data)
    }

    // MARK: - Health & status

    func health() async throws -> HealthSnapshot {
        let json = try await getJSON("/health")
        guard let dict = json as? [String: Any] else { throw GatewayError.badResponse("/health not an object") }
        var snap = HealthSnapshot()
        snap.fetchedAt = Date()
        snap.state = (dict["state"] as? String) ?? (dict["status"] as? String) ?? "running"
        snap.uptimeMs = (dict["uptime_ms"] as? Int) ?? (dict["uptimeMs"] as? Int) ?? 0
        snap.lastError = dict["last_error"] as? String ?? dict["lastError"] as? String
        snap.version = dict["version"] as? String

        // Subsystems: any nested object with a state/status field becomes a row.
        let known = [
            "watcher", "api", "guardrail", "telemetry", "ai_discovery",
            "sinks", "sandbox", "gateway", "watchdog", "managed",
        ]
        for key in known {
            if let sub = dict[key] as? [String: Any],
               let state = (sub["state"] as? String) ?? (sub["status"] as? String) {
                snap.subsystems.append(.init(
                    name: key, state: state,
                    detail: sub["detail"] as? String ?? sub["error"] as? String,
                    details: Self.flattenDetails(sub["details"]),
                    since: DCDates.parse(sub["since"])
                ))
            } else if let state = dict[key] as? String {
                snap.subsystems.append(.init(name: key, state: state, detail: nil))
            }
        }

        // Real /health connector fields: requests, tool_inspections,
        // tool_blocks, subprocess_blocks, errors, since, state. Mode and
        // rule pack live in config (guardrail.connectors.<name>), and
        // last activity / alerts are derived from the audit DB — both are
        // filled in by AppState.pulse() after this returns.
        let connectorList = (dict["connectors"] as? [[String: Any]])
            ?? (dict["connector_health"] as? [[String: Any]])
            ?? []
        snap.connectors = connectorList.map { c in
            ConnectorHealth(
                name: (c["name"] as? String) ?? (c["connector"] as? String) ?? "connector",
                mode: "",
                rulePack: "",
                lastActivity: nil,
                calls: (c["requests"] as? Int) ?? 0,
                blocks: ((c["tool_blocks"] as? Int) ?? 0) + ((c["subprocess_blocks"] as? Int) ?? 0),
                alerts: 0,
                inspections: (c["tool_inspections"] as? Int) ?? 0,
                errors: (c["errors"] as? Int) ?? 0,
                state: (c["state"] as? String) ?? (c["status"] as? String) ?? "active",
                since: DCDates.parse(c["since"])
            )
        }
        // Singular primary connector (drift / zero-requests notices).
        if let primary = dict["connector"] as? [String: Any],
           let name = (primary["name"] as? String)?.nonEmpty {
            snap.primaryConnector = .init(
                name: name,
                state: (primary["state"] as? String) ?? "",
                requests: (primary["requests"] as? Int) ?? 0,
                toolInspectionMode: (primary["tool_inspection_mode"] as? String) ?? "",
                toolBlocks: (primary["tool_blocks"] as? Int) ?? 0,
                subprocessBlocks: (primary["subprocess_blocks"] as? Int) ?? 0,
                since: DCDates.parse(primary["since"])
            )
        }

        // Observability destinations: telemetry.details.destinations (OTel)
        // then sinks.details.sinks (audit) — TUI observability_destination_rows.
        let telemetryDetails = (dict["telemetry"] as? [String: Any])?["details"] as? [String: Any]
        let sinkDetails = (dict["sinks"] as? [String: Any])?["details"] as? [String: Any]
        // Per-item casts so one malformed element can't blank the panel.
        snap.observabilityRows = Self.observabilityRows(
            destinations: ((telemetryDetails?["destinations"] as? [Any]) ?? []).compactMap { $0 as? [String: Any] },
            sinks: ((sinkDetails?["sinks"] as? [Any]) ?? []).compactMap { $0 as? [String: Any] },
            config: observabilityConfig
        )
        snap.telemetryDetail = Self.telemetrySummary(telemetryDetails)
        (snap.retentionState, snap.retentionFailure) = Self.retentionHealth(telemetryDetails)
        return snap
    }

    /// v8_status.retention_health_from_gateway: only a known controller state
    /// is shown, and both tokens are bounded like _safe_health_token so a
    /// hostile payload can't put arbitrary text on the Overview.
    static func retentionHealth(_ details: [String: Any]?) -> (state: String, failure: String) {
        guard let details else { return ("", "") }
        let state = safeHealthToken(details["retention_state"])
        guard ["waiting_for_readiness", "healthy", "warning", "degraded", "disabled", "stopped"].contains(state) else {
            return ("", "")
        }
        return (state, safeHealthToken(details["retention_failure"] ?? details["failure"]))
    }

    /// _safe_health_token: lowercase, `^[a-z0-9][a-z0-9_.:-]{0,127}$`, else "".
    static func safeHealthToken(_ value: Any?) -> String {
        guard let text = value as? String else { return "" }
        let normalized = text.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard let pattern = try? NSRegularExpression(pattern: "^[a-z0-9][a-z0-9_.:-]{0,127}$") else { return "" }
        let range = NSRange(normalized.startIndex..., in: normalized)
        return pattern.firstMatch(in: normalized, range: range) != nil ? normalized : ""
    }

    // MARK: - Observability destinations (TUI overview_state parity)

    private static func observabilityRows(
        destinations: [[String: Any]],
        sinks: [[String: Any]],
        config: YAMLNode
    ) -> [ObservabilityDestinationRow] {
        var rows: [ObservabilityDestinationRow] = []
        for item in destinations {
            guard let rawName = (item["name"] as? String)?.nonEmpty else { continue }
            let name = rawName.lowercased() == "galileo" ? "Galileo" : rawName
            let kind = (item["kind"] as? String)?.nonEmpty
            let preset = (item["preset"] as? String) ?? ""
            let configured = config["destinations"]?.sequence?.first { $0["name"]?.string == rawName }
            let endpoint = (item["endpoint"] as? String)?.nonEmpty
                ?? (kind == "sqlite" ? config["local.path"]?.string : configured?["endpoint"]?.string)
                ?? (kind == "sqlite" ? "local audit database" : "not reported")
            let counters = item["counters"] as? [String: Any]
            let queue = item["queue"] as? [String: Any]
            let enabled = item["enabled"] as? Bool ?? false
            let state = (item["state"] as? String)?.nonEmpty ?? (enabled ? "enabled" : "disabled")
            let rawReason = (item["reason"] as? String)?.nonEmpty
                ?? (["healthy", "disabled"].contains(state) ? nil : (item["last_failure_class"] as? String)?.nonEmpty) ?? ""
            let reason = ["activated", "delivery_recovered", "scrape_recovered"].contains(rawReason) ? "" : rawReason
            let activity = counters.map { values in
                ["accepted", "delivered", "dropped", "rejected", "retried"].map {
                    "\($0) \(max(0, looseInt(values[$0])))"
                }.joined(separator: " · ")
            } ?? ""
            let queued = queue.map {
                "\(max(0, looseInt($0["items"]))) / \(max(0, looseInt($0["max_items"]))) records · "
                    + "\(max(0, looseInt($0["bytes"]))) / \(max(0, looseInt($0["max_bytes"]))) bytes"
            } ?? ""
            let signals = (item["signals"] as? [String])?.joined(separator: ",")
                ?? (item["signals"] as? String)?.nonEmpty ?? "none"
            rows.append(ObservabilityDestinationRow(
                name: name,
                target: kind == nil ? "otel" : "v8",
                scope: (item["scope"] as? String)?.nonEmpty ?? (kind == "sqlite" ? "local" : "process"),
                kind: kind ?? preset.nonEmpty ?? "otlp",
                state: DisplayRedaction.text(state),
                signals: signals,
                routing: activity.nonEmpty ?? routingLabel(
                    routing: item["routing"] as? [String: Any],
                    delivery: item["delivery"] as? [String: Any]
                ),
                endpoint: kind == "sqlite" || endpoint == "not reported" ? DisplayRedaction.text(endpoint) : redactEndpoint(endpoint),
                policyState: enabled ? "enabled" : "disabled",
                queue: queued,
                healthReason: DisplayRedaction.text(reason),
                circuit: DisplayRedaction.text((item["circuit_state"] as? String) ?? "")
            ))
        }
        for item in sinks {
            guard let name = (item["name"] as? String)?.nonEmpty else { continue }
            rows.append(ObservabilityDestinationRow(
                name: name,
                target: "audit_sinks",
                scope: (item["scope"] as? String)?.nonEmpty ?? "global",
                kind: (item["kind"] as? String)?.nonEmpty ?? "unknown",
                state: (item["enabled"] as? Bool ?? false) ? "enabled" : "disabled",
                signals: "audit-events",
                routing: "",
                endpoint: redactEndpoint(
                    (item["endpoint"] as? String)?.nonEmpty ?? (item["url"] as? String)?.nonEmpty ?? "—",
                    hidePath: true
                )
            ))
        }
        return rows
    }

    /// ROUTING column label. Stage 1: eligibility from the routing dict
    /// ("87.5% (7/8)" / "waiting"); stage 2: once delivery has attempted>0 it
    /// REPLACES the label with collector accepted/pending/rejected/failed.
    private static func routingLabel(routing: [String: Any]?, delivery: [String: Any]?) -> String {
        var label = ""
        if let routing {
            let accepted = max(0, looseInt(routing["accepted"]))
            let dropped = max(0, looseInt(routing["dropped"]))
            let total = max(accepted + dropped, looseInt(routing["total"]))
            if total > 0 {
                let pct = looseDouble(routing["eligibility_percentage"])
                    ?? looseDouble(routing["accepted_percentage"])
                    ?? 100.0 * Double(accepted) / Double(total)
                label = String(format: "%.1f%% (%d/%d)", pct, accepted, total)
            } else {
                label = "waiting"
            }
        }
        if let delivery {
            let attempted = max(0, looseInt(delivery["attempted"]))
            if attempted > 0 {
                let delivered = max(0, looseInt(delivery["collector_accepted"] ?? delivery["delivered"]))
                let pending = max(0, looseInt(delivery["pending"]))
                let rejected = max(0, looseInt(delivery["rejected"]))
                let failed = max(0, looseInt(delivery["failed"]))
                label = "collector accepted \(delivered)/\(attempted); pending \(pending); rejected \(rejected); failed \(failed)"
            }
        }
        return label
    }

    /// SERVICES Telemetry row summary (TUI telemetry_detail()): enabled
    /// destinations with delivery/eligibility percentages, prefixed by the
    /// destination count.
    private static func telemetrySummary(_ details: [String: Any]?) -> String {
        guard let details else { return "" }
        guard let rawDestinations = details["destinations"] as? [Any] else {
            // Legacy single-endpoint payloads: "signals, redacted-endpoint".
            let signals = (details["signals"] as? String) ?? ""
            let endpoint = (details["endpoint"] as? String).flatMap {
                $0.isEmpty ? nil : redactEndpoint($0, hidePath: true)
            } ?? ""
            return [signals, endpoint].filter { !$0.isEmpty }.joined(separator: ", ")
        }
        let destinations = rawDestinations.compactMap { $0 as? [String: Any] }
        var names: [String] = []
        for item in destinations {
            guard item["enabled"] as? Bool == true,
                  let rawName = (item["name"] as? String)?.nonEmpty else { continue }
            let preset = ((item["preset"] as? String) ?? "").lowercased()
            var label = (preset == "galileo" || rawName.lowercased() == "galileo") ? "Galileo" : rawName
            if let state = (item["state"] as? String)?.nonEmpty {
                label += " (\(DisplayRedaction.text(state)))"
            } else if let delivery = item["delivery"] as? [String: Any], looseInt(delivery["attempted"]) > 0 {
                let attempted = max(0, looseInt(delivery["attempted"]))
                let delivered = max(0, looseInt(delivery["collector_accepted"] ?? delivery["delivered"]))
                label += String(format: " (%.1f%% delivered)", 100.0 * Double(delivered) / Double(attempted))
            } else if let routing = item["routing"] as? [String: Any], looseInt(routing["total"]) > 0 {
                let pct = looseDouble(routing["eligibility_percentage"])
                    ?? looseDouble(routing["accepted_percentage"]) ?? 0
                label += String(format: " (%.1f%% eligible; awaiting delivery)", pct)
            }
            names.append(label)
        }
        let count = looseInt(details["destination_count"] ?? destinations.count)
        var summary = "\(count) destination\(count == 1 ? "" : "s")"
        if !names.isEmpty { summary += ": " + names.joined(separator: ", ") }
        return summary
    }

    /// Port of observability/display.redact_endpoint_for_display: drop
    /// userinfo/query/fragment always; collapse the path to "/…" for sinks.
    static func redactEndpoint(_ endpoint: String, hidePath: Bool = false) -> String {
        let value = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        if value.isEmpty { return "—" }
        if value == "—" { return value }
        let hasScheme = value.contains("://")
        let working = hasScheme ? value : "//" + value
        guard let comps = URLComponents(string: working),
              let host = comps.host?.nonEmpty?.lowercased()
        else { return "<redacted-endpoint>" }
        // URLComponents.host may keep IPv6 brackets — don't double-wrap.
        var hostPart = (host.contains(":") && !host.hasPrefix("[")) ? "[\(host)]" : host
        if let port = comps.port { hostPart += ":\(port)" }
        var path = comps.percentEncodedPath
        if hidePath, !path.isEmpty, path != "/" { path = "/…" }
        if let scheme = comps.scheme, hasScheme {
            return "\(scheme)://\(hostPart)\(path)"
        }
        return "\(hostPart)\(path)"
    }

    private static func looseInt(_ value: Any?) -> Int {
        switch value {
        case let i as Int: return i
        case let n as NSNumber: return DCSafeNumbers.intTruncating(n.doubleValue) ?? 0
        case let s as String:
            if let integer = Int(s) { return integer }
            guard let number = Double(s) else { return 0 }
            return DCSafeNumbers.intTruncating(number) ?? 0
        default: return 0
        }
    }

    private static func looseDouble(_ value: Any?) -> Double? {
        switch value {
        case let d as Double: return d
        case let n as NSNumber: return n.doubleValue
        case let s as String: return Double(s)
        default: return nil
        }
    }

    /// Stringify the scalar entries of a /health subsystem "details" object so
    /// the Services card can read addr/summary/skill_dirs/active_signals/etc.
    /// without dragging non-Sendable `Any` values into the snapshot. Nested
    /// arrays/objects are dropped — the Services details only need scalars.
    static func flattenDetails(_ value: Any?) -> [String: String] {
        guard let dict = value as? [String: Any] else { return [:] }
        var out: [String: String] = [:]
        for (k, v) in dict {
            switch v {
            case let s as String: out[k] = s
            case let i as Int: out[k] = String(i)
            case let b as Bool: out[k] = b ? "true" : "false"
            case let d as Double: out[k] = String(d)
            default: break
            }
        }
        return out
    }

    func status() async throws -> [String: Any] {
        (try await getJSON("/status") as? [String: Any]) ?? [:]
    }

    func codexNativeReviewStatus() async throws -> CodexNativeReviewStatus {
        let path = "/api/v1/codex/native-review/status"
        guard let fields = try await getJSON(path) as? [String: Any],
              let value = fields["state"] as? String, let state = CodexNativeReviewStatus.State(rawValue: value),
              let message = fields["message"] as? String else {
            throw GatewayError.badResponse("\(path) has no valid registration status")
        }
        return CodexNativeReviewStatus(state: state, message: message)
    }

    /// Project only the policy identity fields shown by the 1.0 TUI. Directory
    /// verification and profile matching remain the gateway's responsibility.
    func appliedPolicy(user: String, connector: String, resolveProfile: Bool) async throws -> [String: String] {
        let status = try await status()
        let policy = status["policy"] as? [String: Any] ?? [:]
        var fields: [String: String] = [:]
        if let digest = policy["effective_digest"] as? String ?? policy["effective_policy_digest"] as? String, !digest.isEmpty {
            fields["Policy digest"] = digest
            // The gateway-local generation resets on restart. The TUI uses
            // the persistent config-writer generation and omits unknown zero.
            let generation = max(0, Self.looseInt(policy["config_generation"]))
            if generation > 0 { fields["Generation"] = String(generation) }
        }
        guard resolveProfile else { return fields }
        let data = try await request("GET", "/api/v1/guardrail/profiles/resolve",
            queryItems: [URLQueryItem(name: "user", value: user), URLQueryItem(name: "connector", value: connector)])
        guard let profile = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let effective = profile["effective"] as? [String: Any] else {
            throw GatewayError.badResponse("The gateway returned no effective profile settings.")
        }
        fields["Account"] = user
        // A failed identity lookup names a fallback profile, which read as
        // the one chosen for the account (overview_state GAP-1271).
        let lookupError = ((profile["lookup_error"] as? String) ?? "").split(whereSeparator: \.isWhitespace).joined(separator: " ")
        if !lookupError.isEmpty {
            fields["Profile"] = "unknown (user lookup failed)"
            fields["Lookup error"] = "Couldn't look up your account, so your guardrail profile is unknown (\(lookupError)) - check it with: defenseclaw guardrail profile explain"
        } else {
            fields["Profile"] = (profile["profile"] as? String)?.nonEmpty ?? "Global configuration"
        }
        for (key, label) in [("mode", "Mode"), ("rule_pack", "Rule pack"), ("rule_pack_dir", "Rule pack path"), ("block_at", "Block at"), ("alert_at", "Alert at")] {
            if let value = effective[key] as? String, !value.isEmpty { fields[label] = value }
        }
        return fields
    }

    // MARK: - Mutations (parity with TUI write actions)

    func enforceBlock(targetType: String, targetName: String, reason: String) async throws {
        try await post("/enforce/block",
                       ["targetType": targetType, "targetName": targetName, "reason": reason])
    }

    func enforceAllow(targetType: String, targetName: String, reason: String) async throws {
        try await post("/enforce/allow",
                       ["targetType": targetType, "targetName": targetName, "reason": reason])
    }

    func reloadPolicy() async throws {
        try await post("/policy/reload")
    }

    func scanSkills() async throws {
        try await post("/v1/skill/scan", timeout: Self.scanTimeout)
    }

    func scanMCPs() async throws {
        try await post("/v1/mcp/scan", timeout: Self.scanTimeout)
    }

    // MARK: - AI usage / discovery

    func aiUsage() async throws -> AIUsageSnapshot {
        let json = try await getJSON("/api/v1/ai-usage")
        // Throw on malformed payloads so callers keep the last good snapshot.
        guard let dict = json as? [String: Any] else {
            throw GatewayError.badResponse("/api/v1/ai-usage not an object")
        }
        var snap = AIUsageSnapshot()
        let summary = (dict["summary"] as? [String: Any]) ?? dict
        snap.totalDetected = (summary["total_signals"] as? Int)
            ?? (summary["active_signals"] as? Int)
            ?? (summary["total_detected"] as? Int) ?? 0
        snap.activeSignals = (summary["active_signals"] as? Int) ?? 0
        snap.filesScanned = (summary["files_scanned"] as? Int) ?? 0
        // TUI: bool(raw.get("enabled")) — a missing key means disabled.
        snap.enabled = (dict["enabled"] as? Bool) ?? (summary["enabled"] as? Bool) ?? false
        snap.lookupModelProvenanceOnline =
            (dict["lookup_model_provenance_online"] as? Bool) ?? false
        snap.newSignals = (summary["new_signals"] as? Int) ?? 0
        snap.changedSignals = (summary["changed_signals"] as? Int) ?? 0
        snap.goneSignals = (summary["gone_signals"] as? Int) ?? 0
        snap.privacyMode = (summary["privacy_mode"] as? String) ?? (summary["mode"] as? String) ?? ""
        let diagnostics = AIDiscoveryDiagnostics.fromMapping(summary)
        snap.result = diagnostics.result
        snap.errors = diagnostics.errors
        snap.detectorErrors = diagnostics.detectorErrors
        snap.lastScan = DCDates.parse(summary["scanned_at"] ?? summary["last_scan"] ?? summary["lastScan"])
        let signalPayload = dict["signals"] ?? dict["components"]
        let signals = AISignalDecoding.signalMappings(from: signalPayload)
        snap.signals = signals.map(AISignalDecoding.decode)
        snap.components = signals.map(decodeComponent)
        if snap.totalDetected == 0 { snap.totalDetected = snap.signals.count }
        snap.averageConfidence = normalizeConfidence(summary["avg_confidence"] ?? summary["average_confidence"])
        if snap.averageConfidence == 0, !snap.signals.isEmpty {
            snap.averageConfidence = snap.signals.map(\.confidence).reduce(0, +) / Double(snap.signals.count)
        }
        return snap
    }

    /// Fetch the runtime-plane snapshot.
    ///
    /// Throws on a malformed or incomplete payload so the caller keeps the
    /// last good snapshot: replacing a stale-but-true coverage report with an
    /// empty one would read as a clean host rather than as a lost connection.
    func aiRuntime() async throws -> AIRuntimeSnapshot {
        let json = try await getJSON("/api/v1/ai-usage/runtime")
        guard let object = json as? [String: Any],
              object["enabled"] is Bool, object["planes"] is [Any],
              object["findings"] is [Any] else {
            throw GatewayError.badResponse("Runtime coverage response is incomplete.")
        }
        return AIRuntimeDecoding.snapshot(from: object)
    }

    /// Trigger one immediate runtime-plane poll.
    func scanAIRuntime() async throws {
        try await post("/api/v1/ai-usage/runtime/scan", timeout: Self.scanTimeout)
    }

    // MARK: - OpenShell sandboxes (/api/v1/sandbox, internal/sandbox/sandboxapi)

    static let sandboxPrefix = "/api/v1/sandbox/"
    // Stop and undo run the CLI (SandboxesView), which says when the stop
    // ends a detached run and remembers what a copy held as it stopped; the
    // daemon's stop keeps the run's log for `sandbox logs`.

    func sandboxStatus() async throws -> SandboxStatus {
        let json = try await getJSON("/api/v1/sandbox/status")
        // The gateway always sends both (sandboxapi.Status): a reply without
        // them must not read as "sandboxes off".
        guard let object = json as? [String: Any], object["enabled"] is Bool,
              object["available"] is Bool else {
            throw GatewayError.badResponse("/api/v1/sandbox/status missing coverage state")
        }
        return SandboxDecoding.status(from: json)
    }

    func sandboxes() async throws -> [SandboxRow] {
        let json = try await getJSON("/api/v1/sandbox/sandboxes")
        guard (json as? [String: Any])?["sandboxes"] is [Any] else {
            throw GatewayError.badResponse("/api/v1/sandbox/sandboxes has no sandboxes list")
        }
        return SandboxDecoding.sandboxes(from: json)
    }

    func sandboxApprovals() async throws -> [SandboxAsk] {
        let json = try await getJSON("/api/v1/sandbox/approvals")
        guard (json as? [String: Any])?["approvals"] is [Any] else {
            throw GatewayError.badResponse("/api/v1/sandbox/approvals has no approvals list")
        }
        return SandboxDecoding.approvals(from: json)
    }

    /// GET /sandboxes/{name}/processes: a sandbox's process tree while its
    /// process tree is on (observe.process_tree); the raw payload, rendered
    /// by SandboxProcessTree.
    func sandboxProcesses(name: String) async throws -> Any {
        let segment = try encodedPathSegment(name)
        return try await getJSON("/api/v1/sandbox/sandboxes/\(segment)/processes")
    }

    /// GET /sandboxes/{name}/logs?lines=1: how the sandbox's latest detached
    /// run ended, from the log the daemon kept when it last stopped it; nil
    /// when no log was kept (404 not_found).
    func sandboxRunLog(name: String) async throws -> SandboxRunLog? {
        let segment = try encodedPathSegment(name)
        do {
            let data = try await request(
                "GET", "/api/v1/sandbox/sandboxes/\(segment)/logs",
                queryItems: [URLQueryItem(name: "lines", value: "1")]
            )
            return SandboxRunLog.decode(try JSONSerialization.jsonObject(with: data))
        } catch GatewayError.degraded(let status, _) where status == 404 {
            return nil
        }
    }

    /// Buffered activity after `since` (the app polls; the TUI streams).
    func sandboxActivity(since: Int) async throws -> [SandboxActivity] {
        let items = since > 0 ? [URLQueryItem(name: "since", value: String(since))] : []
        let data = try await request("GET", "/api/v1/sandbox/activity", queryItems: items)
        let json = try JSONSerialization.jsonObject(with: data)
        guard (json as? [String: Any])?["events"] is [Any] else {
            throw GatewayError.badResponse("/api/v1/sandbox/activity has no events list")
        }
        return SandboxDecoding.activity(from: json)
    }

    /// Lift an egress block for one sandbox, or with `always` for every sandbox.
    @discardableResult
    func unblockSandboxEgress(host: String, sandbox: String, always: Bool) async throws -> String {
        var body: [String: Any] = ["host": host]
        if !sandbox.isEmpty { body["sandbox"] = sandbox }
        if always { body["always"] = true }
        let json = try await post("/api/v1/sandbox/egress/unblock", body, timeout: 30)
        return ((json as? [String: Any])?["message"] as? String) ?? "\(host) unblocked"
    }

    /// Approve or reject one ask; `always` keeps the decision for future sandboxes.
    @discardableResult
    func decideSandboxApproval(id: String, approve: Bool, always: Bool) async throws -> String {
        var body: [String: Any] = ["decision": approve ? "approve" : "reject"]
        if always { body["always"] = true }
        let path = "/api/v1/sandbox/approvals/\(try encodedPathSegment(id))"
        let json = try await post(path, body, timeout: 30)
        return ((json as? [String: Any])?["message"] as? String) ?? (approve ? "Approved" : "Rejected")
    }

    func aiComponents() async throws -> [AIComponent] {
        let json = try await getJSON("/api/v1/ai-usage/components")
        let rows = (json as? [[String: Any]]) ?? ((json as? [String: Any])?["components"] as? [[String: Any]]) ?? []
        return rows.map(decodeComponent)
    }

    func aiComponentLocations(ecosystem: String, name: String) async throws -> [String] {
        let ecosystemSegment = try encodedPathSegment(ecosystem)
        let nameSegment = try encodedPathSegment(name)
        let json = try await getJSON("/api/v1/ai-usage/components/\(ecosystemSegment)/\(nameSegment)/locations")
        if let arr = json as? [String] { return arr }
        let rows = ((json as? [String: Any])?["locations"] as? [Any]) ?? (json as? [Any]) ?? []
        return rows.compactMap { ($0 as? String) ?? ($0 as? [String: Any])?["path"] as? String }
    }

    func aiComponentHistory(ecosystem: String, name: String) async throws -> [ConfidencePoint] {
        let ecosystemSegment = try encodedPathSegment(ecosystem)
        let nameSegment = try encodedPathSegment(name)
        let json = try await getJSON("/api/v1/ai-usage/components/\(ecosystemSegment)/\(nameSegment)/history")
        let rows = (json as? [[String: Any]]) ?? ((json as? [String: Any])?["history"] as? [[String: Any]]) ?? []
        return rows.compactMap { r in
            guard let ts = DCDates.parse(r["timestamp"] ?? r["captured_at"]) else { return nil }
            return ConfidencePoint(timestamp: ts, confidence: normalizeConfidence(r["confidence"]))
        }
    }

    func aiScan() async throws {
        try await post("/api/v1/ai-usage/scan", timeout: Self.scanTimeout)
    }

    func confidencePolicy(source: String = "merged") async throws -> String {
        let data = try await request(
            "GET",
            "/api/v1/ai-usage/confidence/policy",
            queryItems: [URLQueryItem(name: "source", value: source)]
        )
        return String(data: data, encoding: .utf8) ?? ""
    }

    func validateConfidencePolicy(yaml: String) async throws -> Bool {
        let result = try await post("/api/v1/ai-usage/confidence/policy/validate", ["policy": yaml])
        return ((result as? [String: Any])?["valid"] as? Bool) ?? true
    }

    private func decodeComponent(_ r: [String: Any]) -> AIComponent {
        // Gateway signal shape: name/vendor/product/category/confidence/state/
        // detector/source (see /api/v1/ai-usage); older shapes used
        // ecosystem/version/last_seen — accept both.
        AIComponent(
            ecosystem: (r["ecosystem"] as? String) ?? (r["vendor"] as? String) ?? (r["category"] as? String) ?? "unknown",
            name: (r["name"] as? String) ?? (r["product"] as? String) ?? "?",
            version: (r["version"] as? String) ?? "—",
            confidence: normalizeConfidence(r["confidence"]),
            state: (r["state"] as? String) ?? "detected",
            lastSeen: DCDates.parse(r["last_seen"] ?? r["lastSeen"] ?? r["observed_at"]),
            locations: (r["locations"] as? [String]) ?? [(r["source"] as? String)].compactMap { $0 }
        )
    }

    private func normalizeConfidence(_ raw: Any?) -> Double {
        AIConfidence.normalize(raw)
    }
}
