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

import Foundation

struct VisualMonitoringRule: Codable, Equatable, Identifiable, Sendable {
    var id = UUID()
    var prompt: String
    var isActive = true

    var trimmed: Self {
        var rule = self
        rule.prompt = prompt.trimmingCharacters(in: .whitespacesAndNewlines)
        return rule
    }
}

struct VisualMonitoringPreference: Codable {
    private static let key = "automaticVisualMonitoring"
    private static let examplePrompt = """
        A checkout form or confirmation dialog shows an enabled Pay now or Confirm payment button that submits a payment. Exclude controls that only advance checkout, disabled controls, carts, guides and illustrations.
        """
    private enum CodingKeys: String, CodingKey {
        // The earlier setup saved rules but did not grant process-based capture.
        case enabled = "skydiveProcessMonitoringEnabled"
        case prompts, rules, holdDesktopOnMatch
    }

    var enabled: Bool
    let rules: [VisualMonitoringRule]
    let holdDesktopOnMatch: Bool

    init(enabled: Bool = false, rules: [VisualMonitoringRule], holdDesktopOnMatch: Bool = false) {
        self.enabled = enabled && rules.contains(where: \.isActive)
        self.rules = rules
        self.holdDesktopOnMatch = holdDesktopOnMatch
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let rules: [VisualMonitoringRule]
        if let configured = try container.decodeIfPresent([VisualMonitoringRule].self, forKey: .rules) {
            rules = configured
        } else {
            rules = try container.decode([String].self, forKey: .prompts).map { VisualMonitoringRule(prompt: $0) }
        }
        self.init(
            enabled: try container.decodeIfPresent(Bool.self, forKey: .enabled) ?? false,
            rules: rules,
            holdDesktopOnMatch: try container.decodeIfPresent(Bool.self, forKey: .holdDesktopOnMatch) ?? false
        )
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(enabled, forKey: .enabled)
        try container.encode(rules, forKey: .rules)
        try container.encode(holdDesktopOnMatch, forKey: .holdDesktopOnMatch)
        // Older builds read prompts directly. Keep inactive conditions out of that view too.
        try container.encode(activeRules.map(\.prompt), forKey: .prompts)
    }

    var activeRules: [VisualJevRule] { Self.activeRules(from: rules) }

    static func activeRules(from rules: [VisualMonitoringRule]) -> [VisualJevRule] {
        rules.enumerated().compactMap { index, rule in
            guard rule.isActive else { return nil }
            return VisualJevRule(id: "rule_\(index + 1)", prompt: rule.prompt)
        }
    }

    static func validRules(_ rules: [VisualMonitoringRule]) -> Bool {
        rules.count <= VisualJevClient.maximumRules && Set(rules.map(\.id)).count == rules.count && rules.allSatisfy {
            !$0.trimmed.prompt.isEmpty && $0.prompt.utf8.count <= VisualJevClient.maximumPromptBytes
        }
    }

    static func load(from defaults: UserDefaults = .standard) -> Self {
        guard let data = defaults.data(forKey: key), data.count <= 128 * 1024,
              let preference = try? JSONDecoder().decode(Self.self, from: data), validRules(preference.rules)
        else { return Self(rules: [VisualMonitoringRule(prompt: examplePrompt)]) }
        return preference
    }

    func save(to defaults: UserDefaults = .standard) {
        guard let data = try? JSONEncoder().encode(self) else { return }
        defaults.set(data, forKey: Self.key)
    }
}
