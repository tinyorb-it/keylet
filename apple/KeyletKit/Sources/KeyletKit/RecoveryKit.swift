import Foundation

/// Pure helpers for Recovery Kit text: grouping, Crockford clean-up, live feedback and the
/// "type one group" confirmation. No secrets are stored here.
public enum RecoveryKit {
    /// Symbols in a kit (128-bit key plus checksum, Crockford Base32).
    public static let symbolCount = 29
    public static let groupSize = 4
    public static let example = "7KQ2-9WXM-…"

    /// Upper-cases, drops spaces and hyphens, and applies Crockford's look-alike rules (O→0, I/L→1).
    public static func normalized(_ text: String) -> String {
        var out = ""
        for ch in text.uppercased() {
            switch ch {
            case " ", "\t", "\n", "\r", "-", "–", "—", "\u{00A0}": continue
            case "O": out.append("0")
            case "I", "L": out.append("1")
            default: out.append(ch)
            }
        }
        return out
    }

    /// The kit split into groups of four (the last group has one symbol).
    public static func groups(_ text: String) -> [String] {
        let symbols = Array(normalized(text))
        return stride(from: 0, to: symbols.count, by: groupSize).map {
            String(symbols[$0..<min($0 + groupSize, symbols.count)])
        }
    }

    /// Hyphen-separated groups, for showing a kit or formatting a field as the user types.
    public static func formatted(_ text: String) -> String {
        groups(text).joined(separator: "-")
    }

    /// Indexes of groups with four symbols; the confirmation never asks for the short last group.
    public static func confirmableGroupIndexes(_ kit: String) -> [Int] {
        groups(kit).enumerated().filter { $0.element.count == groupSize }.map(\.offset)
    }

    public static func randomConfirmIndex(
        for kit: String, using generator: inout some RandomNumberGenerator
    ) -> Int {
        confirmableGroupIndexes(kit).randomElement(using: &generator) ?? 0
    }

    public static func randomConfirmIndex(for kit: String) -> Int {
        var g = SystemRandomNumberGenerator()
        return randomConfirmIndex(for: kit, using: &g)
    }

    /// True when `entry` is group `index` of `kit`, ignoring case, spaces, hyphens and look-alikes.
    public static func confirms(entry: String, group index: Int, of kit: String) -> Bool {
        let all = groups(kit)
        guard all.indices.contains(index) else { return false }
        let typed = normalized(entry)
        return !typed.isEmpty && typed == all[index]
    }

    /// What to tell someone typing a kit.
    public enum Feedback: Equatable, Sendable {
        /// Not enough yet; a quiet hint.
        case hint(String)
        /// Something is wrong.
        case problem(String)
        /// Looks right.
        case valid
    }

    public static func feedback(for check: RecoveryKitCheck) -> Feedback {
        switch check {
        case .valid: .valid
        case .incomplete: .hint("\(symbolCount) characters, like \(example)")
        case .badCharacter(let position): .problem("Character \(position + 1) doesn't look right")
        case .badChecksum: .problem("One of the characters is wrong")
        case .tooLong: .problem("That's more than \(symbolCount) characters")
        }
    }
}
