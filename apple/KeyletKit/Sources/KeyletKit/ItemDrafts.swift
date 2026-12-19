import Foundation
@_exported import KeyletCore

// What an editor holds while the person types, and the checks that decide whether Save is on. The core checks
// everything again (and has the last word); these checks exist so a form can say what is wrong before the round trip.

/// Longest note body the core accepts (64 KiB of UTF-8).
public let maxNoteBytes = 64 * 1024

private func trimmed(_ s: String) -> String { s.trimmingCharacters(in: .whitespacesAndNewlines) }

// MARK: - Secure note

public struct NoteDraft: Equatable, Sendable {
    public var title = ""
    public var body = ""
    public var favorite = false

    public init(title: String = "", body: String = "", favorite: Bool = false) {
        self.title = title
        self.body = body
        self.favorite = favorite
    }

    public init(_ r: NoteRecord) { self.init(title: r.title, body: r.body, favorite: r.favorite) }

    public var bodyProblem: String? {
        body.utf8.count > maxNoteBytes ? "A note can hold up to 64 KB of text." : nil
    }

    public var canSave: Bool { !trimmed(title).isEmpty && bodyProblem == nil }

    public var input: NoteInput { NoteInput(title: trimmed(title), body: body, favorite: favorite) }
}

// MARK: - Card

/// How the editor treats a card number: spaces and dashes are removed, the rest must be 8 to 19 digits.
public enum CardNumber {
    /// Spaces, dashes and no-break spaces removed (the core does the same).
    public static func normalized(_ typed: String) -> String {
        typed.filter { $0 != " " && $0 != "-" && $0 != "\u{00A0}" }
    }

    public static func isDigits(_ s: String) -> Bool { !s.isEmpty && s.utf8.allSatisfy { $0 >= 0x30 && $0 <= 0x39 } }

    /// Luhn check of a digit string. A warning for the form, never a block.
    public static func luhnValid(_ digits: String) -> Bool {
        guard digits.count >= 2, isDigits(digits) else { return false }
        var sum = 0
        for (i, c) in digits.reversed().enumerated() {
            var d = Int(c.asciiValue! - 0x30)
            if i % 2 == 1 {
                d *= 2
                if d > 9 { d -= 9 }
            }
            sum += d
        }
        return sum % 10 == 0
    }

    /// The number grouped for reading: 4242 4242 4242 4242 (Amex-style 15-digit numbers 4-6-5).
    public static func grouped(_ digits: String) -> String {
        guard isDigits(digits) else { return digits }
        if digits.count == 15 {
            let a = digits.prefix(4), b = digits.dropFirst(4).prefix(6), c = digits.dropFirst(10)
            return "\(a) \(b) \(c)"
        }
        var out = ""
        for (i, c) in digits.enumerated() {
            if i > 0, i % 4 == 0 { out.append(" ") }
            out.append(c)
        }
        return out
    }
}

public struct CardDraft: Equatable, Sendable {
    public var title = ""
    public var holder = ""
    /// Empty means "work it out from the number".
    public var brand = ""
    /// As typed; may hold spaces and dashes.
    public var number = ""
    public var expiryMonth: Int?
    public var expiryYear: Int?
    public var code = ""
    public var notes = ""
    public var favorite = false

    public init() {}

    public init(_ r: CardRecord) {
        title = r.title
        holder = r.holder
        brand = r.brand
        number = r.number
        expiryMonth = r.expiryMonth.map(Int.init)
        expiryYear = r.expiryYear.map(Int.init)
        code = r.code
        notes = r.notes
        favorite = r.favorite
    }

    /// The brand names the apps offer (Bitwarden's strings, so an export reads the same there).
    public static let brands = ["Visa", "Mastercard", "American Express", "Discover", "Diners Club", "JCB", "Maestro", "UnionPay", "RuPay", "Other"]

    public var normalizedNumber: String { CardNumber.normalized(number) }

    /// Blocking: a number that is not 8 to 19 digits. An empty number is allowed (a card without one is still a note).
    public var numberProblem: String? {
        let n = normalizedNumber
        if n.isEmpty { return nil }
        guard CardNumber.isDigits(n) else { return "A card number only has digits. Spaces and dashes are fine." }
        guard (8...19).contains(n.count) else { return "A card number has 8 to 19 digits." }
        return nil
    }

    /// Not blocking: the number is the right length but fails the check digit.
    public var numberWarning: String? {
        let n = normalizedNumber
        guard numberProblem == nil, !n.isEmpty, !CardNumber.luhnValid(n) else { return nil }
        return "This number doesn't pass the card check. Keylet will still save it."
    }

    public var expiryProblem: String? {
        if let m = expiryMonth, !(1...12).contains(m) { return "Pick a month from 1 to 12." }
        if let y = expiryYear, !(1000...9999).contains(y) { return "Pick a four-digit year." }
        return nil
    }

    public var canSave: Bool { !trimmed(title).isEmpty && numberProblem == nil && expiryProblem == nil }

    /// Years the expiry picker offers: this year and 20 more, plus the card's own year when it is outside that.
    public static func yearChoices(now: Date = .now, including year: Int? = nil, calendar: Calendar = .current) -> [Int] {
        let current = calendar.component(.year, from: now)
        var years = Array(current...(current + 20))
        if let year, !years.contains(year) { years.append(year); years.sort() }
        return years
    }

    /// True when the card's expiry month is over (a card is valid through the end of its month).
    public static func isExpired(month: Int?, year: Int?, now: Date = .now, calendar: Calendar = .current) -> Bool {
        guard let year else { return false }
        let parts = calendar.dateComponents([.year, .month], from: now)
        guard let cy = parts.year, let cm = parts.month else { return false }
        if year != cy { return year < cy }
        guard let month else { return false }
        return month < cm
    }

    public var input: CardInput {
        CardInput(
            title: trimmed(title), holder: holder, brand: brand, number: normalizedNumber,
            expiryMonth: expiryMonth.map { UInt8(clamping: $0) }, expiryYear: expiryYear.map { UInt16(clamping: $0) },
            code: code, notes: notes, favorite: favorite)
    }
}

// MARK: - Identity

public struct IdentityDraft: Equatable, Sendable {
    public var title = ""
    public var nameTitle = ""
    public var firstName = ""
    public var middleName = ""
    public var lastName = ""
    public var address1 = ""
    public var address2 = ""
    public var address3 = ""
    public var city = ""
    public var region = ""
    public var postalCode = ""
    public var country = ""
    public var email = ""
    public var phone = ""
    public var company = ""
    public var username = ""
    public var nationalID = ""
    public var passport = ""
    public var license = ""
    public var notes = ""
    public var favorite = false

    public init() {}

    public init(_ r: IdentityRecord) {
        title = r.title; nameTitle = r.nameTitle; firstName = r.firstName; middleName = r.middleName
        lastName = r.lastName; address1 = r.address1; address2 = r.address2; address3 = r.address3
        city = r.city; region = r.region; postalCode = r.postalCode; country = r.country
        email = r.email; phone = r.phone; company = r.company; username = r.username
        nationalID = r.nationalId; passport = r.passport; license = r.license
        notes = r.notes; favorite = r.favorite
    }

    /// Honorifics the picker offers; the field is free text, so another one can be typed.
    public static let honorifics = ["Mr", "Mrs", "Ms", "Mx", "Dr"]

    /// "Alex Morgan": what to suggest for the title while it is empty.
    public var suggestedTitle: String {
        [firstName, lastName].map(trimmed).filter { !$0.isEmpty }.joined(separator: " ")
    }

    /// The title to save: the typed one, else the name ("Alex Morgan").
    public var effectiveTitle: String { trimmed(title).isEmpty ? suggestedTitle : trimmed(title) }

    /// Blocking only when there is neither a title nor a name to use as one; the email is not validated (it is only copied).
    public var canSave: Bool { !effectiveTitle.isEmpty }

    public var input: IdentityInput {
        IdentityInput(
            title: effectiveTitle, nameTitle: nameTitle, firstName: firstName, middleName: middleName,
            lastName: lastName, address1: address1, address2: address2, address3: address3, city: city,
            region: region, postalCode: postalCode, country: country, email: email, phone: phone,
            company: company, username: username, nationalId: nationalID, passport: passport, license: license,
            notes: notes, favorite: favorite)
    }
}

// MARK: - SSH key

/// A new SSH key: generated here, or imported from a pasted or opened OpenSSH private key.
public struct SshKeyDraft: Equatable, Sendable {
    public enum Source: Equatable, Sendable { case generate, `import` }

    public var source = Source.generate
    public var title = ""
    /// What `authorized_keys` shows after the key. Follows the title until it is edited (the comment is published
    /// wherever the public key goes, so the form shows it and lets the person change it).
    public var comment = ""
    public var commentEdited = false
    public var privateKey = ""
    public var passphrase = ""

    public init() {}

    /// The comment to use: the typed one, else the title.
    public var effectiveComment: String { commentEdited ? comment : trimmed(title) }

    /// Largest key file Keylet reads (an RSA-16384 key is about 13 KB).
    public static let maxFileBytes = 32 * 1024

    public var privateKeyProblem: String? {
        guard source == .import else { return nil }
        let k = trimmed(privateKey)
        if k.isEmpty { return nil }
        if k.utf8.count > Self.maxFileBytes { return "That is too big to be an SSH key." }
        if !k.contains("BEGIN OPENSSH PRIVATE KEY") {
            return "Keylet reads keys in the OpenSSH format, which start with “-----BEGIN OPENSSH PRIVATE KEY-----”."
        }
        return nil
    }

    public var canSave: Bool {
        guard !trimmed(title).isEmpty else { return false }
        switch source {
        case .generate: return true
        case .import: return !trimmed(privateKey).isEmpty && privateKeyProblem == nil
        }
    }
}

/// The part of an SSH key an editor can change after it exists (the key itself never changes).
public struct SshKeyEdit: Equatable, Sendable {
    public var title = ""
    public var notes = ""
    public var favorite = false
    public var comment = ""

    public init() {}
    public init(_ r: SshKeyRecord) { title = r.title; notes = r.notes; favorite = r.favorite; comment = r.comment }

    public var canSave: Bool { !trimmed(title).isEmpty }
}
