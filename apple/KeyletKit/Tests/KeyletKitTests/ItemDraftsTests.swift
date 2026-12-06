import Foundation
import Testing
@testable import KeyletKit

@Suite struct ItemDraftsTests {
    // MARK: Note

    @Test func aNoteNeedsATitleAndFitsInSixtyFourKB() {
        var d = NoteDraft()
        #expect(!d.canSave)
        d.title = "  "
        #expect(!d.canSave)
        d.title = "Wi-Fi"
        #expect(d.canSave)
        d.body = String(repeating: "a", count: maxNoteBytes)
        #expect(d.canSave)
        d.body += "a"
        #expect(!d.canSave)
        #expect(d.bodyProblem != nil)
    }

    @Test func noteLimitCountsBytesNotCharacters() {
        var d = NoteDraft(title: "t", body: String(repeating: "é", count: maxNoteBytes / 2 + 1))
        #expect(d.bodyProblem != nil)
        d.body = String(repeating: "é", count: maxNoteBytes / 2)
        #expect(d.bodyProblem == nil)
    }

    @Test func noteInputTrimsTheTitleOnly() {
        let d = NoteDraft(title: "  Safe code ", body: " 1234\n", favorite: true)
        #expect(d.input == NoteInput(title: "Safe code", body: " 1234\n", favorite: true))
    }

    // MARK: Card

    private func card(number: String) -> CardDraft {
        var d = CardDraft()
        d.title = "Visa"
        d.number = number
        return d
    }

    @Test func cardNumbersLoseSpacesAndDashes() {
        #expect(card(number: "4242 4242-4242 4242").normalizedNumber == "4242424242424242")
        #expect(card(number: "4242 4242 4242 4242").numberProblem == nil)
        #expect(card(number: "4242 4242 4242 4242").input.number == "4242424242424242")
    }

    @Test func cardNumbersMustBeEightToNineteenDigits() {
        #expect(card(number: "").numberProblem == nil)
        #expect(card(number: "1234567").numberProblem != nil)
        #expect(card(number: "12345678").numberProblem == nil)
        #expect(card(number: String(repeating: "1", count: 19)).numberProblem == nil)
        #expect(card(number: String(repeating: "1", count: 20)).numberProblem != nil)
        #expect(card(number: "4242 4242 4242 42a2").numberProblem != nil)
        #expect(!card(number: "4242 4242 4242 42a2").canSave)
    }

    @Test func aFailedLuhnCheckWarnsButNeverBlocks() {
        let bad = card(number: "4242 4242 4242 4241")
        #expect(bad.numberWarning != nil)
        #expect(bad.canSave)
        #expect(card(number: "4242 4242 4242 4242").numberWarning == nil)
        #expect(card(number: "").numberWarning == nil)
        #expect(card(number: "12").numberWarning == nil)  // blocked, so no second message
    }

    @Test func luhnKnownNumbers() {
        for good in ["4242424242424242", "378282246310005", "5555555555554444", "6011111111111117"] {
            #expect(CardNumber.luhnValid(good), "\(good)")
        }
        for bad in ["4242424242424241", "1234567812345678", "", "7"] { #expect(!CardNumber.luhnValid(bad), "\(bad)") }
    }

    @Test func numbersGroupForReading() {
        #expect(CardNumber.grouped("4242424242424242") == "4242 4242 4242 4242")
        #expect(CardNumber.grouped("378282246310005") == "3782 822463 10005")
        #expect(CardNumber.grouped("12345678") == "1234 5678")
        #expect(CardNumber.grouped("") == "")
    }

    @Test func expiryPickersStayInRange() {
        var d = card(number: "")
        d.expiryMonth = 13
        #expect(d.expiryProblem != nil && !d.canSave)
        d.expiryMonth = 12
        d.expiryYear = 2030
        #expect(d.expiryProblem == nil && d.canSave)
        d.expiryYear = 30
        #expect(d.expiryProblem != nil)
    }

    @Test func yearChoicesStartThisYearAndKeepTheCardsOwn() {
        let cal = Calendar(identifier: .gregorian)
        let now = cal.date(from: DateComponents(year: 2026, month: 12, day: 6))!
        let years = CardDraft.yearChoices(now: now, calendar: cal)
        #expect(years.first == 2026 && years.last == 2046 && years.count == 21)
        let withOld = CardDraft.yearChoices(now: now, including: 2024, calendar: cal)
        #expect(withOld.first == 2024 && withOld.count == 22)
        #expect(CardDraft.yearChoices(now: now, including: 2030, calendar: cal) == years)
    }

    @Test func aCardIsValidThroughTheEndOfItsMonth() {
        let cal = Calendar(identifier: .gregorian)
        let now = cal.date(from: DateComponents(year: 2026, month: 12, day: 6))!
        #expect(!CardDraft.isExpired(month: 12, year: 2026, now: now, calendar: cal))
        #expect(CardDraft.isExpired(month: 11, year: 2026, now: now, calendar: cal))
        #expect(CardDraft.isExpired(month: 12, year: 2025, now: now, calendar: cal))
        #expect(!CardDraft.isExpired(month: 1, year: 2027, now: now, calendar: cal))
        #expect(!CardDraft.isExpired(month: nil, year: nil, now: now, calendar: cal))
        #expect(!CardDraft.isExpired(month: nil, year: 2026, now: now, calendar: cal))
    }

    @Test func cardInputCarriesEveryField() {
        var d = card(number: "4242 4242 4242 4242")
        d.holder = "Alex Morgan"
        d.brand = "Visa"
        d.expiryMonth = 4
        d.expiryYear = 2029
        d.code = "123"
        d.notes = "n"
        d.favorite = true
        #expect(d.input == CardInput(
            title: "Visa", holder: "Alex Morgan", brand: "Visa", number: "4242424242424242", expiryMonth: 4,
            expiryYear: 2029, code: "123", notes: "n", favorite: true))
    }

    // MARK: Identity

    @Test func anIdentityNeedsATitleOrAName() {
        var d = IdentityDraft()
        #expect(!d.canSave)
        d.title = "Me"
        #expect(d.canSave)
        d.firstName = "Alex"
        d.lastName = "Morgan"
        #expect(d.suggestedTitle == "Alex Morgan")
        #expect(d.input.firstName == "Alex" && d.input.title == "Me")
        d.title = "  "
        #expect(d.canSave && d.input.title == "Alex Morgan")
        d.firstName = ""
        d.lastName = ""
        #expect(!d.canSave)
    }

    // MARK: SSH key

    @Test func generatingNeedsOnlyATitleAndTheCommentFollowsIt() {
        var d = SshKeyDraft()
        #expect(!d.canSave)
        d.title = " deploy "
        #expect(d.canSave)
        #expect(d.effectiveComment == "deploy")
        d.comment = "alex@laptop"
        d.commentEdited = true
        #expect(d.effectiveComment == "alex@laptop")
    }

    @Test func importingNeedsAnOpenSSHKey() {
        var d = SshKeyDraft()
        d.source = .import
        d.title = "Old key"
        #expect(!d.canSave)
        d.privateKey = "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"
        #expect(d.privateKeyProblem != nil && !d.canSave)
        d.privateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"
        #expect(d.privateKeyProblem == nil && d.canSave)
        d.privateKey = String(repeating: "a", count: SshKeyDraft.maxFileBytes + 1)
        #expect(d.privateKeyProblem != nil)
    }
}
