import Foundation
import Testing
import KeyletKit
@testable import KeyletUI

@MainActor
@Suite struct GeneratorTests {
    private func opts(lower: Bool = true, upper: Bool = true, digits: Bool = true, symbols: Bool = true) -> PasswordOptions {
        PasswordOptions(length: 20, lowercase: lower, uppercase: upper, digits: digits, symbols: symbols, avoidAmbiguous: false)
    }

    // MARK: PasswordResizer

    @Test func growingKeepsTheOldCharactersAndAppendsFreshOnes() throws {
        let out = PasswordResizer.resize("aB3!aB3!", to: 12, options: opts()) { n in Array(repeating: "z", count: n) }
        #expect(out == "aB3!aB3!zzzz")
    }

    @Test func shrinkingCutsTheEnd() {
        let out = PasswordResizer.resize("aB3!aB3!xyz", to: 8, options: opts()) { _ in Array("aB3!aB3!") }
        #expect(out == "aB3!aB3!")
    }

    @Test func sameLengthChangesNothing() {
        let text = "aB3!aB3!"
        #expect(PasswordResizer.resize(text, to: 8, options: opts()) { _ in Array("QQQQQQQQ") } == text)
    }

    @Test func shrinkingThatDropsAClassPutsOneBackWithoutChangingTheLength() {
        // Cutting to 8 removes the only digit and the only symbol.
        let out = PasswordResizer.resize("aBcDeFgH1!", to: 8, options: opts()) { n in
            Array("1!kLmNoP1!kLmNoP".prefix(max(n, 8)))
        }
        #expect(out.count == 8)
        #expect(out.contains { $0.isNumber })
        #expect(out.contains { !$0.isLetter && !$0.isNumber })
        #expect(out.contains { $0.isLowercase } && out.contains { $0.isUppercase })
    }

    @Test func aClassThatIsOffIsNotForcedBack() {
        let out = PasswordResizer.resize("abcdefgh12", to: 8, options: opts(upper: false, digits: false, symbols: false)) { _ in Array("zzzzzzzz") }
        #expect(out == "abcdefgh")
    }

    // MARK: GeneratorModel

    @Test func theSliderHeldAtTheMaximumDoesNotChangeThePassword() {
        let gen = GeneratorModel()
        gen.length = 64
        let first = gen.output?.text
        #expect(first?.count == 64)
        for _ in 0..<50 { gen.length = 64 }  // dragging past the end writes the same value again and again
        #expect(gen.output?.text == first)
    }

    @Test func aFractionOfACharacterDoesNotChangeIt() {
        let gen = GeneratorModel()
        let first = gen.output?.text
        gen.length = 20.4
        gen.length = 20.9
        #expect(gen.output?.text == first)
    }

    @Test func lengthGrowsAndShrinksTheCurrentPassword() throws {
        let gen = GeneratorModel()
        let start = try #require(gen.output?.text)
        #expect(start.count == 20)
        gen.length = 64
        let grown = try #require(gen.output?.text)
        #expect(grown.count == 64 && grown.hasPrefix(start))
        gen.length = 30
        let shrunk = try #require(gen.output?.text)
        #expect(shrunk.count == 30 && grown.hasPrefix(shrunk))
        gen.length = 31
        #expect(gen.output?.text.hasPrefix(shrunk) == true)
        #expect(gen.output?.entropyBits ?? 0 > 0)
    }

    @Test func regenerateStillMakesANewOne() throws {
        let gen = GeneratorModel()
        let before = try #require(gen.output?.text)
        gen.regenerate()
        #expect(gen.output?.text != before)
        #expect(gen.output?.text.count == 20)
    }

    @Test func changingACharacterSetStillMakesANewOne() throws {
        let gen = GeneratorModel()
        gen.symbols = false
        let first = try #require(gen.output?.text)
        #expect(!first.contains { !$0.isLetter && !$0.isNumber })
        gen.symbols = false  // same value: no change
        #expect(gen.output?.text == first)
    }

    @Test func growthKeepsTheChosenSets() throws {
        let gen = GeneratorModel()
        gen.symbols = false
        gen.digits = false
        gen.length = 64
        let text = try #require(gen.output?.text)
        #expect(text.count == 64)
        #expect(text.allSatisfy { $0.isLetter })
    }

    // MARK: Chips and PIN (#25)

    @Test func chipsMirrorTheCharacterSets() {
        let gen = GeneratorModel()
        for set in GeneratorModel.CharSet.allCases { #expect(gen.isOn(set)) }
        #expect(gen.toggle(.symbols))
        #expect(!gen.isOn(.symbols) && gen.symbols == false)
        #expect(gen.enabledSetCount == 3)
        #expect(gen.output?.text.contains { !$0.isLetter && !$0.isNumber } == false)
    }

    @Test func theLastSetThatIsOnStaysOn() throws {
        let gen = GeneratorModel()
        gen.toggle(.upper); gen.toggle(.digits); gen.toggle(.symbols)
        #expect(gen.isOn(.lower) && gen.enabledSetCount == 1)
        #expect(!gen.canToggle(.lower))
        let before = try #require(gen.output?.text)
        #expect(!gen.toggle(.lower))  // refused: nothing changes, no new password
        #expect(gen.isOn(.lower) && gen.output?.text == before)
        #expect(gen.canToggle(.upper))
        #expect(gen.toggle(.upper))
        #expect(gen.output?.text != before)
    }

    @Test func aPinIsDigitsAndTheLengthResizesIt() throws {
        let gen = GeneratorModel()
        gen.mode = .pin
        let pin = try #require(gen.output?.text)
        #expect(pin.count == 6 && pin.allSatisfy { $0.isASCII && $0.isNumber })
        gen.pinLength = 9
        let longer = try #require(gen.output?.text)
        #expect(longer.count == 9 && longer.hasPrefix(pin))
        gen.pinLength = 4
        #expect(gen.output?.text == String(longer.prefix(4)))
        let bits = try #require(gen.output?.entropyBits)
        #expect(abs(bits - 4 * log2(10.0)) < 0.001)
    }

    @Test func switchingTypeMakesAFreshValueOfThatType() throws {
        let gen = GeneratorModel()
        gen.mode = .passphrase
        #expect(gen.output?.text.contains("-") == true)
        gen.mode = .password
        #expect(gen.output?.text.count == 20)
    }
}
