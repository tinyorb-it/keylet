import Foundation
import Testing
@testable import KeyletKit

@Suite struct NewTypesNoticeTests {
    private func device(_ n: UInt8, name: String?, platform: String? = nil, this: Bool = false,
                        status: DeviceStatus = .active) -> DeviceSummary {
        DeviceSummary(id: Data(repeating: n, count: 16), isThisDevice: this, status: status, name: name, platform: platform)
    }

    @Test func noOtherDeviceMeansNoNotice() {
        #expect(NewTypesNotice.make(devices: []) == nil)
        #expect(NewTypesNotice.make(devices: [device(1, name: "Mac", this: true)]) == nil)
        #expect(NewTypesNotice.make(devices: [device(1, name: "Mac", this: true), device(2, name: "Old", status: .removed),
                                              device(3, name: "Lost", status: .lost)]) == nil)
    }

    @Test func otherActiveDevicesAreNamed() {
        let n = NewTypesNotice.make(devices: [
            device(1, name: "Mac", this: true), device(2, name: "Alex's iPhone"), device(3, name: "Studio Mac"),
            device(4, name: "Retired", status: .removed),
        ])
        #expect(n?.deviceNames == ["Alex's iPhone", "Studio Mac"])
        #expect(n?.message.hasPrefix("Alex's iPhone and Studio Mac may not have updated Keylet.") == true)
        #expect(n?.message.contains("Devices that haven't updated Keylet won't show") == true)
    }

    @Test func unnamedDevicesFallBackToTheirPlatform() {
        let n = NewTypesNotice.make(devices: [device(2, name: nil, platform: "Android"), device(3, name: " ", platform: nil)])
        #expect(n?.deviceNames == ["A Android device", "Another device"])
    }

    @Test func listsReadNaturally() {
        #expect(NewTypesNotice.joined(["A"]) == "A")
        #expect(NewTypesNotice.joined(["A", "B"]) == "A and B")
        #expect(NewTypesNotice.joined(["A", "B", "C"]) == "A, B and C")
    }
}
