import XCTest
import NetworkExtension

final class ClientTests: XCTestCase {
    private func fixture(server: String = "192.0.2.10", keyBytes: Int = 32,
                         port: Int = 4433, extra: String = "", version: String = "v1",
                         fill: UInt8 = 0xff) -> Data {
        let key = Data(repeating: fill, count: keyBytes).base64EncodedString()
        return Data("""
            {"format":"waymesh-client/\(version)","server":"\(server)","port":\(port),"key":"\(key)"\(extra)}
            """.utf8)
    }

    func testProfileRoundTripAndBounds() throws {
        for port in [1024, 65535] {
            var bytes = fixture(port: port)
            bytes.append(Data(repeating: 0x20, count: Profile.maxBytes - bytes.count))
            let profile = try Profile.parse(bytes)
            XCTAssertEqual(profile.server, "192.0.2.10")
            XCTAssertEqual(profile.method, .aes256)
            XCTAssertEqual(Int(profile.port), port)
            let saved = try profile.encoded()
            XCTAssertEqual(try Profile.parse(saved).port, profile.port)
            XCTAssertFalse(saved.contains(0x5c))
            bytes.append(0x20)
            XCTAssertThrowsError(try Profile.parse(bytes))
        }
    }

    func testExplicitMethodsSurviveKeychainEncoding() throws {
        for (wire, size) in [
            ("2022-blake3-aes-128-gcm", 16),
            ("2022-blake3-aes-256-gcm", 32),
            ("2022-blake3-chacha20-poly1305", 32)
        ] {
            let field = ",\"method\":\"\(wire)\""
            let profile = try Profile.parse(fixture(keyBytes: size, extra: field, version: "v2"))
            let saved = try profile.encoded()
            let reloaded = try Profile.parse(saved)
            XCTAssertEqual(reloaded.method.rawValue, wire)
            let document = try XCTUnwrap(try JSONSerialization.jsonObject(with: saved) as? [String: Any])
            XCTAssertEqual(document["format"] as? String, "waymesh-client/v2")
            XCTAssertEqual(document["method"] as? String, wire)
            for bad in [
                fixture(keyBytes: size, extra: field),
                fixture(keyBytes: size, extra: field, version: "v3"),
                fixture(keyBytes: size, extra: field, version: "v2", fill: 0),
                fixture(keyBytes: size == 16 ? 32 : 16, extra: field, version: "v2"),
                fixture(keyBytes: size, extra: field + field, version: "v2"),
                fixture(keyBytes: size, extra: field + ",\"extra\":true", version: "v2"),
                fixture(keyBytes: size, extra: ",\"method\":\"\(wire.uppercased())\"", version: "v2")
            ] {
                XCTAssertThrowsError(try Profile.parse(bad))
            }
        }
    }

    func testRejectsMalformedAndAmbiguousCredentials() {
        for bytes in [
            Data(), Data([0xff]), Data("{}".utf8), fixture(server: "example.invalid"),
            fixture(server: "0.0.0.0"), fixture(server: "127.0.0.1"),
            fixture(server: "224.1.1.1"), fixture(server: "2001:db8::1"),
            fixture(server: "192.00.2.10"), fixture(fill: 0), fixture(keyBytes: 16),
            fixture(version: "v2"), fixture(extra: ",\"method\":null"),
            fixture(extra: ",\"method\":null", version: "v2"),
            fixture(extra: ",\"method\":\"aes-256-gcm\"", version: "v2"),
            fixture(extra: ","),
            Data(String(decoding: fixture(), as: UTF8.self).replacingOccurrences(of: "4433", with: "4433.0").utf8),
            fixture(port: 1023), fixture(port: 65536), fixture(keyBytes: 31),
            fixture(keyBytes: 33), fixture(extra: ",\"port\":4433"),
            fixture(extra: ",\"config\":{}")
        ] {
            XCTAssertThrowsError(try Profile.parse(bytes))
        }
    }

    func testNetworkPolicyUsesOnlyTheRelayException() throws {
        for server in ["192.0.2.10", "1.1.1.1"] {
            let settings = TunnelPolicy.settings(server: server)
            let v4 = try XCTUnwrap(settings.ipv4Settings)
            XCTAssertEqual(v4.includedRoutes?.first?.destinationSubnetMask, "0.0.0.0")
            XCTAssertEqual(v4.excludedRoutes?.count, 1)
            XCTAssertEqual(v4.excludedRoutes?.first?.destinationAddress, server)
            XCTAssertEqual(v4.excludedRoutes?.first?.destinationSubnetMask, "255.255.255.255")
            let v6 = try XCTUnwrap(settings.ipv6Settings)
            XCTAssertEqual(v6.includedRoutes?.first?.destinationNetworkPrefixLength.intValue, 0)
            XCTAssertTrue(v6.excludedRoutes?.isEmpty ?? true)
            XCTAssertEqual(settings.mtu?.intValue, 1280)
            let dns = try XCTUnwrap(settings.dnsSettings)
            XCTAssertEqual(dns.matchDomains, [""])
            XCTAssertEqual(dns.servers.count, 1)
            XCTAssertFalse(dns.servers.contains(server))
        }
        let configuration = TunnelPolicy.configuration(provider: "org.example.synthetic")
        XCTAssertTrue(configuration.enforceRoutes)
        XCTAssertFalse(configuration.excludeLocalNetworks)
        XCTAssertNil(configuration.providerConfiguration)
        XCTAssertNil(configuration.passwordReference)
    }

    func testRejectsIPv6AndInvalidFraming() {
        var packet = Data([0x45, 0, 0, 20] + Array(repeating: UInt8(0), count: 16))
        XCTAssertTrue(TunnelPolicy.accepts(packet, family: AF_INET))
        XCTAssertFalse(TunnelPolicy.accepts(packet, family: AF_INET6))
        packet[0] = 0x60
        XCTAssertFalse(TunnelPolicy.accepts(packet, family: AF_INET))
        packet[0] = 0x46
        XCTAssertFalse(TunnelPolicy.accepts(packet, family: AF_INET))
        packet[0] = 0x45
        packet[3] = 19
        XCTAssertFalse(TunnelPolicy.accepts(packet, family: AF_INET))
        XCTAssertFalse(TunnelPolicy.accepts(Data(), family: AF_INET))
        XCTAssertFalse(TunnelPolicy.accepts(Data(repeating: 0, count: 1281), family: AF_INET))
    }
}
