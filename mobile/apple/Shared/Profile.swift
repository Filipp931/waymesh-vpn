import Foundation
import Network

enum ClientError: Error {
    case invalidProfile, keychain, configuration, relay, bridge, cancelled
}

struct Profile: Codable {
    static let maxBytes = 4096
    let format: String
    let server: String
    let port: UInt16
    private let key: String

    func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .withoutEscapingSlashes
        return try encoder.encode(self)
    }

    static func parse(_ bytes: Data) throws -> Profile {
        // V1 is flat. No valid field name or value contains a colon. Reject
        // duplicate or extra properties even if JSONDecoder would ignore them.
        guard (1...maxBytes).contains(bytes.count),
              String(data: bytes, encoding: .utf8) != nil,
              bytes.filter({ $0 == 0x3a }).count == 4,
              let value = try? JSONDecoder().decode(Profile.self, from: bytes),
              value.format == "waymesh-client/v1",
              let address = IPv4Address(value.server),
              address.rawValue.map({ String($0) }).joined(separator: ".") == value.server,
              let first = address.rawValue.first, first > 0, first < 224, first != 127,
              value.port >= 1024,
              let secret = Data(base64Encoded: value.key), secret.count == 32,
              secret.base64EncodedString() == value.key else {
            throw ClientError.invalidProfile
        }
        return value
    }

    static func read(_ url: URL) throws -> Profile {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        guard url.pathExtension.lowercased() == "waymesh",
              try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true else {
            throw ClientError.invalidProfile
        }
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        var bytes = Data()
        while let chunk = try file.read(upToCount: maxBytes + 1 - bytes.count), !chunk.isEmpty {
            bytes.append(chunk)
            guard bytes.count <= maxBytes else { throw ClientError.invalidProfile }
        }
        return try parse(bytes)
    }
}
