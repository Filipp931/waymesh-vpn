import Foundation
import Network

enum ClientError: Error {
    case invalidProfile, keychain, configuration, relay, bridge, cancelled
}

struct Profile {
    static let maxBytes = 4096

    enum Method: String, Codable {
        case aes256 = "2022-blake3-aes-256-gcm"
        case aes128 = "2022-blake3-aes-128-gcm"
        case chacha20 = "2022-blake3-chacha20-poly1305"

        var keyBytes: Int { self == .aes128 ? 16 : 32 }
        var label: String {
            switch self {
            case .aes256: return "AES-256-GCM"
            case .aes128: return "AES-128-GCM"
            case .chacha20: return "ChaCha20-Poly1305"
            }
        }
    }

    private struct Document: Codable {
        let format: String
        let server: String
        let port: UInt16
        let method: Method?
        let key: String
    }

    private let document: Document
    let method: Method
    var server: String { document.server }
    var port: UInt16 { document.port }

    func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .withoutEscapingSlashes
        return try encoder.encode(document)
    }

    static func parse(_ bytes: Data) throws -> Profile {
        guard (1...maxBytes).contains(bytes.count),
              let text = String(data: bytes, encoding: .utf8),
              let value = try? JSONDecoder().decode(Document.self, from: bytes) else {
            throw ClientError.invalidProfile
        }
        // All required fields are flat and no valid string contains a colon.
        // Count separators to catch extra and duplicate fields ignored by Codable.
        let method: Method
        switch (value.format, value.method, bytes.filter({ $0 == 0x3a }).count) {
        case ("waymesh-client/v1", nil, 4): method = .aes256
        case ("waymesh-client/v2", let explicit?, 5): method = explicit
        default: throw ClientError.invalidProfile
        }
        // JSONDecoder can coerce integral floating-point values to UInt16.
        let compact = text.filter { !$0.isWhitespace }
        guard compact.hasPrefix("{"), !compact.hasSuffix(",}"),
              compact.contains(":\(value.port),") || compact.hasSuffix(":\(value.port)}"),
              let address = IPv4Address(value.server),
              address.rawValue.map({ String($0) }).joined(separator: ".") == value.server,
              let first = address.rawValue.first, first > 0, first < 224, first != 127,
              value.port >= 1024,
              let secret = Data(base64Encoded: value.key), secret.count == method.keyBytes,
              secret.contains(where: { $0 != 0 }),
              secret.base64EncodedString() == value.key else {
            throw ClientError.invalidProfile
        }
        return Profile(document: value, method: method)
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
