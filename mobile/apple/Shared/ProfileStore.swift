import Foundation
import Security

enum ProfileStore {
    private static func query() throws -> [String: Any] {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "WaymeshKeychainGroup") as? String,
              !group.isEmpty else { throw ClientError.keychain }
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrAccessGroup as String: group,
            // Keep the original Keychain slot for both profile versions.
            kSecAttrService as String: "waymesh-client/v1",
            kSecAttrAccount as String: "active"
        ]
    }

    static func load() throws -> Profile? {
        var request = try query()
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let bytes = item as? Data else { throw ClientError.keychain }
        return try Profile.parse(bytes)
    }

    static func save(_ profile: Profile) throws {
        let request = try query()
        let attributes: [String: Any] = [
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: try profile.encoded()
        ]
        let result = SecItemUpdate(request as CFDictionary, attributes as CFDictionary)
        if result == errSecItemNotFound {
            let item = request.merging(attributes) { _, value in value }
            guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else {
                throw ClientError.keychain
            }
        } else if result != errSecSuccess {
            throw ClientError.keychain
        }
    }

    static func remove() throws {
        let status = SecItemDelete(try query() as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw ClientError.keychain
        }
    }
}
