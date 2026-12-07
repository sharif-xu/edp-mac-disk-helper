import Foundation
import LocalAuthentication
import Security

struct PasswordStoreError: Error, LocalizedError {
    let status: OSStatus
    var errorDescription: String? {
        "钥匙串操作未完成（\(status)），可以继续手动输入密码。"
    }
}
struct PasswordStore {
    let service: String
    init(service: String = "local.edp.ntfs.reader.passwords") { self.service = service }
    static func account(device: String, kind: Int) -> String { "partition:\(device):\(kind)" }
    func query(_ account: String) -> [String: Any] {
        [kSecClass as String:kSecClassGenericPassword,
         kSecAttrService as String:service,kSecAttrAccount as String:account,
         kSecAttrSynchronizable as String:false]
    }
    func load(_ account: String, interactive: Bool = false) throws -> String? {
        var request = query(account)
        if !interactive {
            let ctx = LAContext()
            ctx.interactionNotAllowed = true
            request[kSecUseAuthenticationContext as String] = ctx
        }
        request[kSecReturnData as String] = true; request[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data,
              let value = String(data:data,encoding:.utf8) else { throw PasswordStoreError(status:status) }
        return value
    }
    func save(_ value: String, account: String) throws {
        guard !value.isEmpty else { try remove(account); return }
        let attributes: [String:Any] = [kSecValueData as String:Data(value.utf8)]
        let update = SecItemUpdate(query(account) as CFDictionary, attributes as CFDictionary)
        if update == errSecSuccess { return }
        guard update == errSecItemNotFound else { throw PasswordStoreError(status:update) }
        var request = query(account);request[kSecValueData as String] = Data(value.utf8)
        request[kSecAttrLabel as String] = account == "default" ? "EDP 助手默认密码" : "EDP U 盘分区密码"
        let status = SecItemAdd(request as CFDictionary,nil)
        guard status == errSecSuccess else { throw PasswordStoreError(status:status) }
    }
    func remove(_ account: String) throws {
        let status = SecItemDelete(query(account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw PasswordStoreError(status:status) }
    }
}
