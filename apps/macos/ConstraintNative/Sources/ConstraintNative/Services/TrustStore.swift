import Foundation
import CryptoKit
import Security

protocol LocalTrustStore {
  func status() -> TrustStatus
}

struct KeychainTrustStore: LocalTrustStore {
  let service = "app.constraintnative.agentos.governance"
  let account = "local-signing-key"

  func status() -> TrustStatus {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
      kSecReturnData as String: true
    ]
    var result: CFTypeRef?
    let code = SecItemCopyMatching(query as CFDictionary, &result)
    let fingerprint = (result as? Data).map { SHA256Short.fingerprint($0) }
    return TrustStatus(
      backend: "keychain",
      service: service,
      account: account,
      initialized: code == errSecSuccess,
      fingerprint: fingerprint
    )
  }
}

struct InMemoryTrustStore: LocalTrustStore {
  var key: Data?

  func status() -> TrustStatus {
    TrustStatus(
      backend: "memory",
      service: "test",
      account: "test",
      initialized: key != nil,
      fingerprint: key.map { SHA256Short.fingerprint($0) }
    )
  }
}

enum SHA256Short {
  static func fingerprint(_ data: Data) -> String {
    SHA256.hash(data: data).prefix(8).map { String(format: "%02x", $0) }.joined()
  }
}
