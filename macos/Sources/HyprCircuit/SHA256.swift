import CryptoKit
import Foundation

enum SHA256 {
    static func hash(_ value: String) -> String {
        let digest = CryptoKit.SHA256.hash(data: Data(value.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}
