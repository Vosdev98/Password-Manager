// VaultCrypto.swift — iOS crypto, byte-for-byte compatible with the desktop
// (node:crypto) and Chrome (WebCrypto) implementations.
//
//   KDF:    PBKDF2-HMAC-SHA256 via CommonCrypto
//   Cipher: AES-256-GCM via CryptoKit (12-byte nonce, 16-byte tag, tag stored
//           separately — matches how Node/WebCrypto store {iv, ct, tag})
//   Base64: Foundation standard base64 (matches Node Buffer / btoa)
//
// AAD strings are UTF-8 encoded identically on every platform, so a vault made
// on Windows or in Chrome unlocks here unchanged.

import Foundation
import CommonCrypto   // available as a module on iOS 13+ (no bridging header needed)
import CryptoKit

enum VaultCrypto {
    static let wrapAAD = "pm:wrapped-dek:v1"

    // MARK: PBKDF2-HMAC-SHA256
    static func deriveMasterKey(password: String, salt: Data, iterations: Int, keyLen: Int = 32) -> Data {
        var derived = Data(count: keyLen)
        let pw = Array(password.utf8)
        let saltBytes = [UInt8](salt)
        let status = derived.withUnsafeMutableBytes { (out: UnsafeMutableRawBufferPointer) -> Int32 in
            CCKeyDerivationPBKDF(
                CCPBKDFAlgorithm(kCCPBKDF2),
                pw.map { Int8(bitPattern: $0) }, pw.count,
                saltBytes, saltBytes.count,
                CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                UInt32(iterations),
                out.baseAddress!.assumingMemoryBound(to: UInt8.self), keyLen
            )
        }
        precondition(status == kCCSuccess, "PBKDF2 failed")
        return derived
    }

    // MARK: AES-256-GCM
    struct Enc: Codable { var iv: String; var ct: String; var tag: String } // base64 fields

    static func encrypt(key: Data, plaintext: Data, aad: String) throws -> Enc {
        let sealed = try AES.GCM.seal(
            plaintext,
            using: SymmetricKey(data: key),
            nonce: AES.GCM.Nonce(),               // fresh random 96-bit nonce every call
            authenticating: Data(aad.utf8)
        )
        return Enc(
            iv: Data(sealed.nonce).base64EncodedString(),
            ct: sealed.ciphertext.base64EncodedString(),
            tag: sealed.tag.base64EncodedString()
        )
    }

    static func decrypt(key: Data, enc: Enc, aad: String) throws -> Data {
        guard let iv = Data(base64Encoded: enc.iv),
              let ct = Data(base64Encoded: enc.ct),
              let tag = Data(base64Encoded: enc.tag) else {
            throw VaultError.corrupt
        }
        let box = try AES.GCM.SealedBox(nonce: try AES.GCM.Nonce(data: iv), ciphertext: ct, tag: tag)
        return try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: Data(aad.utf8))
    }

    static func randomBytes(_ n: Int) -> Data {
        var d = Data(count: n)
        _ = d.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, n, $0.baseAddress!) }
        return d
    }
}

enum VaultError: Error, LocalizedError {
    case invalidMasterPassword
    case corrupt
    case noVault
    case lineageMismatch
    var errorDescription: String? {
        switch self {
        case .invalidMasterPassword: return "Invalid master password"
        case .corrupt: return "Vault data is corrupted"
        case .noVault: return "No vault found"
        case .lineageMismatch: return "This vault belongs to a different lineage"
        }
    }
}
