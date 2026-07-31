// PasswordGenerator.swift — CSPRNG password generation (SecRandom), matching the
// desktop/extension generators' behavior.

import Foundation

enum PasswordGenerator {
    static let lower = "abcdefghijklmnopqrstuvwxyz"
    static let upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    static let digits = "0123456789"
    static let symbols = "!@#$%^&*()-_=+[]{};:,.?/"

    /// Unbiased index in 0..<max using the system CSPRNG (rejection sampling).
    static func randIndex(_ max: Int) -> Int {
        precondition(max > 0)
        let limit = UInt32.max - (UInt32.max % UInt32(max))
        while true {
            var r: UInt32 = 0
            _ = withUnsafeMutableBytes(of: &r) { SecRandomCopyBytes(kSecRandomDefault, 4, $0.baseAddress!) }
            if r < limit { return Int(r % UInt32(max)) }
        }
    }

    static func generate(length: Int = 20, useLower: Bool = true, useUpper: Bool = true,
                         useDigits: Bool = true, useSymbols: Bool = true) -> String {
        var pools: [String] = []
        if useLower { pools.append(lower) }
        if useUpper { pools.append(upper) }
        if useDigits { pools.append(digits) }
        if useSymbols { pools.append(symbols) }
        guard !pools.isEmpty else { return "" }
        let full = Array(pools.joined())

        var chars: [Character] = []
        if length >= pools.count {
            for p in pools { let a = Array(p); chars.append(a[randIndex(a.count)]) }
        }
        while chars.count < length { chars.append(full[randIndex(full.count)]) }
        // Fisher–Yates shuffle
        for i in stride(from: chars.count - 1, to: 0, by: -1) {
            let j = randIndex(i + 1)
            chars.swapAt(i, j)
        }
        return String(chars)
    }

    static func estimateBits(_ password: String) -> Int {
        if password.isEmpty { return 0 }
        var pool = 0
        if password.range(of: "[a-z]", options: .regularExpression) != nil { pool += 26 }
        if password.range(of: "[A-Z]", options: .regularExpression) != nil { pool += 26 }
        if password.range(of: "[0-9]", options: .regularExpression) != nil { pool += 10 }
        if password.range(of: "[^a-zA-Z0-9]", options: .regularExpression) != nil { pool += 32 }
        return pool > 0 ? Int(Double(password.count) * log2(Double(pool))) : 0
    }
}
