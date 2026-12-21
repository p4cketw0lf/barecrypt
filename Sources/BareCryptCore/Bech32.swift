import Foundation

/// Standard BIP-173 Bech32 encoder/decoder without the 90-character Bitcoin limit,
/// as required by age-encryption.org for long post-quantum keys (age1pq1...).
public enum Bech32 {
    private static let charset = Array("qpzry9x8gf2tvdw0s3jn54khce6mua7l")
    private static let charsetMap: [Character: UInt8] = {
        var map: [Character: UInt8] = [:]
        for (idx, ch) in charset.enumerated() {
            map[ch] = UInt8(idx)
        }
        return map
    }()

    private static let generator: [UInt32] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]

    private static func polymod(_ values: [UInt8]) -> UInt32 {
        var chk: UInt32 = 1
        for v in values {
            let top = chk >> 25
            chk = ((chk & 0x1ffffff) << 5) ^ UInt32(v)
            for i in 0..<5 {
                if ((top >> i) & 1) != 0 {
                    chk ^= generator[i]
                }
            }
        }
        return chk
    }

    private static func hrpExpand(_ hrp: String) -> [UInt8] {
        var ret: [UInt8] = []
        ret.reserveCapacity(hrp.count * 2 + 1)
        for scalar in hrp.unicodeScalars {
            ret.append(UInt8(scalar.value >> 5))
        }
        ret.append(0)
        for scalar in hrp.unicodeScalars {
            ret.append(UInt8(scalar.value & 31))
        }
        return ret
    }

    private static func createChecksum(hrp: String, data: [UInt8]) -> [UInt8] {
        var values = hrpExpand(hrp)
        values.append(contentsOf: data)
        values.append(contentsOf: [0, 0, 0, 0, 0, 0])
        let mod = polymod(values) ^ 1
        return (0..<6).map { i in
            UInt8((mod >> (5 * (5 - i))) & 31)
        }
    }

    private static func verifyChecksum(hrp: String, data: [UInt8]) -> Bool {
        var values = hrpExpand(hrp)
        values.append(contentsOf: data)
        return polymod(values) == 1
    }

    private static func convertBits(data: [UInt8], fromBits: Int, toBits: Int, pad: Bool) throws -> [UInt8] {
        var acc: UInt32 = 0
        var bits = 0
        var ret: [UInt8] = []
        let maxv: UInt32 = (1 << toBits) - 1

        for value in data {
            if (UInt32(value) >> fromBits) != 0 {
                throw BareCryptError.invalidKeyFile("Invalid Bech32 bit value.")
            }
            acc = (acc << fromBits) | UInt32(value)
            bits += fromBits
            while bits >= toBits {
                bits -= toBits
                ret.append(UInt8((acc >> bits) & maxv))
            }
        }

        if pad {
            if bits > 0 {
                ret.append(UInt8((acc << (toBits - bits)) & maxv))
            }
        } else if bits >= fromBits || ((acc << (toBits - bits)) & maxv) != 0 {
            throw BareCryptError.invalidKeyFile("Invalid Bech32 padding.")
        }

        return ret
    }

    public static func encode(hrp: String, data: Data, uppercase: Bool = false) throws -> String {
        let lowerHRP = hrp.lowercased()
        let words = try convertBits(data: Array(data), fromBits: 8, toBits: 5, pad: true)
        let checksum = createChecksum(hrp: lowerHRP, data: words)
        var combined = words
        combined.append(contentsOf: checksum)

        var result = lowerHRP + "1"
        result.reserveCapacity(lowerHRP.count + 1 + combined.count)
        for v in combined {
            result.append(charset[Int(v)])
        }
        return uppercase ? result.uppercased() : result
    }

    public static func decode(_ string: String) throws -> (hrp: String, data: Data) {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw BareCryptError.invalidKeyFile("Empty Bech32 key.")
        }

        let hasLower = trimmed.contains { $0.isLowercase }
        let hasUpper = trimmed.contains { $0.isUppercase }
        guard !(hasLower && hasUpper) else {
            throw BareCryptError.invalidKeyFile("Mixed case Bech32 string is invalid.")
        }

        let lower = trimmed.lowercased()
        guard let pos = lower.lastIndex(of: "1") else {
            throw BareCryptError.invalidKeyFile("Missing Bech32 separator.")
        }

        let hrp = String(lower[..<pos])
        let dataPart = lower[lower.index(after: pos)...]
        guard !hrp.isEmpty, dataPart.count >= 6 else {
            throw BareCryptError.invalidKeyFile("Malformed Bech32 key.")
        }

        var values: [UInt8] = []
        values.reserveCapacity(dataPart.count)
        for ch in dataPart {
            guard let v = charsetMap[ch] else {
                throw BareCryptError.invalidKeyFile("Invalid character in Bech32 key.")
            }
            values.append(v)
        }

        guard verifyChecksum(hrp: hrp, data: values) else {
            throw BareCryptError.invalidKeyFile("Bech32 checksum mismatch.")
        }

        let payloadWords = Array(values.dropLast(6))
        let bytes = try convertBits(data: payloadWords, fromBits: 5, toBits: 8, pad: false)
        return (hrp, Data(bytes))
    }
}
