import CommonCrypto
import Foundation

/// Pure-Swift RFC 7914 scrypt key derivation using CommonCrypto PBKDF2-HMAC-SHA256.
public enum Scrypt {
    public static func deriveKey(
        password: Data,
        salt: Data,
        n: Int,
        r: Int = 8,
        p: Int = 1,
        dkLen: Int = 32
    ) throws -> Data {
        guard n > 1, (n & (n - 1)) == 0, r > 0, p > 0, dkLen > 0 else {
            throw BareCryptError.invalidFormat("Invalid scrypt parameters.")
        }

        let blockSize = 128 * r
        var b = try pbkdf2SHA256(password: password, salt: salt, iterations: 1, keyLength: p * blockSize)

        var xy = [UInt32](repeating: 0, count: 64 * r)
        var v = [UInt32](repeating: 0, count: 32 * r * n)

        b.withUnsafeMutableBytes { bRaw in
            let bBytes = bRaw.bindMemory(to: UInt8.self)
            for i in 0..<p {
                let offset = i * blockSize
                smix(
                    b: bBytes.baseAddress!.advanced(by: offset),
                    r: r,
                    n: n,
                    v: &v,
                    xy: &xy
                )
            }
        }

        return try pbkdf2SHA256(password: password, salt: b, iterations: 1, keyLength: dkLen)
    }

    public static func pbkdf2SHA256(
        password: Data,
        salt: Data,
        iterations: UInt32,
        keyLength: Int
    ) throws -> Data {
        var derived = Data(repeating: 0, count: keyLength)
        let status = derived.withUnsafeMutableBytes { derivedBytes in
            password.withUnsafeBytes { passBytes in
                salt.withUnsafeBytes { saltBytes in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passBytes.bindMemory(to: Int8.self).baseAddress,
                        password.count,
                        saltBytes.bindMemory(to: UInt8.self).baseAddress,
                        salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        iterations,
                        derivedBytes.bindMemory(to: UInt8.self).baseAddress,
                        keyLength
                    )
                }
            }
        }
        guard status == kCCSuccess else {
            throw BareCryptError.ioError("PBKDF2 key derivation failed (status \(status)).")
        }
        return derived
    }

    @inline(__always)
    private static func rotl32(_ x: UInt32, _ n: UInt32) -> UInt32 {
        (x << n) | (x >> (32 &- n))
    }

    private static func salsa20_8(_ b: UnsafeMutablePointer<UInt32>) {
        var x0 = b[0], x1 = b[1], x2 = b[2], x3 = b[3]
        var x4 = b[4], x5 = b[5], x6 = b[6], x7 = b[7]
        var x8 = b[8], x9 = b[9], x10 = b[10], x11 = b[11]
        var x12 = b[12], x13 = b[13], x14 = b[14], x15 = b[15]

        for _ in 0..<4 {
            x4 ^= rotl32(x0 &+ x12, 7); x8 ^= rotl32(x4 &+ x0, 9)
            x12 ^= rotl32(x8 &+ x4, 13); x0 ^= rotl32(x12 &+ x8, 18)

            x9 ^= rotl32(x5 &+ x1, 7); x13 ^= rotl32(x9 &+ x5, 9)
            x1 ^= rotl32(x13 &+ x9, 13); x5 ^= rotl32(x1 &+ x13, 18)

            x14 ^= rotl32(x10 &+ x6, 7); x2 ^= rotl32(x14 &+ x10, 9)
            x6 ^= rotl32(x2 &+ x14, 13); x10 ^= rotl32(x6 &+ x2, 18)

            x3 ^= rotl32(x15 &+ x11, 7); x7 ^= rotl32(x3 &+ x15, 9)
            x11 ^= rotl32(x7 &+ x3, 13); x15 ^= rotl32(x11 &+ x7, 18)

            x1 ^= rotl32(x0 &+ x3, 7); x2 ^= rotl32(x1 &+ x0, 9)
            x3 ^= rotl32(x2 &+ x1, 13); x0 ^= rotl32(x3 &+ x2, 18)

            x6 ^= rotl32(x5 &+ x4, 7); x7 ^= rotl32(x6 &+ x5, 9)
            x4 ^= rotl32(x7 &+ x6, 13); x5 ^= rotl32(x4 &+ x7, 18)

            x11 ^= rotl32(x10 &+ x9, 7); x8 ^= rotl32(x11 &+ x10, 9)
            x9 ^= rotl32(x8 &+ x11, 13); x10 ^= rotl32(x9 &+ x8, 18)

            x12 ^= rotl32(x15 &+ x14, 7); x13 ^= rotl32(x12 &+ x15, 9)
            x14 ^= rotl32(x13 &+ x12, 13); x15 ^= rotl32(x14 &+ x13, 18)
        }

        b[0] = b[0] &+ x0; b[1] = b[1] &+ x1; b[2] = b[2] &+ x2; b[3] = b[3] &+ x3
        b[4] = b[4] &+ x4; b[5] = b[5] &+ x5; b[6] = b[6] &+ x6; b[7] = b[7] &+ x7
        b[8] = b[8] &+ x8; b[9] = b[9] &+ x9; b[10] = b[10] &+ x10; b[11] = b[11] &+ x11
        b[12] = b[12] &+ x12; b[13] = b[13] &+ x13; b[14] = b[14] &+ x14; b[15] = b[15] &+ x15
    }

    private static func blockMix(
        src: UnsafePointer<UInt32>,
        dst: UnsafeMutablePointer<UInt32>,
        scratch: UnsafeMutablePointer<UInt32>,
        r: Int
    ) {
        let lastOffset = (2 * r - 1) * 16
        for k in 0..<16 {
            scratch[k] = src[lastOffset + k]
        }

        for i in 0..<(2 * r) {
            let srcOffset = i * 16
            for k in 0..<16 {
                scratch[k] ^= src[srcOffset + k]
            }
            salsa20_8(scratch)
            let dstBlock = (i & 1) == 0 ? (i / 2) : (r + i / 2)
            let dstOffset = dstBlock * 16
            for k in 0..<16 {
                dst[dstOffset + k] = scratch[k]
            }
        }
    }

    private static func smix(
        b: UnsafeMutablePointer<UInt8>,
        r: Int,
        n: Int,
        v: inout [UInt32],
        xy: inout [UInt32]
    ) {
        let wordsPerBlock = 32 * r
        let mask = UInt64(n - 1)
        var scratch = [UInt32](repeating: 0, count: 16)

        scratch.withUnsafeMutableBufferPointer { scratchBuf in
            let scratchPtr = scratchBuf.baseAddress!
            xy.withUnsafeMutableBufferPointer { xyBuf in
                let x = xyBuf.baseAddress!
                let y = xyBuf.baseAddress!.advanced(by: wordsPerBlock)

                for k in 0..<wordsPerBlock {
                    let off = k * 4
                    x[k] = UInt32(b[off])
                        | (UInt32(b[off + 1]) << 8)
                        | (UInt32(b[off + 2]) << 16)
                        | (UInt32(b[off + 3]) << 24)
                }

                v.withUnsafeMutableBufferPointer { vBuf in
                    let vBase = vBuf.baseAddress!

                    for i in stride(from: 0, to: n, by: 2) {
                        vBase.advanced(by: i * wordsPerBlock).update(from: x, count: wordsPerBlock)
                        blockMix(src: x, dst: y, scratch: scratchPtr, r: r)

                        vBase.advanced(by: (i + 1) * wordsPerBlock).update(from: y, count: wordsPerBlock)
                        blockMix(src: y, dst: x, scratch: scratchPtr, r: r)
                    }

                    for _ in stride(from: 0, to: n, by: 2) {
                        let j1 = Int(UInt64(x[(2 * r - 1) * 16]) & mask)
                        let vj1 = vBase.advanced(by: j1 * wordsPerBlock)
                        for k in 0..<wordsPerBlock {
                            x[k] ^= vj1[k]
                        }
                        blockMix(src: x, dst: y, scratch: scratchPtr, r: r)

                        let j2 = Int(UInt64(y[(2 * r - 1) * 16]) & mask)
                        let vj2 = vBase.advanced(by: j2 * wordsPerBlock)
                        for k in 0..<wordsPerBlock {
                            y[k] ^= vj2[k]
                        }
                        blockMix(src: y, dst: x, scratch: scratchPtr, r: r)
                    }
                }

                for k in 0..<wordsPerBlock {
                    let val = x[k]
                    let off = k * 4
                    b[off] = UInt8(truncatingIfNeeded: val)
                    b[off + 1] = UInt8(truncatingIfNeeded: val >> 8)
                    b[off + 2] = UInt8(truncatingIfNeeded: val >> 16)
                    b[off + 3] = UInt8(truncatingIfNeeded: val >> 24)
                }
            }
        }
    }
}
