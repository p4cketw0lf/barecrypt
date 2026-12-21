import CommonCrypto
import Foundation
import Security

/// Pure-Swift OpenSSL `enc -aes-256-cbc -pbkdf2` compatible streaming engine.
/// Produces standard `Salted__` + 8-byte salt + AES-256-CBC (PBKDF2-HMAC-SHA256, 10,000 iterations) files
/// decryptable on any Mac/Linux machine via: `openssl enc -d -aes-256-cbc -pbkdf2`.
public enum OpenSSLEngine {
    private static let magic = Data("Salted__".utf8)
    private static let saltLength = 8
    private static let keyLength = 32
    private static let ivLength = 16
    private static let iterations: UInt32 = 10_000
    private static let bufferSize = 64 * 1024

    public static func encrypt(
        inputURL: URL,
        outputURL: URL,
        passphrase: String,
        progress: (@Sendable (Double) -> Void)? = nil
    ) throws {
        guard !passphrase.isEmpty else { throw BareCryptError.emptyPassphrase }

        var salt = Data(repeating: 0, count: saltLength)
        let rngStatus = salt.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, saltLength, $0.baseAddress!) }
        guard rngStatus == errSecSuccess else {
            throw BareCryptError.ioError("Failed to generate random salt.")
        }

        let keyMaterial = try Scrypt.pbkdf2SHA256(
            password: Data(passphrase.utf8),
            salt: salt,
            iterations: iterations,
            keyLength: keyLength + ivLength
        )
        let key = keyMaterial.prefix(keyLength)
        let iv = keyMaterial.suffix(ivLength)

        FileManager.default.createFile(atPath: outputURL.path, contents: nil)
        let inHandle = try FileHandle(forReadingFrom: inputURL)
        defer { try? inHandle.close() }
        let outHandle = try FileHandle(forWritingTo: outputURL)
        defer { try? outHandle.close() }

        try outHandle.write(contentsOf: magic)
        try outHandle.write(contentsOf: salt)

        let totalSize = (try? FileManager.default.attributesOfItem(atPath: inputURL.path)[.size] as? UInt64) ?? 0
        try streamCrypt(
            operation: CCOperation(kCCEncrypt),
            key: key,
            iv: iv,
            inHandle: inHandle,
            outHandle: outHandle,
            totalSize: totalSize,
            progress: progress
        )
    }

    public static func decrypt(
        inputURL: URL,
        outputURL: URL,
        passphrase: String,
        progress: (@Sendable (Double) -> Void)? = nil
    ) throws {
        guard !passphrase.isEmpty else { throw BareCryptError.emptyPassphrase }

        let inHandle = try FileHandle(forReadingFrom: inputURL)
        defer { try? inHandle.close() }

        guard let header = try inHandle.read(upToCount: magic.count + saltLength),
              header.count == magic.count + saltLength,
              header.prefix(magic.count) == magic else {
            throw BareCryptError.invalidFormat("Missing OpenSSL 'Salted__' header.")
        }

        let salt = header.suffix(saltLength)
        let keyMaterial = try Scrypt.pbkdf2SHA256(
            password: Data(passphrase.utf8),
            salt: salt,
            iterations: iterations,
            keyLength: keyLength + ivLength
        )
        let key = keyMaterial.prefix(keyLength)
        let iv = keyMaterial.suffix(ivLength)

        FileManager.default.createFile(atPath: outputURL.path, contents: nil)
        let outHandle = try FileHandle(forWritingTo: outputURL)
        defer { try? outHandle.close() }

        let totalFileSize = (try? FileManager.default.attributesOfItem(atPath: inputURL.path)[.size] as? UInt64) ?? 0
        let payloadSize = totalFileSize > 16 ? totalFileSize - 16 : 1

        try streamCrypt(
            operation: CCOperation(kCCDecrypt),
            key: key,
            iv: iv,
            inHandle: inHandle,
            outHandle: outHandle,
            totalSize: payloadSize,
            progress: progress
        )
    }

    private static func streamCrypt(
        operation: CCOperation,
        key: Data,
        iv: Data,
        inHandle: FileHandle,
        outHandle: FileHandle,
        totalSize: UInt64,
        progress: (@Sendable (Double) -> Void)?
    ) throws {
        var cryptor: CCCryptorRef?
        let createStatus = key.withUnsafeBytes { keyPtr in
            iv.withUnsafeBytes { ivPtr in
                CCCryptorCreate(
                    operation,
                    CCAlgorithm(kCCAlgorithmAES),
                    CCOptions(kCCOptionPKCS7Padding),
                    keyPtr.baseAddress,
                    key.count,
                    ivPtr.baseAddress,
                    &cryptor
                )
            }
        }
        guard createStatus == kCCSuccess, let cryptorRef = cryptor else {
            throw BareCryptError.ioError("Failed to initialize AES-256-CBC cryptor.")
        }
        defer { CCCryptorRelease(cryptorRef) }

        var outBuffer = [UInt8](repeating: 0, count: bufferSize + kCCBlockSizeAES128)
        var processed: UInt64 = 0

        while true {
            try Task.checkCancellation()
            let chunk = try inHandle.read(upToCount: bufferSize) ?? Data()
            if chunk.isEmpty { break }

            var outMoved = 0
            let status = chunk.withUnsafeBytes { inPtr in
                outBuffer.withUnsafeMutableBytes { outPtr in
                    CCCryptorUpdate(
                        cryptorRef,
                        inPtr.baseAddress,
                        chunk.count,
                        outPtr.baseAddress,
                        outPtr.count,
                        &outMoved
                    )
                }
            }
            guard status == kCCSuccess else {
                throw BareCryptError.authenticationFailed
            }
            if outMoved > 0 {
                try outHandle.write(contentsOf: Data(outBuffer[0..<outMoved]))
            }
            processed += UInt64(chunk.count)
            if totalSize > 0 {
                progress?(min(0.98, Double(processed) / Double(totalSize)))
            }
        }

        var finalMoved = 0
        let finalStatus = outBuffer.withUnsafeMutableBytes { outPtr in
            CCCryptorFinal(cryptorRef, outPtr.baseAddress, outPtr.count, &finalMoved)
        }
        guard finalStatus == kCCSuccess else {
            throw BareCryptError.authenticationFailed
        }
        if finalMoved > 0 {
            try outHandle.write(contentsOf: Data(outBuffer[0..<finalMoved]))
        }
        progress?(1.0)
    }
}
