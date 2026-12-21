import CryptoKit
import Foundation
import Security

public struct PostQuantumKeyPair: Sendable {
    public let publicKeyString: String
    public let secretKeyString: String
    public let keyFileContents: String

    public init(publicKeyString: String, secretKeyString: String, keyFileContents: String) {
        self.publicKeyString = publicKeyString
        self.secretKeyString = secretKeyString
        self.keyFileContents = keyFileContents
    }
}

public enum AgeStanzaKind: Sendable, Equatable {
    case scrypt
    case mlkem768x25519
    case unknown(String)
}

/// Pure-Swift implementation of the open age-encryption.org/v1 specification:
/// - Passphrase mode: scrypt + ChaCha20-Poly1305 STREAM
/// - Post-Quantum mode: mlkem768x25519 via Apple CryptoKit native HPKE + XWingMLKEM768X25519
public enum AgeEngine {
    private static let versionLine = "age-encryption.org/v1"
    private static let scryptLabel = Data("age-encryption.org/v1/scrypt".utf8)
    private static let pqHPKEInfo = Data("age-encryption.org/mlkem768x25519".utf8)
    private static let pqPublicHRP = "age1pq"
    private static let pqSecretHRP = "age-secret-key-pq-"
    private static let chunkSize = 64 * 1024
    private static let tagSize = 16
    public static let defaultWorkFactor = 18

    // MARK: - Post-Quantum Key Generation & Parsing

    public static func generatePostQuantumKeyPair() throws -> PostQuantumKeyPair {
        let privateKey = try XWingMLKEM768X25519.PrivateKey()
        let seed = privateKey.seedRepresentation
        let pubRaw = privateKey.publicKey.rawRepresentation

        let publicKeyString = try Bech32.encode(hrp: pqPublicHRP, data: pubRaw, uppercase: false)
        let secretKeyString = try Bech32.encode(hrp: pqSecretHRP, data: seed, uppercase: true)

        let iso = ISO8601DateFormatter().string(from: Date())
        let contents = """
        # created: \(iso)
        # public key: \(publicKeyString)
        \(secretKeyString)
        """
        return PostQuantumKeyPair(
            publicKeyString: publicKeyString,
            secretKeyString: secretKeyString,
            keyFileContents: contents + "\n"
        )
    }

    public static func parsePostQuantumKeyFile(at url: URL) throws -> (
        publicKey: XWingMLKEM768X25519.PublicKey,
        privateKey: XWingMLKEM768X25519.PrivateKey?
    ) {
        let text: String
        do {
            text = try String(contentsOf: url, encoding: .utf8)
        } catch {
            throw BareCryptError.invalidKeyFile("Could not read key file: \(error.localizedDescription)")
        }

        var foundPrivate: XWingMLKEM768X25519.PrivateKey?
        var foundPublic: XWingMLKEM768X25519.PublicKey?

        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty { continue }

            if line.hasPrefix("#") {
                if let range = line.range(of: "age1pq1") {
                    let candidate = String(line[range.lowerBound...]).trimmingCharacters(in: .whitespaces)
                    if let pub = try? decodePublicKey(candidate) {
                        foundPublic = pub
                    }
                }
                continue
            }

            let lower = line.lowercased()
            if lower.hasPrefix("age-secret-key-pq-1") {
                let priv = try decodePrivateKey(line)
                foundPrivate = priv
                foundPublic = priv.publicKey
            } else if lower.hasPrefix("age1pq1") {
                foundPublic = try decodePublicKey(line)
            }
        }

        if let pub = foundPublic {
            return (pub, foundPrivate)
        }
        throw BareCryptError.invalidKeyFile("No valid Post-Quantum age key (AGE-SECRET-KEY-PQ-1... or age1pq1...) found.")
    }

    public static func decodePrivateKey(_ string: String) throws -> XWingMLKEM768X25519.PrivateKey {
        let (hrp, data) = try Bech32.decode(string)
        guard hrp == pqSecretHRP, data.count == 32 else {
            throw BareCryptError.invalidKeyFile("Expected a 32-byte Post-Quantum secret key.")
        }
        do {
            return try XWingMLKEM768X25519.PrivateKey(seedRepresentation: data, publicKey: nil)
        } catch {
            throw BareCryptError.invalidKeyFile("Could not initialize ML-KEM-768 private key.")
        }
    }

    public static func decodePublicKey(_ string: String) throws -> XWingMLKEM768X25519.PublicKey {
        let (hrp, data) = try Bech32.decode(string)
        guard hrp == pqPublicHRP, data.count == 1216 else {
            throw BareCryptError.invalidKeyFile("Expected a 1216-byte Post-Quantum public key.")
        }
        do {
            return try XWingMLKEM768X25519.PublicKey(rawRepresentation: data)
        } catch {
            throw BareCryptError.invalidKeyFile("Could not initialize ML-KEM-768 public key.")
        }
    }

    // MARK: - Header Inspection

    public static func inspectStanzaKind(at url: URL) -> AgeStanzaKind? {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? handle.close() }
        guard let prefixData = try? handle.read(upToCount: 4096) else { return nil }

        // Read only the first two ASCII header lines before binary payload bytes
        guard let firstNL = prefixData.firstIndex(of: 0x0A) else { return nil }
        let line1Data = prefixData[..<firstNL]
        guard let line1 = String(data: line1Data, encoding: .utf8), line1 == versionLine else { return nil }

        let afterFirst = prefixData.index(after: firstNL)
        guard afterFirst < prefixData.endIndex else { return nil }
        let secondNL = prefixData[afterFirst...].firstIndex(of: 0x0A) ?? prefixData.endIndex
        let line2Data = prefixData[afterFirst..<secondNL]
        guard let second = String(data: line2Data, encoding: .utf8), second.hasPrefix("-> ") else { return nil }

        let parts = second.dropFirst(3).split(separator: " ")
        guard let type = parts.first else { return nil }
        switch type {
        case "scrypt": return .scrypt
        case "mlkem768x25519": return .mlkem768x25519
        default: return .unknown(String(type))
        }
    }

    // MARK: - Encrypt

    public static func encryptWithPassphrase(
        inputURL: URL,
        outputURL: URL,
        passphrase: String,
        workFactor: Int = defaultWorkFactor,
        progress: (@Sendable (Double) -> Void)? = nil
    ) throws {
        guard !passphrase.isEmpty else { throw BareCryptError.emptyPassphrase }
        let fileKey = try randomBytes(count: 16)
        let salt = try randomBytes(count: 16)

        var labeledSalt = scryptLabel
        labeledSalt.append(salt)
        let wrapKeyData = try Scrypt.deriveKey(
            password: Data(passphrase.utf8),
            salt: labeledSalt,
            n: 1 << workFactor,
            r: 8,
            p: 1,
            dkLen: 32
        )

        let wrappedKey = try aeadEncryptFileKey(fileKey, wrapKey: SymmetricKey(data: wrapKeyData))
        let headerArgs = "-> scrypt \(base64NoPad(salt)) \(workFactor)"
        let stanzaBody = wrapBase64Body(wrappedKey)

        try writeEncryptedFile(
            inputURL: inputURL,
            outputURL: outputURL,
            fileKey: fileKey,
            stanzaHeaderLine: headerArgs,
            stanzaBody: stanzaBody,
            progress: progress
        )
    }

    public static func encryptWithPostQuantumKey(
        inputURL: URL,
        outputURL: URL,
        publicKey: XWingMLKEM768X25519.PublicKey,
        progress: (@Sendable (Double) -> Void)? = nil
    ) throws {
        let fileKey = try randomBytes(count: 16)
        let ciphersuite = HPKE.Ciphersuite(
            kem: .XWingMLKEM768X25519,
            kdf: .HKDF_SHA256,
            aead: .chaChaPoly
        )

        var sender = try HPKE.Sender(
            recipientKey: publicKey,
            ciphersuite: ciphersuite,
            info: pqHPKEInfo
        )
        let wrappedKey = try sender.seal(fileKey)
        let encBase64 = base64NoPad(sender.encapsulatedKey)

        let headerArgs = "-> mlkem768x25519 \(encBase64)"
        let stanzaBody = wrapBase64Body(wrappedKey)

        try writeEncryptedFile(
            inputURL: inputURL,
            outputURL: outputURL,
            fileKey: fileKey,
            stanzaHeaderLine: headerArgs,
            stanzaBody: stanzaBody,
            progress: progress
        )
    }

    // MARK: - Decrypt

    public static func decryptWithPassphrase(
        inputURL: URL,
        outputURL: URL,
        passphrase: String,
        progress: (@Sendable (Double) -> Void)? = nil
    ) throws {
        guard !passphrase.isEmpty else { throw BareCryptError.emptyPassphrase }
        let (parsed, payloadOffset) = try parseHeader(at: inputURL)

        guard parsed.stanzas.count == 1,
              parsed.stanzas[0].type == "scrypt",
              parsed.stanzas[0].args.count == 2 else {
            throw BareCryptError.invalidFormat("This age file is not passphrase-encrypted.")
        }

        let stanza = parsed.stanzas[0]
        guard let salt = decodeBase64NoPad(stanza.args[0]),
              salt.count == 16,
              let workFactor = Int(stanza.args[1]),
              workFactor >= 1 && workFactor <= 22 else {
            throw BareCryptError.invalidFormat("Invalid scrypt stanza parameters.")
        }

        var labeledSalt = scryptLabel
        labeledSalt.append(salt)
        let wrapKeyData = try Scrypt.deriveKey(
            password: Data(passphrase.utf8),
            salt: labeledSalt,
            n: 1 << workFactor,
            r: 8,
            p: 1,
            dkLen: 32
        )

        let fileKey = try aeadDecryptFileKey(stanza.body, wrapKey: SymmetricKey(data: wrapKeyData))
        try verifyHeaderMAC(parsed: parsed, fileKey: fileKey)
        try decryptPayloadStream(
            inputURL: inputURL,
            payloadOffset: payloadOffset,
            outputURL: outputURL,
            fileKey: fileKey,
            progress: progress
        )
    }

    public static func decryptWithPostQuantumKey(
        inputURL: URL,
        outputURL: URL,
        privateKey: XWingMLKEM768X25519.PrivateKey,
        progress: (@Sendable (Double) -> Void)? = nil
    ) throws {
        let (parsed, payloadOffset) = try parseHeader(at: inputURL)
        let ciphersuite = HPKE.Ciphersuite(
            kem: .XWingMLKEM768X25519,
            kdf: .HKDF_SHA256,
            aead: .chaChaPoly
        )

        var recoveredFileKey: Data?
        for stanza in parsed.stanzas where stanza.type == "mlkem768x25519" {
            guard stanza.args.count == 1,
                  let enc = decodeBase64NoPad(stanza.args[0]),
                  enc.count == 1120 else {
                continue
            }
            if var recipient = try? HPKE.Recipient(
                privateKey: privateKey,
                ciphersuite: ciphersuite,
                info: pqHPKEInfo,
                encapsulatedKey: enc
            ),
               let pt = try? recipient.open(stanza.body),
               pt.count == 16 {
                recoveredFileKey = pt
                break
            }
        }

        guard let fileKey = recoveredFileKey else {
            throw BareCryptError.authenticationFailed
        }

        try verifyHeaderMAC(parsed: parsed, fileKey: fileKey)
        try decryptPayloadStream(
            inputURL: inputURL,
            payloadOffset: payloadOffset,
            outputURL: outputURL,
            fileKey: fileKey,
            progress: progress
        )
    }

    // MARK: - Internal Streaming & Header Helpers

    private struct ParsedStanza {
        let type: String
        let args: [String]
        let body: Data
    }

    private struct ParsedHeader {
        let stanzas: [ParsedStanza]
        let headerForMAC: Data
        let mac: Data
    }

    private static func writeEncryptedFile(
        inputURL: URL,
        outputURL: URL,
        fileKey: Data,
        stanzaHeaderLine: String,
        stanzaBody: String,
        progress: (@Sendable (Double) -> Void)?
    ) throws {
        let headerPrefix = "\(versionLine)\n\(stanzaHeaderLine)\n\(stanzaBody)---"
        let headerPrefixData = Data(headerPrefix.utf8)

        let macKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: fileKey),
            salt: Data(),
            info: Data("header".utf8),
            outputByteCount: 32
        )
        let mac = Data(HMAC<SHA256>.authenticationCode(for: headerPrefixData, using: macKey))
        let fullHeader = headerPrefix + " \(base64NoPad(mac))\n"

        let payloadNonce = try randomBytes(count: 16)
        let payloadKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: fileKey),
            salt: payloadNonce,
            info: Data("payload".utf8),
            outputByteCount: 32
        )

        FileManager.default.createFile(atPath: outputURL.path, contents: nil)
        let inHandle = try FileHandle(forReadingFrom: inputURL)
        defer { try? inHandle.close() }
        let outHandle = try FileHandle(forWritingTo: outputURL)
        defer { try? outHandle.close() }

        let totalSize = (try? FileManager.default.attributesOfItem(atPath: inputURL.path)[.size] as? UInt64) ?? 0

        try outHandle.write(contentsOf: Data(fullHeader.utf8))
        try outHandle.write(contentsOf: payloadNonce)

        var counter: UInt64 = 0
        var processed: UInt64 = 0

        var currentChunk = try inHandle.read(upToCount: chunkSize) ?? Data()
        if currentChunk.isEmpty {
            let sealed = try sealStreamChunk(Data(), key: payloadKey, counter: 0, isFinal: true)
            try outHandle.write(contentsOf: sealed)
            progress?(1.0)
            return
        }

        while true {
            try Task.checkCancellation()
            let nextChunk = try inHandle.read(upToCount: chunkSize) ?? Data()
            let isFinal = nextChunk.isEmpty

            let sealed = try sealStreamChunk(currentChunk, key: payloadKey, counter: counter, isFinal: isFinal)
            try outHandle.write(contentsOf: sealed)

            processed += UInt64(currentChunk.count)
            if totalSize > 0 {
                progress?(min(1.0, Double(processed) / Double(totalSize)))
            }

            if isFinal { break }
            counter += 1
            currentChunk = nextChunk
        }
        progress?(1.0)
    }

    private static func decryptPayloadStream(
        inputURL: URL,
        payloadOffset: UInt64,
        outputURL: URL,
        fileKey: Data,
        progress: (@Sendable (Double) -> Void)?
    ) throws {
        let inHandle = try FileHandle(forReadingFrom: inputURL)
        defer { try? inHandle.close() }
        try inHandle.seek(toOffset: payloadOffset)

        guard let payloadNonce = try inHandle.read(upToCount: 16), payloadNonce.count == 16 else {
            throw BareCryptError.invalidFormat("Truncated age payload nonce.")
        }

        let payloadKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: fileKey),
            salt: payloadNonce,
            info: Data("payload".utf8),
            outputByteCount: 32
        )

        FileManager.default.createFile(atPath: outputURL.path, contents: nil)
        let outHandle = try FileHandle(forWritingTo: outputURL)
        defer { try? outHandle.close() }

        let totalSize = (try? FileManager.default.attributesOfItem(atPath: inputURL.path)[.size] as? UInt64) ?? 0
        let encryptedPayloadSize = totalSize > (payloadOffset + 16) ? (totalSize - payloadOffset - 16) : 1
        let cipherChunkSize = chunkSize + tagSize

        var counter: UInt64 = 0
        var processed: UInt64 = 0

        var currentCipher = try inHandle.read(upToCount: cipherChunkSize) ?? Data()
        guard currentCipher.count >= tagSize else {
            throw BareCryptError.invalidFormat("Truncated age ciphertext.")
        }

        while true {
            try Task.checkCancellation()
            let nextCipher = try inHandle.read(upToCount: cipherChunkSize) ?? Data()
            let isFinal = nextCipher.isEmpty

            if !isFinal && currentCipher.count != cipherChunkSize {
                throw BareCryptError.invalidFormat("Unexpected short non-final chunk in age file.")
            }

            let plaintext = try openStreamChunk(currentCipher, key: payloadKey, counter: counter, isFinal: isFinal)
            if !plaintext.isEmpty {
                try outHandle.write(contentsOf: plaintext)
            }

            processed += UInt64(currentCipher.count)
            progress?(min(1.0, Double(processed) / Double(encryptedPayloadSize)))

            if isFinal { break }
            counter += 1
            currentCipher = nextCipher
        }
        progress?(1.0)
    }

    private static func parseHeader(at url: URL) throws -> (ParsedHeader, UInt64) {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }

        var buffer = Data()
        let footerMarker = Data("\n--- ".utf8)
        var footerLineEndIndex: Int?

        while buffer.count < 1024 * 1024 {
            let chunk = try handle.read(upToCount: 4096) ?? Data()
            if chunk.isEmpty { break }
            buffer.append(chunk)
            if let markerRange = buffer.range(of: footerMarker) {
                let searchStart = markerRange.upperBound
                if let nlIndex = buffer[searchStart...].firstIndex(of: 0x0A) {
                    footerLineEndIndex = nlIndex
                    break
                }
            }
        }

        guard let endIdx = footerLineEndIndex else {
            throw BareCryptError.invalidFormat("Could not find age header footer.")
        }

        let headerData = buffer[..<endIdx]
        guard let headerString = String(data: headerData, encoding: .utf8) else {
            throw BareCryptError.invalidFormat("Age header is not valid UTF-8.")
        }

        let lines = headerString.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        guard lines.count >= 3, lines[0] == versionLine else {
            throw BareCryptError.invalidFormat("Not a valid age-encryption.org/v1 file.")
        }

        guard let lastLine = lines.last, lastLine.hasPrefix("--- ") else {
            throw BareCryptError.invalidFormat("Malformed age footer line.")
        }

        let macB64 = String(lastLine.dropFirst(4))
        guard let mac = decodeBase64NoPad(macB64), mac.count == 32 else {
            throw BareCryptError.invalidFormat("Invalid age header MAC encoding.")
        }

        var stanzas: [ParsedStanza] = []
        var idx = 1
        while idx < lines.count - 1 {
            let line = lines[idx]
            guard line.hasPrefix("-> ") else {
                throw BareCryptError.invalidFormat("Expected stanza header line.")
            }
            let tokens = line.dropFirst(3).split(separator: " ").map(String.init)
            guard let type = tokens.first else {
                throw BareCryptError.invalidFormat("Empty stanza type.")
            }
            let args = Array(tokens.dropFirst())
            idx += 1

            var bodyB64 = ""
            while idx < lines.count - 1 && !lines[idx].hasPrefix("-> ") {
                let bodyLine = lines[idx]
                bodyB64 += bodyLine
                idx += 1
                if bodyLine.count < 64 {
                    break
                }
            }

            guard let bodyData = decodeBase64NoPad(bodyB64) else {
                throw BareCryptError.invalidFormat("Invalid base64 in age stanza body.")
            }
            stanzas.append(ParsedStanza(type: type, args: args, body: bodyData))
        }

        let macPrefixRange = buffer.range(of: footerMarker)!
        // Include everything up to and including "---" (i.e. before the space after "---")
        let headerForMAC = Data(buffer[..<(macPrefixRange.upperBound - 1)])
        let payloadOffset = UInt64(endIdx + 1)

        return (ParsedHeader(stanzas: stanzas, headerForMAC: headerForMAC, mac: mac), payloadOffset)
    }

    private static func verifyHeaderMAC(parsed: ParsedHeader, fileKey: Data) throws {
        let macKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: fileKey),
            salt: Data(),
            info: Data("header".utf8),
            outputByteCount: 32
        )
        let valid = HMAC<SHA256>.isValidAuthenticationCode(
            parsed.mac,
            authenticating: parsed.headerForMAC,
            using: macKey
        )
        guard valid else {
            throw BareCryptError.authenticationFailed
        }
    }

    private static func aeadEncryptFileKey(_ fileKey: Data, wrapKey: SymmetricKey) throws -> Data {
        let nonce = try ChaChaPoly.Nonce(data: Data(repeating: 0, count: 12))
        let sealed = try ChaChaPoly.seal(fileKey, using: wrapKey, nonce: nonce)
        var out = Data(sealed.ciphertext)
        out.append(sealed.tag)
        return out
    }

    private static func aeadDecryptFileKey(_ body: Data, wrapKey: SymmetricKey) throws -> Data {
        guard body.count == 32 else { throw BareCryptError.authenticationFailed }
        let nonce = try ChaChaPoly.Nonce(data: Data(repeating: 0, count: 12))
        let box = try ChaChaPoly.SealedBox(
            nonce: nonce,
            ciphertext: body.prefix(16),
            tag: body.suffix(16)
        )
        do {
            return try ChaChaPoly.open(box, using: wrapKey)
        } catch {
            throw BareCryptError.authenticationFailed
        }
    }

    private static func makeStreamNonce(counter: UInt64, isFinal: Bool) throws -> ChaChaPoly.Nonce {
        var bytes = [UInt8](repeating: 0, count: 12)
        // 11-byte big-endian counter in bytes[0..<11], last byte is 0x01 for final chunk.
        var bigEndian = counter.bigEndian
        withUnsafeBytes(of: &bigEndian) { raw in
            for i in 0..<8 {
                bytes[3 + i] = raw[i]
            }
        }
        bytes[11] = isFinal ? 0x01 : 0x00
        return try ChaChaPoly.Nonce(data: Data(bytes))
    }

    private static func sealStreamChunk(_ plaintext: Data, key: SymmetricKey, counter: UInt64, isFinal: Bool) throws -> Data {
        let nonce = try makeStreamNonce(counter: counter, isFinal: isFinal)
        let sealed = try ChaChaPoly.seal(plaintext, using: key, nonce: nonce)
        var out = Data(sealed.ciphertext)
        out.append(sealed.tag)
        return out
    }

    private static func openStreamChunk(_ ciphertextAndTag: Data, key: SymmetricKey, counter: UInt64, isFinal: Bool) throws -> Data {
        guard ciphertextAndTag.count >= tagSize else {
            throw BareCryptError.authenticationFailed
        }
        let nonce = try makeStreamNonce(counter: counter, isFinal: isFinal)
        let ct = ciphertextAndTag.dropLast(tagSize)
        let tag = ciphertextAndTag.suffix(tagSize)
        let box = try ChaChaPoly.SealedBox(nonce: nonce, ciphertext: ct, tag: tag)
        do {
            return try ChaChaPoly.open(box, using: key)
        } catch {
            throw BareCryptError.authenticationFailed
        }
    }

    private static func base64NoPad(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "=", with: "")
    }

    private static func decodeBase64NoPad(_ string: String) -> Data? {
        let rem = string.count % 4
        if rem == 1 { return nil }
        let padded = rem == 0 ? string : string + String(repeating: "=", count: 4 - rem)
        return Data(base64Encoded: padded)
    }

    private static func wrapBase64Body(_ data: Data) -> String {
        let b64 = base64NoPad(data)
        if b64.isEmpty { return "\n" }
        var lines: [String] = []
        var idx = b64.startIndex
        while idx < b64.endIndex {
            let next = b64.index(idx, offsetBy: 64, limitedBy: b64.endIndex) ?? b64.endIndex
            lines.append(String(b64[idx..<next]))
            idx = next
        }
        if let last = lines.last, last.count == 64 {
            lines.append("")
        }
        return lines.joined(separator: "\n") + "\n"
    }

    private static func randomBytes(count: Int) throws -> Data {
        var bytes = Data(repeating: 0, count: count)
        let status = bytes.withUnsafeMutableBytes { ptr in
            SecRandomCopyBytes(kSecRandomDefault, count, ptr.baseAddress!)
        }
        guard status == errSecSuccess else {
            throw BareCryptError.ioError("Failed to generate cryptographically secure random bytes.")
        }
        return bytes
    }
}
