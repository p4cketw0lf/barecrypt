import CommonCrypto
import Foundation
import Security
import zlib

/// Pure-Swift WinZip AE-2 (AES-256) ZIP archive writer and reader.
/// Compatible with 7-Zip, Keka, The Unarchiver, and WinZip across macOS, Windows, and Linux.
public enum WinZipAESEngine {
    private static let localHeaderSig: UInt32 = 0x04034b50
    private static let centralHeaderSig: UInt32 = 0x02014b50
    private static let eocdSig: UInt32 = 0x06054b50
    private static let aesExtraID: UInt16 = 0x9901
    private static let aesCompressionMethod: UInt16 = 99
    private static let deflateMethod: UInt16 = 8
    private static let storeMethod: UInt16 = 0

    private struct ArchiveItem {
        let relativePath: String
        let isDirectory: Bool
        let fileURL: URL?
    }

    private struct CentralRecord {
        let nameData: Data
        let compressedSize: UInt32
        let uncompressedSize: UInt32
        let localHeaderOffset: UInt32
        let isDirectory: Bool
        let extraField: Data
        let compressionMethod: UInt16
        let generalFlags: UInt16
    }

    // MARK: - Encrypt

    public static func encrypt(
        inputURLs: [URL],
        outputURL: URL,
        passphrase: String,
        progress: (@Sendable (Double) -> Void)? = nil
    ) throws {
        guard !inputURLs.isEmpty else { throw BareCryptError.noInputFiles }
        guard !passphrase.isEmpty else { throw BareCryptError.emptyPassphrase }

        let items = try collectItems(from: inputURLs)
        let fm = FileManager.default
        if fm.fileExists(atPath: outputURL.path) {
            try fm.removeItem(at: outputURL)
        }
        fm.createFile(atPath: outputURL.path, contents: nil)
        let outHandle = try FileHandle(forWritingTo: outputURL)
        defer { try? outHandle.close() }

        var centralRecords: [CentralRecord] = []
        var offset: UInt32 = 0
        let totalCount = max(items.count, 1)

        for (index, item) in items.enumerated() {
            try Task.checkCancellation()
            let nameData = Data(item.relativePath.utf8)

            if item.isDirectory {
                let localHeader = buildLocalHeader(
                    nameData: nameData,
                    compressionMethod: storeMethod,
                    flags: 0x0800,
                    compressedSize: 0,
                    uncompressedSize: 0,
                    extraField: Data()
                )
                try outHandle.write(contentsOf: localHeader)
                centralRecords.append(
                    CentralRecord(
                        nameData: nameData,
                        compressedSize: 0,
                        uncompressedSize: 0,
                        localHeaderOffset: offset,
                        isDirectory: true,
                        extraField: Data(),
                        compressionMethod: storeMethod,
                        generalFlags: 0x0800
                    )
                )
                offset += UInt32(localHeader.count)
            } else if let fileURL = item.fileURL {
                let rawData = try Data(contentsOf: fileURL)
                let (payloadData, actualMethod) = try compressIfSmaller(rawData)
                let encryptedPayload = try winZipAES256Encrypt(plaintext: payloadData, passphrase: passphrase)
                let extra = buildAESExtraField(actualCompression: actualMethod)
                let flags: UInt16 = 0x0001 | 0x0800 // Encrypted + UTF-8

                let localHeader = buildLocalHeader(
                    nameData: nameData,
                    compressionMethod: aesCompressionMethod,
                    flags: flags,
                    compressedSize: UInt32(encryptedPayload.count),
                    uncompressedSize: UInt32(rawData.count),
                    extraField: extra
                )
                try outHandle.write(contentsOf: localHeader)
                try outHandle.write(contentsOf: encryptedPayload)

                centralRecords.append(
                    CentralRecord(
                        nameData: nameData,
                        compressedSize: UInt32(encryptedPayload.count),
                        uncompressedSize: UInt32(rawData.count),
                        localHeaderOffset: offset,
                        isDirectory: false,
                        extraField: extra,
                        compressionMethod: aesCompressionMethod,
                        generalFlags: flags
                    )
                )
                offset += UInt32(localHeader.count + encryptedPayload.count)
            }

            progress?(Double(index + 1) / Double(totalCount))
        }

        let centralDirOffset = offset
        var centralDirData = Data()
        for rec in centralRecords {
            centralDirData.append(buildCentralHeader(rec))
        }
        try outHandle.write(contentsOf: centralDirData)

        let eocd = buildEOCD(
            entryCount: UInt16(centralRecords.count),
            centralDirSize: UInt32(centralDirData.count),
            centralDirOffset: centralDirOffset
        )
        try outHandle.write(contentsOf: eocd)
        progress?(1.0)
    }

    // MARK: - Decrypt

    public static func decrypt(
        inputURL: URL,
        destinationFolder: URL,
        passphrase: String,
        progress: (@Sendable (Double) -> Void)? = nil
    ) throws -> URL {
        guard !passphrase.isEmpty else { throw BareCryptError.emptyPassphrase }
        let zipData = try Data(contentsOf: inputURL)
        let entries = try parseCentralDirectory(zipData)

        let fm = FileManager.default
        try fm.createDirectory(at: destinationFolder, withIntermediateDirectories: true)

        let totalCount = max(entries.count, 1)
        for (index, entry) in entries.enumerated() {
            try Task.checkCancellation()

            // Path-traversal check
            let relPath = entry.name
            if relPath.hasPrefix("/") || relPath.split(separator: "/").contains("..") {
                throw BareCryptError.unsafeArchivePath(relPath)
            }

            let targetURL = destinationFolder.appendingPathComponent(relPath)
            if relPath.hasSuffix("/") {
                try fm.createDirectory(at: targetURL, withIntermediateDirectories: true)
            } else {
                try fm.createDirectory(at: targetURL.deletingLastPathComponent(), withIntermediateDirectories: true)
                let dataOffset = try locateEntryDataOffset(zipData: zipData, localHeaderOffset: entry.localHeaderOffset)
                let endOffset = dataOffset + Int(entry.compressedSize)
                guard endOffset <= zipData.count else {
                    throw BareCryptError.invalidFormat("Truncated ZIP entry data.")
                }
                let entryPayload = zipData.subdata(in: dataOffset..<endOffset)

                let finalData: Data
                if entry.compressionMethod == aesCompressionMethod {
                    let decrypted = try winZipAES256Decrypt(payload: entryPayload, passphrase: passphrase)
                    if entry.actualCompression == deflateMethod {
                        finalData = try rawInflate(decrypted)
                    } else if entry.actualCompression == storeMethod {
                        finalData = decrypted
                    } else {
                        throw BareCryptError.invalidFormat("Unsupported ZIP compression method \(entry.actualCompression).")
                    }
                } else if (entry.flags & 0x0001) != 0 {
                    throw BareCryptError.invalidFormat("Legacy ZipCrypto encryption is not supported; use AES-256 ZIP.")
                } else if entry.compressionMethod == deflateMethod {
                    finalData = try rawInflate(entryPayload)
                } else if entry.compressionMethod == storeMethod {
                    finalData = entryPayload
                } else {
                    throw BareCryptError.invalidFormat("Unsupported ZIP compression method \(entry.compressionMethod).")
                }

                try finalData.write(to: targetURL)
            }

            progress?(Double(index + 1) / Double(totalCount))
        }

        progress?(1.0)
        return destinationFolder
    }

    // MARK: - WinZip AE-2 Crypto (AES-256-CTR + HMAC-SHA1-80 + PBKDF2-HMAC-SHA1)

    private static func winZipAES256Encrypt(plaintext: Data, passphrase: String) throws -> Data {
        var salt = Data(repeating: 0, count: 16)
        let rng = salt.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
        guard rng == errSecSuccess else {
            throw BareCryptError.ioError("Failed to generate ZIP AES salt.")
        }

        let derived = try pbkdf2SHA1(password: Data(passphrase.utf8), salt: salt, iterations: 1000, keyLength: 66)
        let encKey = derived.subdata(in: 0..<32)
        let hmacKey = derived.subdata(in: 32..<64)
        let pwdVerify = derived.subdata(in: 64..<66)

        let ciphertext = try winZipAESCTR(data: plaintext, key: encKey)
        let authCode = hmacSHA1(data: ciphertext, key: hmacKey).prefix(10)

        var out = Data()
        out.reserveCapacity(16 + 2 + ciphertext.count + 10)
        out.append(salt)
        out.append(pwdVerify)
        out.append(ciphertext)
        out.append(authCode)
        return out
    }

    private static func winZipAES256Decrypt(payload: Data, passphrase: String) throws -> Data {
        guard payload.count >= 28 else {
            throw BareCryptError.invalidFormat("Truncated AES-256 ZIP payload.")
        }
        let salt = payload.subdata(in: 0..<16)
        let storedVerify = payload.subdata(in: 16..<18)
        let ciphertext = payload.subdata(in: 18..<(payload.count - 10))
        let storedMAC = payload.subdata(in: (payload.count - 10)..<payload.count)

        let derived = try pbkdf2SHA1(password: Data(passphrase.utf8), salt: salt, iterations: 1000, keyLength: 66)
        let encKey = derived.subdata(in: 0..<32)
        let hmacKey = derived.subdata(in: 32..<64)
        let pwdVerify = derived.subdata(in: 64..<66)

        guard constantTimeEqual(storedVerify, pwdVerify) else {
            throw BareCryptError.authenticationFailed
        }

        let computedMAC = Data(hmacSHA1(data: ciphertext, key: hmacKey).prefix(10))
        guard constantTimeEqual(storedMAC, computedMAC) else {
            throw BareCryptError.authenticationFailed
        }

        return try winZipAESCTR(data: ciphertext, key: encKey)
    }

    private static func winZipAESCTR(data: Data, key: Data) throws -> Data {
        if data.isEmpty { return Data() }
        var cryptor: CCCryptorRef?
        let status = key.withUnsafeBytes { keyPtr in
            CCCryptorCreate(
                CCOperation(kCCEncrypt),
                CCAlgorithm(kCCAlgorithmAES),
                CCOptions(kCCOptionECBMode),
                keyPtr.baseAddress,
                key.count,
                nil,
                &cryptor
            )
        }
        guard status == kCCSuccess, let cryptorRef = cryptor else {
            throw BareCryptError.ioError("Failed to initialize AES-256 CTR cryptor.")
        }
        defer { CCCryptorRelease(cryptorRef) }

        var output = Data(count: data.count)
        var counterBlock = [UInt8](repeating: 0, count: 16)
        var keystreamBlock = [UInt8](repeating: 0, count: 16)

        try data.withUnsafeBytes { inRaw in
            let inBytes = inRaw.bindMemory(to: UInt8.self)
            try output.withUnsafeMutableBytes { outRaw in
                let outBytes = outRaw.bindMemory(to: UInt8.self)
                var offset = 0
                var counter: UInt64 = 1

                while offset < data.count {
                    var le = counter.littleEndian
                    withUnsafeBytes(of: &le) { ptr in
                        for i in 0..<8 { counterBlock[i] = ptr[i] }
                    }
                    var moved = 0
                    let s = CCCryptorUpdate(cryptorRef, &counterBlock, 16, &keystreamBlock, 16, &moved)
                    guard s == kCCSuccess && moved == 16 else {
                        throw BareCryptError.ioError("AES-CTR block encryption failed.")
                    }

                    let blockLen = min(16, data.count - offset)
                    for i in 0..<blockLen {
                        outBytes[offset + i] = inBytes[offset + i] ^ keystreamBlock[i]
                    }
                    offset += blockLen
                    counter += 1
                }
            }
        }
        return output
    }

    private static func pbkdf2SHA1(password: Data, salt: Data, iterations: UInt32, keyLength: Int) throws -> Data {
        var derived = Data(repeating: 0, count: keyLength)
        let status = derived.withUnsafeMutableBytes { derivedPtr in
            password.withUnsafeBytes { passPtr in
                salt.withUnsafeBytes { saltPtr in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passPtr.bindMemory(to: Int8.self).baseAddress,
                        password.count,
                        saltPtr.bindMemory(to: UInt8.self).baseAddress,
                        salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1),
                        iterations,
                        derivedPtr.bindMemory(to: UInt8.self).baseAddress,
                        keyLength
                    )
                }
            }
        }
        guard status == kCCSuccess else {
            throw BareCryptError.ioError("PBKDF2-SHA1 failed.")
        }
        return derived
    }

    private static func hmacSHA1(data: Data, key: Data) -> Data {
        var mac = Data(repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
        mac.withUnsafeMutableBytes { macPtr in
            key.withUnsafeBytes { keyPtr in
                data.withUnsafeBytes { dataPtr in
                    CCHmac(
                        CCHmacAlgorithm(kCCHmacAlgSHA1),
                        keyPtr.baseAddress,
                        key.count,
                        dataPtr.baseAddress,
                        data.count,
                        macPtr.baseAddress
                    )
                }
            }
        }
        return mac
    }

    private static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for (x, y) in zip(a, b) {
            diff |= x ^ y
        }
        return diff == 0
    }

    // MARK: - Raw Deflate / Inflate via built-in zlib

    private static func compressIfSmaller(_ data: Data) throws -> (Data, UInt16) {
        if data.isEmpty { return (data, storeMethod) }
        let compressed = try rawDeflate(data)
        if compressed.count < data.count {
            return (compressed, deflateMethod)
        }
        return (data, storeMethod)
    }

    private static func rawDeflate(_ data: Data) throws -> Data {
        var stream = z_stream()
        let initStatus = deflateInit2_(
            &stream,
            Z_DEFAULT_COMPRESSION,
            Z_DEFLATED,
            -MAX_WBITS,
            8,
            Z_DEFAULT_STRATEGY,
            ZLIB_VERSION,
            Int32(MemoryLayout<z_stream>.size)
        )
        guard initStatus == Z_OK else {
            throw BareCryptError.ioError("zlib deflateInit2 failed.")
        }
        defer { deflateEnd(&stream) }

        var output = Data()
        let chunkSize = 64 * 1024
        var buffer = [UInt8](repeating: 0, count: chunkSize)

        try data.withUnsafeBytes { inPtr in
            stream.next_in = UnsafeMutablePointer<Bytef>(mutating: inPtr.bindMemory(to: Bytef.self).baseAddress)
            stream.avail_in = uInt(data.count)

            repeat {
                let status: Int32 = buffer.withUnsafeMutableBytes { outPtr in
                    stream.next_out = outPtr.bindMemory(to: Bytef.self).baseAddress
                    stream.avail_out = uInt(chunkSize)
                    return deflate(&stream, Z_FINISH)
                }
                let produced = chunkSize - Int(stream.avail_out)
                if produced > 0 {
                    output.append(contentsOf: buffer[0..<produced])
                }
                if status == Z_STREAM_END { break }
                if status != Z_OK && status != Z_BUF_ERROR {
                    throw BareCryptError.ioError("zlib deflate failed with code \(status).")
                }
            } while stream.avail_out == 0
        }
        return output
    }

    private static func rawInflate(_ data: Data) throws -> Data {
        if data.isEmpty { return Data() }
        var stream = z_stream()
        let initStatus = inflateInit2_(&stream, -MAX_WBITS, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size))
        guard initStatus == Z_OK else {
            throw BareCryptError.ioError("zlib inflateInit2 failed.")
        }
        defer { inflateEnd(&stream) }

        var output = Data()
        let chunkSize = 64 * 1024
        var buffer = [UInt8](repeating: 0, count: chunkSize)

        try data.withUnsafeBytes { inPtr in
            stream.next_in = UnsafeMutablePointer<Bytef>(mutating: inPtr.bindMemory(to: Bytef.self).baseAddress)
            stream.avail_in = uInt(data.count)

            while true {
                let status: Int32 = buffer.withUnsafeMutableBytes { outPtr in
                    stream.next_out = outPtr.bindMemory(to: Bytef.self).baseAddress
                    stream.avail_out = uInt(chunkSize)
                    return inflate(&stream, Z_NO_FLUSH)
                }
                let produced = chunkSize - Int(stream.avail_out)
                if produced > 0 {
                    output.append(contentsOf: buffer[0..<produced])
                }
                if status == Z_STREAM_END { break }
                if status != Z_OK {
                    throw BareCryptError.invalidFormat("zlib inflate failed with code \(status).")
                }
            }
        }
        return output
    }

    // MARK: - ZIP Structure Builders & Parsers

    private static func collectItems(from urls: [URL]) throws -> [ArchiveItem] {
        let fm = FileManager.default
        var items: [ArchiveItem] = []

        for url in urls {
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: url.path, isDirectory: &isDir) else { continue }
            let rootName = url.lastPathComponent

            if isDir.boolValue {
                items.append(ArchiveItem(relativePath: rootName + "/", isDirectory: true, fileURL: nil))
                if let enumerator = fm.enumerator(
                    at: url,
                    includingPropertiesForKeys: [.isDirectoryKey],
                    options: [.skipsPackageDescendants]
                ) {
                    let basePath = url.standardizedFileURL.path
                    for case let childURL as URL in enumerator {
                        let childPath = childURL.standardizedFileURL.path
                        let relSuffix = String(childPath.dropFirst(basePath.count)).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
                        if relSuffix.isEmpty { continue }
                        let values = try childURL.resourceValues(forKeys: [.isDirectoryKey])
                        let isSubDir = values.isDirectory ?? false
                        let rel = rootName + "/" + relSuffix + (isSubDir ? "/" : "")
                        items.append(ArchiveItem(relativePath: rel, isDirectory: isSubDir, fileURL: isSubDir ? nil : childURL))
                    }
                }
            } else {
                items.append(ArchiveItem(relativePath: rootName, isDirectory: false, fileURL: url))
            }
        }
        return items
    }

    private static func buildAESExtraField(actualCompression: UInt16) -> Data {
        var d = Data()
        d.appendLE(aesExtraID)          // Header ID 0x9901
        d.appendLE(UInt16(7))           // Data size = 7
        d.appendLE(UInt16(2))           // AE-2
        d.append(contentsOf: [0x41, 0x45]) // "AE"
        d.append(UInt8(3))              // AES-256
        d.appendLE(actualCompression)   // 8 = Deflate, 0 = Store
        return d
    }

    private static func buildLocalHeader(
        nameData: Data,
        compressionMethod: UInt16,
        flags: UInt16,
        compressedSize: UInt32,
        uncompressedSize: UInt32,
        extraField: Data
    ) -> Data {
        var d = Data()
        d.appendLE(localHeaderSig)
        d.appendLE(UInt16(51)) // Version needed (5.1 for AES)
        d.appendLE(flags)
        d.appendLE(compressionMethod)
        d.appendLE(UInt16(0)) // Mod time
        d.appendLE(UInt16(0)) // Mod date
        d.appendLE(UInt32(0)) // CRC-32 = 0 for AE-2
        d.appendLE(compressedSize)
        d.appendLE(uncompressedSize)
        d.appendLE(UInt16(nameData.count))
        d.appendLE(UInt16(extraField.count))
        d.append(nameData)
        d.append(extraField)
        return d
    }

    private static func buildCentralHeader(_ rec: CentralRecord) -> Data {
        var d = Data()
        d.appendLE(centralHeaderSig)
        d.appendLE(UInt16(51)) // Version made by
        d.appendLE(UInt16(51)) // Version needed
        d.appendLE(rec.generalFlags)
        d.appendLE(rec.compressionMethod)
        d.appendLE(UInt16(0)) // Mod time
        d.appendLE(UInt16(0)) // Mod date
        d.appendLE(UInt32(0)) // CRC-32 = 0 for AE-2
        d.appendLE(rec.compressedSize)
        d.appendLE(rec.uncompressedSize)
        d.appendLE(UInt16(rec.nameData.count))
        d.appendLE(UInt16(rec.extraField.count))
        d.appendLE(UInt16(0)) // Comment len
        d.appendLE(UInt16(0)) // Disk start
        d.appendLE(UInt16(0)) // Internal attrs
        d.appendLE(UInt32(rec.isDirectory ? 0x10 : 0)) // External attrs
        d.appendLE(rec.localHeaderOffset)
        d.append(rec.nameData)
        d.append(rec.extraField)
        return d
    }

    private static func buildEOCD(entryCount: UInt16, centralDirSize: UInt32, centralDirOffset: UInt32) -> Data {
        var d = Data()
        d.appendLE(eocdSig)
        d.appendLE(UInt16(0))
        d.appendLE(UInt16(0))
        d.appendLE(entryCount)
        d.appendLE(entryCount)
        d.appendLE(centralDirSize)
        d.appendLE(centralDirOffset)
        d.appendLE(UInt16(0))
        return d
    }

    private struct ParsedZipEntry {
        let name: String
        let flags: UInt16
        let compressionMethod: UInt16
        let actualCompression: UInt16
        let compressedSize: UInt32
        let localHeaderOffset: UInt32
    }

    private static func parseCentralDirectory(_ data: Data) throws -> [ParsedZipEntry] {
        guard data.count >= 22 else {
            throw BareCryptError.invalidFormat("File is too small to be a ZIP archive.")
        }
        let searchMin = max(0, data.count - 65557)
        var eocdOffset: Int?
        var pos = data.count - 22
        while pos >= searchMin {
            if data.readLE32(at: pos) == eocdSig {
                eocdOffset = pos
                break
            }
            pos -= 1
        }
        guard let eocd = eocdOffset else {
            throw BareCryptError.invalidFormat("Missing ZIP end-of-central-directory record.")
        }

        let entryCount = Int(data.readLE16(at: eocd + 10))
        let cdOffset = Int(data.readLE32(at: eocd + 16))
        var cursor = cdOffset
        var entries: [ParsedZipEntry] = []

        for _ in 0..<entryCount {
            guard cursor + 46 <= data.count, data.readLE32(at: cursor) == centralHeaderSig else {
                throw BareCryptError.invalidFormat("Corrupted ZIP central directory.")
            }
            let flags = data.readLE16(at: cursor + 8)
            let method = data.readLE16(at: cursor + 10)
            let compSize = data.readLE32(at: cursor + 20)
            let nameLen = Int(data.readLE16(at: cursor + 28))
            let extraLen = Int(data.readLE16(at: cursor + 30))
            let commentLen = Int(data.readLE16(at: cursor + 32))
            let localOffset = data.readLE32(at: cursor + 42)

            let nameStart = cursor + 46
            let extraStart = nameStart + nameLen
            let nextCursor = extraStart + extraLen + commentLen
            guard nextCursor <= data.count else {
                throw BareCryptError.invalidFormat("Truncated ZIP central directory entry.")
            }

            let nameData = data.subdata(in: nameStart..<extraStart)
            let name = String(data: nameData, encoding: .utf8) ?? String(decoding: nameData, as: UTF8.self)
            let extraData = data.subdata(in: extraStart..<(extraStart + extraLen))
            let actualCompression = parseAESActualCompression(extraData) ?? method

            entries.append(
                ParsedZipEntry(
                    name: name,
                    flags: flags,
                    compressionMethod: method,
                    actualCompression: actualCompression,
                    compressedSize: compSize,
                    localHeaderOffset: localOffset
                )
            )
            cursor = nextCursor
        }
        return entries
    }

    private static func locateEntryDataOffset(zipData: Data, localHeaderOffset: UInt32) throws -> Int {
        let base = Int(localHeaderOffset)
        guard base + 30 <= zipData.count, zipData.readLE32(at: base) == localHeaderSig else {
            throw BareCryptError.invalidFormat("Invalid ZIP local file header.")
        }
        let nameLen = Int(zipData.readLE16(at: base + 26))
        let extraLen = Int(zipData.readLE16(at: base + 28))
        return base + 30 + nameLen + extraLen
    }

    private static func parseAESActualCompression(_ extra: Data) -> UInt16? {
        var i = 0
        while i + 4 <= extra.count {
            let headerID = extra.readLE16(at: i)
            let size = Int(extra.readLE16(at: i + 2))
            if headerID == aesExtraID && size >= 7 && i + 4 + size <= extra.count {
                return extra.readLE16(at: i + 4 + 5)
            }
            i += 4 + size
        }
        return nil
    }
}

private extension Data {
    mutating func appendLE(_ value: UInt16) {
        var v = value.littleEndian
        Swift.withUnsafeBytes(of: &v) { append(contentsOf: $0) }
    }

    mutating func appendLE(_ value: UInt32) {
        var v = value.littleEndian
        Swift.withUnsafeBytes(of: &v) { append(contentsOf: $0) }
    }

    func readLE16(at offset: Int) -> UInt16 {
        UInt16(self[offset]) | (UInt16(self[offset + 1]) << 8)
    }

    func readLE32(at offset: Int) -> UInt32 {
        UInt32(self[offset])
            | (UInt32(self[offset + 1]) << 8)
            | (UInt32(self[offset + 2]) << 16)
            | (UInt32(self[offset + 3]) << 24)
    }
}
