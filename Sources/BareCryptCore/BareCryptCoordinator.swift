import Foundation

public struct OperationResult: Sendable {
    public let outputURLs: [URL]
    public let tierUsed: EncryptionTier
    public let mode: OperationMode
    public let manualDecryptCommand: String?

    public init(
        outputURLs: [URL],
        tierUsed: EncryptionTier,
        mode: OperationMode,
        manualDecryptCommand: String?
    ) {
        self.outputURLs = outputURLs
        self.tierUsed = tierUsed
        self.mode = mode
        self.manualDecryptCommand = manualDecryptCommand
    }
}

public enum BareCryptCoordinator {
    /// Encrypts one or more files/folders using the chosen open-standard tier.
    public static func encrypt(
        inputURLs: [URL],
        outputDirectory: URL,
        archiveBaseName: String?,
        combineIntoOne: Bool,
        tier: EncryptionTier,
        passphrase: String,
        keyFileURL: URL?,
        trashOriginals: Bool,
        progress: (@Sendable (Double, String) -> Void)? = nil
    ) throws -> OperationResult {
        guard !inputURLs.isEmpty else { throw BareCryptError.noInputFiles }

        let groups: [[URL]] = combineIntoOne ? [inputURLs] : inputURLs.map { [$0] }
        var producedURLs: [URL] = []

        for (idx, group) in groups.enumerated() {
            try Task.checkCancellation()
            let baseProgress = Double(idx) / Double(groups.count)
            let span = 1.0 / Double(groups.count)

            let defaultBase: String
            if group.count == 1 {
                defaultBase = group[0].lastPathComponent
            } else {
                defaultBase = (archiveBaseName?.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap { $0.isEmpty ? nil : $0 }
                    ?? "BareCrypt-Archive"
            }

            let outURL = uniqueFileURL(
                in: outputDirectory,
                baseName: defaultBase,
                extensionName: tier.fileExtension
            )

            let subProgress: @Sendable (Double) -> Void = { fraction in
                progress?(baseProgress + fraction * span, "Encrypting \(defaultBase)...")
            }

            switch tier {
            case .aesZip:
                try WinZipAESEngine.encrypt(
                    inputURLs: group,
                    outputURL: outURL,
                    passphrase: passphrase,
                    progress: subProgress
                )

            case .macDMG:
                try DMGEngine.encrypt(
                    inputURLs: group,
                    outputURL: outURL,
                    volumeName: defaultBase,
                    passphrase: passphrase,
                    progress: subProgress
                )

            case .opensslTar:
                let tempTar = FileManager.default.temporaryDirectory
                    .appendingPathComponent("BareCrypt-\(UUID().uuidString).tar")
                defer { try? FileManager.default.removeItem(at: tempTar) }
                progress?(baseProgress + 0.1 * span, "Archiving files...")
                try TarArchiver.createTar(from: group, outputTarURL: tempTar)
                try OpenSSLEngine.encrypt(
                    inputURL: tempTar,
                    outputURL: outURL,
                    passphrase: passphrase,
                    progress: { p in subProgress(0.2 + p * 0.8) }
                )

            case .agePassphrase:
                let tempTar = FileManager.default.temporaryDirectory
                    .appendingPathComponent("BareCrypt-\(UUID().uuidString).tar")
                defer { try? FileManager.default.removeItem(at: tempTar) }
                progress?(baseProgress + 0.1 * span, "Archiving files...")
                try TarArchiver.createTar(from: group, outputTarURL: tempTar)
                try AgeEngine.encryptWithPassphrase(
                    inputURL: tempTar,
                    outputURL: outURL,
                    passphrase: passphrase,
                    progress: { p in subProgress(0.2 + p * 0.8) }
                )

            case .agePostQuantum:
                guard let keyURL = keyFileURL else { throw BareCryptError.missingKeyFile }
                let (publicKey, _) = try AgeEngine.parsePostQuantumKeyFile(at: keyURL)
                let tempTar = FileManager.default.temporaryDirectory
                    .appendingPathComponent("BareCrypt-\(UUID().uuidString).tar")
                defer { try? FileManager.default.removeItem(at: tempTar) }
                progress?(baseProgress + 0.1 * span, "Archiving files...")
                try TarArchiver.createTar(from: group, outputTarURL: tempTar)
                try AgeEngine.encryptWithPostQuantumKey(
                    inputURL: tempTar,
                    outputURL: outURL,
                    publicKey: publicKey,
                    progress: { p in subProgress(0.2 + p * 0.8) }
                )
            }

            producedURLs.append(outURL)
        }

        if trashOriginals {
            for item in inputURLs {
                try? FileManager.default.trashItem(at: item, resultingItemURL: nil)
            }
        }

        progress?(1.0, "Encryption complete.")
        let command = producedURLs.first.map {
            tier.manualDecryptCommand(fileName: $0.lastPathComponent, keyFileName: keyFileURL?.lastPathComponent)
        }
        return OperationResult(
            outputURLs: producedURLs,
            tierUsed: tier,
            mode: .encrypt,
            manualDecryptCommand: command
        )
    }

    /// Decrypts one or more encrypted files, automatically detecting the open-standard format.
    public static func decrypt(
        inputURLs: [URL],
        outputDirectory: URL,
        passphrase: String,
        keyFileURL: URL?,
        progress: (@Sendable (Double, String) -> Void)? = nil
    ) throws -> OperationResult {
        guard !inputURLs.isEmpty else { throw BareCryptError.noInputFiles }

        var producedURLs: [URL] = []
        var lastTier: EncryptionTier = .agePassphrase

        for (idx, fileURL) in inputURLs.enumerated() {
            try Task.checkCancellation()
            let baseProgress = Double(idx) / Double(inputURLs.count)
            let span = 1.0 / Double(inputURLs.count)
            let subProgress: @Sendable (Double) -> Void = { p in
                progress?(baseProgress + p * span, "Decrypting \(fileURL.lastPathComponent)...")
            }

            let tier = detectDecryptTier(for: fileURL)
            lastTier = tier

            let folderName = strippedOutputName(for: fileURL)
            let destFolder = uniqueDirectoryURL(in: outputDirectory, preferredName: folderName)

            switch tier {
            case .aesZip:
                let out = try WinZipAESEngine.decrypt(
                    inputURL: fileURL,
                    destinationFolder: destFolder,
                    passphrase: passphrase,
                    progress: subProgress
                )
                producedURLs.append(out)

            case .macDMG:
                let out = try DMGEngine.decrypt(
                    inputURL: fileURL,
                    destinationFolder: destFolder,
                    passphrase: passphrase,
                    progress: subProgress
                )
                producedURLs.append(out)

            case .opensslTar:
                let tempPayload = FileManager.default.temporaryDirectory
                    .appendingPathComponent("BareCrypt-Dec-\(UUID().uuidString)")
                defer { try? FileManager.default.removeItem(at: tempPayload) }

                try OpenSSLEngine.decrypt(
                    inputURL: fileURL,
                    outputURL: tempPayload,
                    passphrase: passphrase,
                    progress: { p in subProgress(p * 0.85) }
                )
                let finalURL = try unpackOrMoveDecryptedPayload(
                    tempPayload: tempPayload,
                    originalEncryptedURL: fileURL,
                    outputDirectory: outputDirectory,
                    preferredFolder: destFolder
                )
                producedURLs.append(finalURL)

            case .agePassphrase:
                let tempPayload = FileManager.default.temporaryDirectory
                    .appendingPathComponent("BareCrypt-Dec-\(UUID().uuidString)")
                defer { try? FileManager.default.removeItem(at: tempPayload) }

                try AgeEngine.decryptWithPassphrase(
                    inputURL: fileURL,
                    outputURL: tempPayload,
                    passphrase: passphrase,
                    progress: { p in subProgress(p * 0.85) }
                )
                let finalURL = try unpackOrMoveDecryptedPayload(
                    tempPayload: tempPayload,
                    originalEncryptedURL: fileURL,
                    outputDirectory: outputDirectory,
                    preferredFolder: destFolder
                )
                producedURLs.append(finalURL)

            case .agePostQuantum:
                guard let keyURL = keyFileURL else { throw BareCryptError.missingKeyFile }
                let (_, privKey) = try AgeEngine.parsePostQuantumKeyFile(at: keyURL)
                guard let privateKey = privKey else {
                    throw BareCryptError.invalidKeyFile("This file only contains a public key. Decryption requires the secret key file (AGE-SECRET-KEY-PQ-1...).")
                }

                let tempPayload = FileManager.default.temporaryDirectory
                    .appendingPathComponent("BareCrypt-Dec-\(UUID().uuidString)")
                defer { try? FileManager.default.removeItem(at: tempPayload) }

                try AgeEngine.decryptWithPostQuantumKey(
                    inputURL: fileURL,
                    outputURL: tempPayload,
                    privateKey: privateKey,
                    progress: { p in subProgress(p * 0.85) }
                )
                let finalURL = try unpackOrMoveDecryptedPayload(
                    tempPayload: tempPayload,
                    originalEncryptedURL: fileURL,
                    outputDirectory: outputDirectory,
                    preferredFolder: destFolder
                )
                producedURLs.append(finalURL)
            }
        }

        progress?(1.0, "Decryption complete.")
        return OperationResult(
            outputURLs: producedURLs,
            tierUsed: lastTier,
            mode: .decrypt,
            manualDecryptCommand: nil
        )
    }

    public static func detectDecryptTier(for url: URL) -> EncryptionTier {
        if let kind = AgeEngine.inspectStanzaKind(at: url) {
            switch kind {
            case .mlkem768x25519: return .agePostQuantum
            case .scrypt, .unknown: return .agePassphrase
            }
        }
        return EncryptionTier.detectTier(for: url) ?? .agePassphrase
    }

    private static func unpackOrMoveDecryptedPayload(
        tempPayload: URL,
        originalEncryptedURL: URL,
        outputDirectory: URL,
        preferredFolder: URL
    ) throws -> URL {
        if TarArchiver.isTarArchive(tempPayload) {
            try TarArchiver.extractTar(at: tempPayload, to: preferredFolder)
            return preferredFolder
        }
        // Single raw file encrypted without tar wrapper (e.g. from external CLI)
        let stripped = strippedOutputName(for: originalEncryptedURL)
        let dest = uniqueRawURL(in: outputDirectory, preferredName: stripped)
        try FileManager.default.moveItem(at: tempPayload, to: dest)
        return dest
    }

    private static func strippedOutputName(for url: URL) -> String {
        let name = url.lastPathComponent
        let lower = name.lowercased()
        for suffix in [".tar.age", ".tar.enc", ".age", ".enc", ".zip", ".dmg"] {
            if lower.hasSuffix(suffix) {
                let end = name.index(name.endIndex, offsetBy: -suffix.count)
                let trimmed = String(name[..<end])
                return trimmed.isEmpty ? "Decrypted" : trimmed
            }
        }
        return name + "-Decrypted"
    }

    private static func uniqueFileURL(in directory: URL, baseName: String, extensionName: String) -> URL {
        let fm = FileManager.default
        var candidate = directory.appendingPathComponent("\(baseName).\(extensionName)")
        var counter = 2
        while fm.fileExists(atPath: candidate.path) {
            candidate = directory.appendingPathComponent("\(baseName)-\(counter).\(extensionName)")
            counter += 1
        }
        return candidate
    }

    private static func uniqueDirectoryURL(in directory: URL, preferredName: String) -> URL {
        let fm = FileManager.default
        var candidate = directory.appendingPathComponent(preferredName)
        var counter = 2
        while fm.fileExists(atPath: candidate.path) {
            candidate = directory.appendingPathComponent("\(preferredName)-\(counter)")
            counter += 1
        }
        return candidate
    }

    private static func uniqueRawURL(in directory: URL, preferredName: String) -> URL {
        let fm = FileManager.default
        var candidate = directory.appendingPathComponent(preferredName)
        var counter = 2
        while fm.fileExists(atPath: candidate.path) {
            let ext = (preferredName as NSString).pathExtension
            let base = (preferredName as NSString).deletingPathExtension
            let name = ext.isEmpty ? "\(base)-\(counter)" : "\(base)-\(counter).\(ext)"
            candidate = directory.appendingPathComponent(name)
            counter += 1
        }
        return candidate
    }
}
