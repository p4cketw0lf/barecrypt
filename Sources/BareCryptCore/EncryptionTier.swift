import Foundation

public enum OperationMode: String, CaseIterable, Identifiable, Sendable {
    case encrypt = "Encrypt"
    case decrypt = "Decrypt"

    public var id: String { rawValue }
}

public enum EncryptionTier: String, CaseIterable, Identifiable, Sendable {
    case aesZip = "aes_zip"
    case macDMG = "mac_dmg"
    case opensslTar = "openssl_tar"
    case agePassphrase = "age_passphrase"
    case agePostQuantum = "age_post_quantum"

    public var id: String { rawValue }

    public var levelNumber: Int {
        switch self {
        case .aesZip: return 1
        case .macDMG: return 2
        case .opensslTar: return 3
        case .agePassphrase: return 4
        case .agePostQuantum: return 5
        }
    }

    public var title: String {
        switch self {
        case .aesZip: return "Compatible ZIP (AES-256)"
        case .macDMG: return "Mac-Native Vault (DMG)"
        case .opensslTar: return "Standard OpenSSL"
        case .agePassphrase: return "Strong Modern (age)"
        case .agePostQuantum: return "Post-Quantum Key File"
        }
    }

    public var shortLabel: String {
        switch self {
        case .aesZip: return "1. ZIP"
        case .macDMG: return "2. DMG"
        case .opensslTar: return "3. OpenSSL"
        case .agePassphrase: return "4. Modern"
        case .agePostQuantum: return "5. Post-Quantum"
        }
    }

    public var badgeText: String {
        switch self {
        case .aesZip: return "Cross-Platform"
        case .macDMG: return "Mac Built-In"
        case .opensslTar: return "Universal CLI"
        case .agePassphrase: return "Recommended"
        case .agePostQuantum: return "Quantum-Safe Key"
        }
    }

    public var summary: String {
        switch self {
        case .aesZip:
            return "Standard AES-256 encrypted ZIP (WinZip AE-2). Easy to open on Windows, Linux, and macOS."
        case .macDMG:
            return "Native macOS AES-256 encrypted disk image. Double-click on any Mac to unlock without extra apps."
        case .opensslTar:
            return "OpenSSL AES-256-CBC with PBKDF2 wrapping a tar archive. Hides filenames and works with built-in macOS/Linux tools."
        case .agePassphrase:
            return "Modern ChaCha20-Poly1305 authenticated encryption with scrypt (age v1 spec). Tamper-proof, hides filenames, and 256-bit quantum-resistant."
        case .agePostQuantum:
            return "Hybrid ML-KEM-768 + X25519 post-quantum key file encryption (age v1.3 spec) using Apple CryptoKit. Protects against future quantum attacks."
        }
    }

    public var tooltipHelp: String {
        switch self {
        case .aesZip:
            return "Best for sharing with Windows or Linux users who have 7-Zip, Keka, or WinZip. Trade-off: ZIP headers still list filenames inside the archive."
        case .macDMG:
            return "Best for Mac-to-Mac sharing or local storage. Any Mac can open it by double-clicking, with no software required. Not ideal for Windows users."
        case .opensslTar:
            return "Hides all filenames and folder structure inside an encrypted tar stream. Can be decrypted on any Mac or Linux Terminal using the built-in openssl command."
        case .agePassphrase:
            return "Best everyday choice. Uses authenticated encryption (detects any file tampering), hides filenames, and 256-bit ChaCha20 is already resistant to quantum computers."
        case .agePostQuantum:
            return "Uses a standard post-quantum key file (NIST FIPS 203 ML-KEM-768 + X25519) instead of a password. Ideal for long-term backups against 'harvest now, decrypt later' threats."
        }
    }

    public var standardReference: String {
        switch self {
        case .aesZip: return "WinZip AE-2 (AES-256-CTR + HMAC-SHA1 + PBKDF2)"
        case .macDMG: return "Apple APFS Encrypted Disk Image (AES-256 via hdiutil)"
        case .opensslTar: return "OpenSSL enc AES-256-CBC + PBKDF2-HMAC-SHA256 + POSIX tar"
        case .agePassphrase: return "age-encryption.org/v1 (scrypt + ChaCha20-Poly1305)"
        case .agePostQuantum: return "age-encryption.org/v1 mlkem768x25519 (HPKE X-Wing ML-KEM-768 + X25519)"
        }
    }

    public var hidesFilenames: Bool {
        self != .aesZip
    }

    public var requiresKeyFile: Bool {
        self == .agePostQuantum
    }

    public var fileExtension: String {
        switch self {
        case .aesZip: return "zip"
        case .macDMG: return "dmg"
        case .opensslTar: return "tar.enc"
        case .agePassphrase: return "tar.age"
        case .agePostQuantum: return "tar.age"
        }
    }

    public func manualDecryptCommand(fileName: String, keyFileName: String? = nil) -> String {
        let escaped = shellEscape(fileName)
        switch self {
        case .aesZip:
            return "7z x \(escaped)   # or open with Keka / The Unarchiver / WinZip"
        case .macDMG:
            return "open \(escaped)   # double-click in Finder on any Mac"
        case .opensslTar:
            return "openssl enc -d -aes-256-cbc -pbkdf2 -in \(escaped) | tar -xf -"
        case .agePassphrase:
            return "age -d \(escaped) | tar -xf -"
        case .agePostQuantum:
            let key = shellEscape(keyFileName ?? "barecrypt-pq-key.txt")
            return "age -d -i \(key) \(escaped) | tar -xf -"
        }
    }

    public static func detectTier(for url: URL) -> EncryptionTier? {
        let lower = url.lastPathComponent.lowercased()
        if lower.hasSuffix(".tar.age") || lower.hasSuffix(".age") {
            return .agePassphrase
        }
        if lower.hasSuffix(".tar.enc") || lower.hasSuffix(".enc") {
            return .opensslTar
        }
        if lower.hasSuffix(".zip") {
            return .aesZip
        }
        if lower.hasSuffix(".dmg") {
            return .macDMG
        }
        return nil
    }

    private func shellEscape(_ value: String) -> String {
        let safe = value.replacingOccurrences(of: "'", with: "'\\''")
        return "'\(safe)'"
    }
}

public enum BareCryptError: LocalizedError, Sendable {
    case noInputFiles
    case emptyPassphrase
    case missingKeyFile
    case invalidKeyFile(String)
    case invalidFormat(String)
    case authenticationFailed
    case cancelled
    case processFailed(String)
    case unsafeArchivePath(String)
    case ioError(String)

    public var errorDescription: String? {
        switch self {
        case .noInputFiles:
            return "Please add at least one file or folder first."
        case .emptyPassphrase:
            return "Please enter a passphrase."
        case .missingKeyFile:
            return "Please create or select a Post-Quantum key file."
        case .invalidKeyFile(let msg):
            return "Invalid key file: \(msg)"
        case .invalidFormat(let msg):
            return "Unsupported or corrupted file format: \(msg)"
        case .authenticationFailed:
            return "Decryption failed. The passphrase or key file is incorrect, or the file was modified."
        case .cancelled:
            return "Operation was cancelled."
        case .processFailed(let msg):
            return "System tool failed: \(msg)"
        case .unsafeArchivePath(let path):
            return "Blocked unsafe path inside archive: \(path)"
        case .ioError(let msg):
            return "File error: \(msg)"
        }
    }
}
