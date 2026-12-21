import Foundation
import Testing
@testable import BareCryptCore

@Suite("BareCryptCore Encryption & Open-Standard Interoperability Tests")
struct BareCryptCoreTests {
    private func makeTempFixture() throws -> (root: URL, fileA: URL, folderB: URL, nestedFile: URL) {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("BareCryptTest-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)

        let fileA = root.appendingPathComponent("hello.txt")
        try Data("Hello BareCrypt! Top secret message 12345.".utf8).write(to: fileA)

        let folderB = root.appendingPathComponent("Photos")
        try FileManager.default.createDirectory(at: folderB, withIntermediateDirectories: true)
        let nestedFile = folderB.appendingPathComponent("note.md")
        try Data("# Nested Folder File\nQuantum-ready open standards.\n".utf8).write(to: nestedFile)

        return (root, fileA, folderB, nestedFile)
    }

    @Test("Tier 1: WinZip AE-2 AES-256 ZIP round-trip with mixed files and folders")
    func testWinZipAESRoundTrip() throws {
        let fx = try makeTempFixture()
        defer { try? FileManager.default.removeItem(at: fx.root) }

        let outDir = fx.root.appendingPathComponent("out")
        let decDir = fx.root.appendingPathComponent("dec")
        try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)

        let result = try BareCryptCoordinator.encrypt(
            inputURLs: [fx.fileA, fx.folderB],
            outputDirectory: outDir,
            archiveBaseName: "Bundle",
            combineIntoOne: true,
            tier: .aesZip,
            passphrase: "correct-horse-battery-staple",
            keyFileURL: nil,
            trashOriginals: false
        )

        #expect(result.outputURLs.count == 1)
        let zipURL = result.outputURLs[0]
        #expect(zipURL.pathExtension == "zip")

        // Wrong passphrase must fail
        #expect(throws: BareCryptError.self) {
            _ = try BareCryptCoordinator.decrypt(
                inputURLs: [zipURL],
                outputDirectory: decDir,
                passphrase: "wrong-password",
                keyFileURL: nil
            )
        }

        // Correct passphrase restores both file and nested folder
        let decResult = try BareCryptCoordinator.decrypt(
            inputURLs: [zipURL],
            outputDirectory: decDir,
            passphrase: "correct-horse-battery-staple",
            keyFileURL: nil
        )
        let restoredFolder = decResult.outputURLs[0]
        let restoredA = try String(contentsOf: restoredFolder.appendingPathComponent("hello.txt"), encoding: .utf8)
        let restoredNested = try String(contentsOf: restoredFolder.appendingPathComponent("Photos/note.md"), encoding: .utf8)

        #expect(restoredA == "Hello BareCrypt! Top secret message 12345.")
        #expect(restoredNested.contains("Quantum-ready open standards."))
    }

    @Test("Tier 2: Mac-Native AES-256 DMG round-trip")
    func testDMGRoundTrip() throws {
        let fx = try makeTempFixture()
        defer { try? FileManager.default.removeItem(at: fx.root) }

        let outDir = fx.root.appendingPathComponent("out")
        let decDir = fx.root.appendingPathComponent("dec")
        try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)

        let result = try BareCryptCoordinator.encrypt(
            inputURLs: [fx.fileA, fx.folderB],
            outputDirectory: outDir,
            archiveBaseName: "MyVault",
            combineIntoOne: true,
            tier: .macDMG,
            passphrase: "vault-pass-99",
            keyFileURL: nil,
            trashOriginals: false
        )

        let dmgURL = result.outputURLs[0]
        #expect(dmgURL.pathExtension == "dmg")

        let decResult = try BareCryptCoordinator.decrypt(
            inputURLs: [dmgURL],
            outputDirectory: decDir,
            passphrase: "vault-pass-99",
            keyFileURL: nil
        )
        let restored = decResult.outputURLs[0]
        let text = try String(contentsOf: restored.appendingPathComponent("hello.txt"), encoding: .utf8)
        #expect(text == "Hello BareCrypt! Top secret message 12345.")
    }

    @Test("Tier 3: OpenSSL AES-256-CBC + PBKDF2 round-trip and real CLI openssl interoperability")
    func testOpenSSLInteroperability() throws {
        let fx = try makeTempFixture()
        defer { try? FileManager.default.removeItem(at: fx.root) }

        let outDir = fx.root.appendingPathComponent("out")
        let decDir = fx.root.appendingPathComponent("dec")
        try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)

        let pass = "openssl-interop-passphrase!"
        let result = try BareCryptCoordinator.encrypt(
            inputURLs: [fx.fileA, fx.folderB],
            outputDirectory: outDir,
            archiveBaseName: "OpenSSLBundle",
            combineIntoOne: true,
            tier: .opensslTar,
            passphrase: pass,
            keyFileURL: nil,
            trashOriginals: false
        )
        let encURL = result.outputURLs[0]
        #expect(encURL.lastPathComponent.hasSuffix(".tar.enc"))

        // Verify decryption via external OpenSSL CLI (/opt/homebrew/bin/openssl or /usr/bin/openssl)
        let opensslPath = FileManager.default.fileExists(atPath: "/opt/homebrew/bin/openssl")
            ? "/opt/homebrew/bin/openssl"
            : "/usr/bin/openssl"
        let cliTarURL = fx.root.appendingPathComponent("cli-decrypted.tar")
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: opensslPath)
        proc.arguments = ["enc", "-d", "-aes-256-cbc", "-pbkdf2", "-pass", "pass:\(pass)", "-in", encURL.path, "-out", cliTarURL.path]
        try proc.run()
        proc.waitUntilExit()
        #expect(proc.terminationStatus == 0)
        #expect(TarArchiver.isTarArchive(cliTarURL))

        // Verify decryption via BareCrypt itself
        let decResult = try BareCryptCoordinator.decrypt(
            inputURLs: [encURL],
            outputDirectory: decDir,
            passphrase: pass,
            keyFileURL: nil
        )
        let restored = decResult.outputURLs[0]
        let text = try String(contentsOf: restored.appendingPathComponent("Photos/note.md"), encoding: .utf8)
        #expect(text.contains("Quantum-ready open standards."))
    }

    @Test("Tier 4: age Passphrase (scrypt + ChaCha20-Poly1305) round-trip and tamper detection")
    func testAgePassphraseRoundTrip() throws {
        let fx = try makeTempFixture()
        defer { try? FileManager.default.removeItem(at: fx.root) }

        let outDir = fx.root.appendingPathComponent("out")
        let decDir = fx.root.appendingPathComponent("dec")
        try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)

        let result = try BareCryptCoordinator.encrypt(
            inputURLs: [fx.fileA, fx.folderB],
            outputDirectory: outDir,
            archiveBaseName: "ModernArchive",
            combineIntoOne: true,
            tier: .agePassphrase,
            passphrase: "maple-harbor-river-stone-42",
            keyFileURL: nil,
            trashOriginals: false
        )
        let ageURL = result.outputURLs[0]
        #expect(AgeEngine.inspectStanzaKind(at: ageURL) == .scrypt)

        // Wrong password must fail
        #expect(throws: BareCryptError.self) {
            _ = try BareCryptCoordinator.decrypt(
                inputURLs: [ageURL],
                outputDirectory: decDir,
                passphrase: "not-the-right-password",
                keyFileURL: nil
            )
        }

        // Correct password succeeds
        let decResult = try BareCryptCoordinator.decrypt(
            inputURLs: [ageURL],
            outputDirectory: decDir,
            passphrase: "maple-harbor-river-stone-42",
            keyFileURL: nil
        )
        let restored = decResult.outputURLs[0]
        let text = try String(contentsOf: restored.appendingPathComponent("hello.txt"), encoding: .utf8)
        #expect(text == "Hello BareCrypt! Top secret message 12345.")

        // Flip a byte in ciphertext -> authenticated decryption must reject
        var tampered = try Data(contentsOf: ageURL)
        tampered[tampered.count - 1] ^= 0xFF
        let tamperedURL = outDir.appendingPathComponent("tampered.tar.age")
        try tampered.write(to: tamperedURL)
        #expect(throws: BareCryptError.self) {
            _ = try BareCryptCoordinator.decrypt(
                inputURLs: [tamperedURL],
                outputDirectory: decDir,
                passphrase: "maple-harbor-river-stone-42",
                keyFileURL: nil
            )
        }
    }

    @Test("Tier 5: age Post-Quantum Hybrid (ML-KEM-768 + X25519) key generation, round-trip, and wrong-key rejection")
    func testAgePostQuantumRoundTrip() throws {
        let fx = try makeTempFixture()
        defer { try? FileManager.default.removeItem(at: fx.root) }

        let keyPair = try AgeEngine.generatePostQuantumKeyPair()
        #expect(keyPair.publicKeyString.hasPrefix("age1pq1"))
        #expect(keyPair.secretKeyString.hasPrefix("AGE-SECRET-KEY-PQ-1"))

        let keyURL = fx.root.appendingPathComponent("my-pq-key.txt")
        try keyPair.keyFileContents.write(to: keyURL, atomically: true, encoding: .utf8)

        let otherKeyPair = try AgeEngine.generatePostQuantumKeyPair()
        let otherKeyURL = fx.root.appendingPathComponent("other-pq-key.txt")
        try otherKeyPair.keyFileContents.write(to: otherKeyURL, atomically: true, encoding: .utf8)

        let outDir = fx.root.appendingPathComponent("out")
        let decDir = fx.root.appendingPathComponent("dec")
        try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)

        let result = try BareCryptCoordinator.encrypt(
            inputURLs: [fx.fileA, fx.folderB],
            outputDirectory: outDir,
            archiveBaseName: "QuantumVault",
            combineIntoOne: true,
            tier: .agePostQuantum,
            passphrase: "",
            keyFileURL: keyURL,
            trashOriginals: false
        )
        let pqAgeURL = result.outputURLs[0]
        #expect(AgeEngine.inspectStanzaKind(at: pqAgeURL) == .mlkem768x25519)

        // Wrong PQ key must fail
        #expect(throws: BareCryptError.self) {
            _ = try BareCryptCoordinator.decrypt(
                inputURLs: [pqAgeURL],
                outputDirectory: decDir,
                passphrase: "",
                keyFileURL: otherKeyURL
            )
        }

        // Right PQ key restores everything
        let decResult = try BareCryptCoordinator.decrypt(
            inputURLs: [pqAgeURL],
            outputDirectory: decDir,
            passphrase: "",
            keyFileURL: keyURL
        )
        let restored = decResult.outputURLs[0]
        let textA = try String(contentsOf: restored.appendingPathComponent("hello.txt"), encoding: .utf8)
        let textB = try String(contentsOf: restored.appendingPathComponent("Photos/note.md"), encoding: .utf8)
        #expect(textA == "Hello BareCrypt! Top secret message 12345.")
        #expect(textB.contains("Quantum-ready open standards."))
    }

    @Test("UpdateChecker semantic version comparison")
    func testUpdateVersionComparison() {
        #expect(UpdateChecker.isVersion("v1.1.0", newerThan: "1.0.0"))
        #expect(UpdateChecker.isVersion("2.0.0", newerThan: "1.9.9"))
        #expect(!UpdateChecker.isVersion("1.0.0", newerThan: "1.0.0"))
        #expect(!UpdateChecker.isVersion("0.9.5", newerThan: "1.0.0"))
    }
}
