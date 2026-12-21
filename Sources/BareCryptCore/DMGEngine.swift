import Foundation

/// Native macOS AES-256 Encrypted APFS Disk Image (.dmg) engine using built-in `/usr/bin/hdiutil`.
public enum DMGEngine {
    public static func encrypt(
        inputURLs: [URL],
        outputURL: URL,
        volumeName: String,
        passphrase: String,
        progress: (@Sendable (Double) -> Void)? = nil
    ) throws {
        guard !inputURLs.isEmpty else { throw BareCryptError.noInputFiles }
        guard !passphrase.isEmpty else { throw BareCryptError.emptyPassphrase }

        let fm = FileManager.default
        let stagingDir = fm.temporaryDirectory.appendingPathComponent("BareCrypt-DMG-\(UUID().uuidString)")
        try fm.createDirectory(at: stagingDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: stagingDir) }

        progress?(0.1)
        for item in inputURLs {
            try Task.checkCancellation()
            let dest = uniqueDestination(in: stagingDir, preferredName: item.lastPathComponent)
            try fm.copyItem(at: item, to: dest)
        }
        progress?(0.35)

        if fm.fileExists(atPath: outputURL.path) {
            try fm.removeItem(at: outputURL)
        }

        let safeVolume = volumeName.isEmpty ? "BareCrypt Vault" : volumeName
        let args = [
            "create",
            "-encryption", "AES-256",
            "-stdinpass",
            "-fs", "APFS",
            "-volname", safeVolume,
            "-srcfolder", stagingDir.path,
            "-format", "UDZO",
            outputURL.path
        ]

        try runHdiutil(arguments: args, stdinPassphrase: passphrase)
        progress?(1.0)
    }

    public static func decrypt(
        inputURL: URL,
        destinationFolder: URL,
        passphrase: String,
        progress: (@Sendable (Double) -> Void)? = nil
    ) throws -> URL {
        guard !passphrase.isEmpty else { throw BareCryptError.emptyPassphrase }

        let fm = FileManager.default
        let mountPoint = fm.temporaryDirectory.appendingPathComponent("BareCrypt-Mount-\(UUID().uuidString)")
        try fm.createDirectory(at: mountPoint, withIntermediateDirectories: true)
        defer {
            _ = try? runHdiutil(arguments: ["detach", mountPoint.path, "-force"], stdinPassphrase: nil)
            try? fm.removeItem(at: mountPoint)
        }

        progress?(0.2)
        try runHdiutil(
            arguments: [
                "attach",
                inputURL.path,
                "-stdinpass",
                "-nobrowse",
                "-readonly",
                "-mountpoint", mountPoint.path
            ],
            stdinPassphrase: passphrase
        )
        progress?(0.55)

        try fm.createDirectory(at: destinationFolder, withIntermediateDirectories: true)
        let contents = try fm.contentsOfDirectory(
            at: mountPoint,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        )

        for item in contents {
            try Task.checkCancellation()
            let dest = uniqueDestination(in: destinationFolder, preferredName: item.lastPathComponent)
            try fm.copyItem(at: item, to: dest)
        }

        progress?(1.0)
        return destinationFolder
    }

    private static func runHdiutil(arguments: [String], stdinPassphrase: String?) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/hdiutil")
        process.arguments = arguments

        let stderrPipe = Pipe()
        let stdoutPipe = Pipe()
        process.standardError = stderrPipe
        process.standardOutput = stdoutPipe

        if let pass = stdinPassphrase {
            let stdinPipe = Pipe()
            process.standardInput = stdinPipe
            try process.run()
            var data = Data(pass.utf8)
            data.append(0)
            stdinPipe.fileHandleForWriting.write(data)
            try? stdinPipe.fileHandleForWriting.close()
        } else {
            try process.run()
        }

        process.waitUntilExit()
        if process.terminationStatus != 0 {
            let errData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
            let errText = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if errText.localizedCaseInsensitiveContains("authentication") || errText.localizedCaseInsensitiveContains("passphrase") {
                throw BareCryptError.authenticationFailed
            }
            throw BareCryptError.processFailed(errText.isEmpty ? "hdiutil exited with code \(process.terminationStatus)" : errText)
        }
    }

    private static func uniqueDestination(in folder: URL, preferredName: String) -> URL {
        let fm = FileManager.default
        var candidate = folder.appendingPathComponent(preferredName)
        var counter = 2
        while fm.fileExists(atPath: candidate.path) {
            let ext = (preferredName as NSString).pathExtension
            let base = (preferredName as NSString).deletingPathExtension
            let newName = ext.isEmpty ? "\(base)-\(counter)" : "\(base)-\(counter).\(ext)"
            candidate = folder.appendingPathComponent(newName)
            counter += 1
        }
        return candidate
    }
}
