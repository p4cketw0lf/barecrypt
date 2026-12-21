import Foundation

/// Safe POSIX tar archiver using built-in `/usr/bin/tar` with archive path-traversal validation.
public enum TarArchiver {
    public static func createTar(from inputURLs: [URL], outputTarURL: URL) throws {
        guard !inputURLs.isEmpty else { throw BareCryptError.noInputFiles }

        let fm = FileManager.default
        let stagingDir = fm.temporaryDirectory.appendingPathComponent("BareCrypt-Tar-\(UUID().uuidString)")
        try fm.createDirectory(at: stagingDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: stagingDir) }

        var entryNames: [String] = []
        for item in inputURLs {
            try Task.checkCancellation()
            var targetName = item.lastPathComponent
            var dest = stagingDir.appendingPathComponent(targetName)
            var counter = 2
            while fm.fileExists(atPath: dest.path) {
                let ext = (targetName as NSString).pathExtension
                let base = (targetName as NSString).deletingPathExtension
                targetName = ext.isEmpty ? "\(base)-\(counter)" : "\(base)-\(counter).\(ext)"
                dest = stagingDir.appendingPathComponent(targetName)
                counter += 1
            }
            try fm.copyItem(at: item, to: dest)
            entryNames.append(targetName)
        }

        if fm.fileExists(atPath: outputTarURL.path) {
            try fm.removeItem(at: outputTarURL)
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
        process.arguments = ["-cf", outputTarURL.path, "-C", stagingDir.path] + entryNames
        let errPipe = Pipe()
        process.standardError = errPipe
        try process.run()
        process.waitUntilExit()

        guard process.terminationStatus == 0 else {
            let msg = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            throw BareCryptError.processFailed("tar creation failed: \(msg)")
        }
    }

    public static func isTarArchive(_ url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let header = try? handle.read(upToCount: 512), header.count >= 265 else { return false }
        let ustar = Data("ustar".utf8)
        return header[257..<262] == ustar
    }

    public static func extractTar(at tarURL: URL, to destinationFolder: URL) throws {
        // First list entries to reject absolute paths or '..' traversal.
        let listProcess = Process()
        listProcess.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
        listProcess.arguments = ["-tf", tarURL.path]
        let listOut = Pipe()
        let listErr = Pipe()
        listProcess.standardOutput = listOut
        listProcess.standardError = listErr
        try listProcess.run()
        listProcess.waitUntilExit()

        guard listProcess.terminationStatus == 0 else {
            let msg = String(data: listErr.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            throw BareCryptError.invalidFormat("Invalid tar archive: \(msg)")
        }

        let listing = String(data: listOut.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        for line in listing.split(whereSeparator: \.isNewline) {
            let path = String(line)
            if path.hasPrefix("/") || path.split(separator: "/").contains("..") {
                throw BareCryptError.unsafeArchivePath(path)
            }
        }

        try FileManager.default.createDirectory(at: destinationFolder, withIntermediateDirectories: true)

        let extractProcess = Process()
        extractProcess.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
        extractProcess.arguments = ["-xf", tarURL.path, "-C", destinationFolder.path]
        let errPipe = Pipe()
        extractProcess.standardError = errPipe
        try extractProcess.run()
        extractProcess.waitUntilExit()

        guard extractProcess.terminationStatus == 0 else {
            let msg = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            throw BareCryptError.processFailed("tar extraction failed: \(msg)")
        }
    }
}
