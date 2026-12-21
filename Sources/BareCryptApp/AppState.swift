import AppKit
import BareCryptCore
import Foundation
import Observation
import SwiftUI

@MainActor
@Observable
final class AppState {
    static let shared = AppState()

    var mode: OperationMode = .encrypt
    var stagedURLs: [URL] = []
    var selectedTier: EncryptionTier = .agePassphrase
    var combineIntoOne: Bool = true
    var archiveBaseName: String = ""
    var passphrase: String = ""
    var showPassphrase: Bool = false
    var keyFileURL: URL?
    var trashOriginals: Bool = false

    var isProcessing: Bool = false
    var progress: Double = 0
    var statusMessage: String = ""
    var errorMessage: String?
    var lastResult: OperationResult?
    var showManualDecryptCommand: Bool = false
    var copiedNotice: String?

    // Update checker
    var checkUpdatesOnLaunch: Bool {
        didSet { UserDefaults.standard.set(checkUpdatesOnLaunch, forKey: "checkUpdatesOnLaunch") }
    }
    var updateInfo: ReleaseUpdateInfo?
    var isCheckingUpdates: Bool = false
    var showUpdateSheet: Bool = false
    var openMainWindowAction: (() -> Void)?

    private var activeTask: Task<Void, Never>?
    private var clipboardClearTask: Task<Void, Never>?

    var appVersion: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1.0.0"
    }

    var appBuild: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "1"
    }

    var detectedDecryptTier: EncryptionTier? {
        guard mode == .decrypt, let first = stagedURLs.first else { return nil }
        return BareCryptCoordinator.detectDecryptTier(for: first)
    }

    var effectiveTier: EncryptionTier {
        if mode == .decrypt, let detected = detectedDecryptTier {
            return detected
        }
        return selectedTier
    }

    var needsKeyFile: Bool {
        effectiveTier.requiresKeyFile
    }

    var totalStagedBytes: Int64 {
        let fm = FileManager.default
        return stagedURLs.reduce(0) { sum, url in
            sum + Self.sizeOfItem(at: url, fm: fm)
        }
    }

    var formattedTotalSize: String {
        ByteCountFormatter.string(fromByteCount: totalStagedBytes, countStyle: .file)
    }

    var canRun: Bool {
        guard !stagedURLs.isEmpty, !isProcessing else { return false }
        if needsKeyFile {
            return keyFileURL != nil
        }
        return !passphrase.isEmpty
    }

    private init() {
        self.checkUpdatesOnLaunch = UserDefaults.standard.object(forKey: "checkUpdatesOnLaunch") as? Bool ?? true
    }

    // MARK: - Staging Files & Auto-Detection

    func addURLs(_ urls: [URL], forcedMode: OperationMode? = nil) {
        let uniqueNew = urls.filter { newURL in
            !stagedURLs.contains(where: { $0.standardizedFileURL == newURL.standardizedFileURL })
        }
        guard !uniqueNew.isEmpty || forcedMode != nil else { return }

        errorMessage = nil
        lastResult = nil

        if let forced = forcedMode {
            stagedURLs = urls
            mode = forced
            if forced == .decrypt, let first = urls.first {
                selectedTier = BareCryptCoordinator.detectDecryptTier(for: first)
            }
            return
        }

        let wasEmpty = stagedURLs.isEmpty
        stagedURLs.append(contentsOf: uniqueNew)

        if wasEmpty, !stagedURLs.isEmpty {
            let allEncrypted = stagedURLs.allSatisfy { EncryptionTier.detectTier(for: $0) != nil }
            if allEncrypted {
                mode = .decrypt
                if let first = stagedURLs.first {
                    selectedTier = BareCryptCoordinator.detectDecryptTier(for: first)
                }
            } else {
                mode = .encrypt
            }
        }
    }

    func removeURL(_ url: URL) {
        stagedURLs.removeAll { $0 == url }
        if stagedURLs.isEmpty {
            lastResult = nil
            errorMessage = nil
        }
    }

    func clearAll() {
        stagedURLs.removeAll()
        lastResult = nil
        errorMessage = nil
        statusMessage = ""
        progress = 0
        showManualDecryptCommand = false
    }

    // MARK: - Passphrase & Post-Quantum Key Helpers

    func generatePassphrase() {
        passphrase = PassphraseHelper.generateMemorablePassphrase(wordCount: 5)
        showPassphrase = true
    }

    func copyToClipboard(_ text: String, autoClearSeconds: Int? = nil, notice: String = "Copied to clipboard") {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(text, forType: .string)
        copiedNotice = notice

        Task {
            try? await Task.sleep(for: .seconds(2.5))
            if copiedNotice == notice { copiedNotice = nil }
        }

        clipboardClearTask?.cancel()
        if let seconds = autoClearSeconds {
            let snapshot = text
            clipboardClearTask = Task {
                try? await Task.sleep(for: .seconds(seconds))
                guard !Task.isCancelled else { return }
                if NSPasteboard.general.string(forType: .string) == snapshot {
                    NSPasteboard.general.clearContents()
                }
            }
        }
    }

    func createPostQuantumKeyFile() {
        let panel = NSSavePanel()
        panel.title = "Save Post-Quantum Key File"
        panel.message = "Store this key file somewhere safe (such as a backup drive or password manager). You need it to decrypt files locked with it."
        panel.nameFieldStringValue = "barecrypt-pq-key.txt"
        panel.allowedContentTypes = [.plainText]

        guard panel.runModal() == .OK, let dest = panel.url else { return }

        do {
            let pair = try AgeEngine.generatePostQuantumKeyPair()
            try pair.keyFileContents.write(to: dest, atomically: true, encoding: .utf8)
            // Restrict file permissions to owner read/write (0600)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: dest.path)
            keyFileURL = dest
            errorMessage = nil
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func chooseKeyFile() {
        let panel = NSOpenPanel()
        panel.title = "Select Post-Quantum Key File"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false

        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            _ = try AgeEngine.parsePostQuantumKeyFile(at: url)
            keyFileURL = url
            errorMessage = nil
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func pickFiles(directoriesOnly: Bool) {
        let panel = NSOpenPanel()
        panel.title = directoriesOnly ? "Add Folders" : "Add Files"
        panel.canChooseFiles = !directoriesOnly
        panel.canChooseDirectories = directoriesOnly
        panel.allowsMultipleSelection = true

        if panel.runModal() == .OK {
            addURLs(panel.urls)
        }
    }

    // MARK: - Execute Encrypt / Decrypt

    func runOperation() {
        guard canRun else { return }

        let inputs = stagedURLs
        let outputDir = inputs.first?.deletingLastPathComponent()
            ?? FileManager.default.urls(for: .desktopDirectory, in: .userDomainMask).first!
        let currentMode = mode
        let tier = selectedTier
        let combine = combineIntoOne
        let baseName = archiveBaseName
        let pass = passphrase
        let keyURL = keyFileURL
        let trash = trashOriginals

        isProcessing = true
        progress = 0
        errorMessage = nil
        lastResult = nil
        showManualDecryptCommand = false
        statusMessage = currentMode == .encrypt ? "Preparing encryption..." : "Preparing decryption..."

        activeTask = Task.detached(priority: .userInitiated) {
            do {
                let result: OperationResult
                if currentMode == .encrypt {
                    result = try BareCryptCoordinator.encrypt(
                        inputURLs: inputs,
                        outputDirectory: outputDir,
                        archiveBaseName: baseName,
                        combineIntoOne: combine,
                        tier: tier,
                        passphrase: pass,
                        keyFileURL: keyURL,
                        trashOriginals: trash,
                        progress: { p, msg in
                            Task { @MainActor in
                                AppState.shared.progress = p
                                AppState.shared.statusMessage = msg
                            }
                        }
                    )
                } else {
                    result = try BareCryptCoordinator.decrypt(
                        inputURLs: inputs,
                        outputDirectory: outputDir,
                        passphrase: pass,
                        keyFileURL: keyURL,
                        progress: { p, msg in
                            Task { @MainActor in
                                AppState.shared.progress = p
                                AppState.shared.statusMessage = msg
                            }
                        }
                    )
                }

                await MainActor.run {
                    self.isProcessing = false
                    self.progress = 1.0
                    self.lastResult = result
                    self.stagedURLs.removeAll()
                    self.archiveBaseName = ""
                    self.statusMessage = currentMode == .encrypt ? "Encryption complete." : "Decryption complete."
                    self.passphrase = ""
                }
            } catch is CancellationError {
                await MainActor.run {
                    self.isProcessing = false
                    self.progress = 0
                    self.statusMessage = "Cancelled."
                }
            } catch {
                await MainActor.run {
                    self.isProcessing = false
                    self.progress = 0
                    self.statusMessage = ""
                    self.errorMessage = error.localizedDescription
                }
            }
        }
    }

    func cancelOperation() {
        activeTask?.cancel()
        activeTask = nil
    }

    func revealOutputsInFinder() {
        guard let urls = lastResult?.outputURLs, !urls.isEmpty else { return }
        NSWorkspace.shared.activateFileViewerSelecting(urls)
    }

    // MARK: - GitHub Releases Update Check

    func checkForUpdates(silentIfUpToDate: Bool = false) {
        guard !isCheckingUpdates else { return }
        isCheckingUpdates = true

        let current = appVersion
        Task {
            do {
                let result = try await UpdateChecker.checkForUpdates(currentVersion: current)
                await MainActor.run {
                    self.isCheckingUpdates = false
                    switch result {
                    case .updateAvailable(let info):
                        self.updateInfo = info
                        self.presentUpdateAvailableSheet(info: info)
                    case .upToDate(let ver):
                        if !silentIfUpToDate {
                            self.presentUpdateAlert(
                                title: "You're Up to Date!",
                                message: "BareCrypt \(ver) is currently the newest version available."
                            )
                        }
                    case .notPublishedYet:
                        if !silentIfUpToDate {
                            self.presentUpdateAlert(
                                title: "No Updates Found",
                                message: "No public GitHub release was found yet for \(UpdateChecker.defaultRepoOwner)/\(UpdateChecker.defaultRepoName)."
                            )
                        }
                    }
                }
            } catch {
                await MainActor.run {
                    self.isCheckingUpdates = false
                    if !silentIfUpToDate {
                        self.presentUpdateAlert(
                            title: "Unable to Check for Updates",
                            message: error.localizedDescription
                        )
                    }
                }
            }
        }
    }

    @MainActor
    private func presentUpdateAvailableSheet(info: ReleaseUpdateInfo) {
        let sheetWindow = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 460, height: 340),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        sheetWindow.title = "Software Update"
        let host = NSHostingController(
            rootView: UpdateSheetView(info: info, onClose: { [weak sheetWindow] in
                guard let sheetWindow else { return }
                if let parent = sheetWindow.sheetParent {
                    parent.endSheet(sheetWindow)
                } else {
                    sheetWindow.close()
                }
            })
        )
        sheetWindow.contentViewController = host

        if let keyWindow = NSApp.keyWindow {
            keyWindow.beginSheet(sheetWindow)
        } else {
            sheetWindow.center()
            sheetWindow.makeKeyAndOrderFront(nil)
        }
    }

    @MainActor
    private func presentUpdateAlert(title: String, message: String) {
        let alert = NSAlert()
        alert.alertStyle = .informational
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: "OK")
        if let keyWindow = NSApp.keyWindow {
            alert.beginSheetModal(for: keyWindow)
        } else {
            alert.runModal()
        }
    }

    private static func sizeOfItem(at url: URL, fm: FileManager) -> Int64 {
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: url.path, isDirectory: &isDir) else { return 0 }
        if !isDir.boolValue {
            let attrs = try? fm.attributesOfItem(atPath: url.path)
            return (attrs?[.size] as? Int64) ?? 0
        }
        var total: Int64 = 0
        if let enumerator = fm.enumerator(at: url, includingPropertiesForKeys: [.fileSizeKey], options: []) {
            for case let child as URL in enumerator {
                if let size = try? child.resourceValues(forKeys: [.fileSizeKey]).fileSize {
                    total += Int64(size)
                }
            }
        }
        return total
    }
}
