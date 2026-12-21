import AppKit
import BareCryptCore
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationWillFinishLaunching(_ notification: Notification) {
        NSApp.servicesProvider = self
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.servicesProvider = self
        NSUpdateDynamicServices()

        if AppState.shared.checkUpdatesOnLaunch {
            AppState.shared.checkForUpdates(silentIfUpToDate: true)
        }
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        Task { @MainActor in
            AppState.shared.addURLs(urls)
            Self.bringMainWindowToFront()
        }
    }

    // MARK: - Finder Right-Click Services (NSServices)

    @objc func encryptFilesService(
        _ pboard: NSPasteboard,
        userData: String?,
        error: AutoreleasingUnsafeMutablePointer<NSString?>
    ) {
        let urls = extractURLs(from: pboard)
        guard !urls.isEmpty else {
            error.pointee = "No files or folders selected." as NSString
            return
        }
        Task { @MainActor in
            AppState.shared.addURLs(urls, forcedMode: .encrypt)
            Self.bringMainWindowToFront()
        }
    }

    @objc func decryptFilesService(
        _ pboard: NSPasteboard,
        userData: String?,
        error: AutoreleasingUnsafeMutablePointer<NSString?>
    ) {
        let urls = extractURLs(from: pboard)
        guard !urls.isEmpty else {
            error.pointee = "No files selected." as NSString
            return
        }
        Task { @MainActor in
            AppState.shared.addURLs(urls, forcedMode: .decrypt)
            Self.bringMainWindowToFront()
        }
    }

    @MainActor
    private static func bringMainWindowToFront() {
        AppState.shared.openMainWindowAction?()
        NSApp.unhide(nil)
        NSApp.activate(ignoringOtherApps: true)
        if let mainWindow = NSApp.windows.first(where: { $0.title == "BareCrypt" })
            ?? NSApp.windows.first(where: { $0.canBecomeMain }) {
            mainWindow.deminiaturize(nil)
            mainWindow.makeKeyAndOrderFront(nil)
            mainWindow.orderFrontRegardless()
        } else {
            NSWorkspace.shared.open(Bundle.main.bundleURL)
        }
    }

    private func extractURLs(from pboard: NSPasteboard) -> [URL] {
        var results: [URL] = []

        // 1. Standard file URLs (including file-reference URLs from Finder)
        if let urls = pboard.readObjects(forClasses: [NSURL.self], options: nil) as? [URL] {
            let fileURLs = urls.filter(\.isFileURL).map(\.standardizedFileURL)
            results.append(contentsOf: fileURLs)
        }

        // 2. Classic Finder NSFilenamesPboardType array of POSIX paths
        let filenamesType = NSPasteboard.PasteboardType("NSFilenamesPboardType")
        if results.isEmpty, let paths = pboard.propertyList(forType: filenamesType) as? [String] {
            results.append(contentsOf: paths.map { URL(fileURLWithPath: $0).standardizedFileURL })
        }

        // 3. Fallback: pasteboard items with fileURL or plain-text file paths
        if results.isEmpty, let items = pboard.pasteboardItems {
            for item in items {
                if let urlStr = item.string(forType: .fileURL), let url = URL(string: urlStr), url.isFileURL {
                    results.append(url.standardizedFileURL)
                } else if let text = item.string(forType: .string) {
                    for line in text.split(whereSeparator: \.isNewline) {
                        let path = String(line).trimmingCharacters(in: .whitespacesAndNewlines)
                        if FileManager.default.fileExists(atPath: path) {
                            results.append(URL(fileURLWithPath: path).standardizedFileURL)
                        }
                    }
                }
            }
        }

        return results
    }
}

@main
struct BareCryptApplication: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var appDelegate
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        Window("BareCrypt", id: "main") {
            MainView()
                .frame(minWidth: 660, idealWidth: 740, minHeight: 620, idealHeight: 700)
                .onAppear {
                    AppState.shared.openMainWindowAction = { [openWindow] in
                        openWindow(id: "main")
                    }
                }
        }
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(replacing: .appInfo) {
                Button("About BareCrypt") {
                    openWindow(id: "about")
                }
                Divider()
                Button("Check for Updates...") {
                    AppState.shared.checkForUpdates(silentIfUpToDate: false)
                }
                Toggle("Check for Updates on Launch", isOn: Binding(
                    get: { AppState.shared.checkUpdatesOnLaunch },
                    set: { AppState.shared.checkUpdatesOnLaunch = $0 }
                ))
            }

            CommandGroup(replacing: .help) {
                Button("BareCrypt Instructions & Guide") {
                    openWindow(id: "instructions")
                }
                .keyboardShortcut("?", modifiers: .command)
            }
        }

        Window("BareCrypt Instructions", id: "instructions") {
            InstructionsView()
                .frame(minWidth: 640, idealWidth: 700, minHeight: 560, idealHeight: 640)
        }

        Window("About BareCrypt", id: "about") {
            AboutView()
                .frame(width: 580, height: 575)
        }
        .windowResizability(.contentSize)
    }
}
