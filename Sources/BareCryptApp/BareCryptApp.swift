import AppKit
import BareCryptCore
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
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
            NSApp.activate(ignoringOtherApps: true)
        }
    }

    // MARK: - Finder Right-Click Quick Actions (NSServices)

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
            NSApp.activate(ignoringOtherApps: true)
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
            NSApp.activate(ignoringOtherApps: true)
        }
    }

    private func extractURLs(from pboard: NSPasteboard) -> [URL] {
        let options: [NSPasteboard.ReadingOptionKey: Any] = [.urlReadingFileURLsOnly: true]
        return (pboard.readObjects(forClasses: [NSURL.self], options: options) as? [URL]) ?? []
    }
}

@main
struct BareCryptApplication: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var appDelegate
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        WindowGroup("BareCrypt") {
            MainView()
                .frame(minWidth: 660, idealWidth: 740, minHeight: 620, idealHeight: 700)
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
                .frame(width: 520, height: 540)
        }
        .windowResizability(.contentSize)
    }
}
