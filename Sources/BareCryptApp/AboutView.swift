import AppKit
import SwiftUI

struct AboutView: View {
    @State private var state = AppState.shared
    private let websiteURL = URL(string: "https://p4cketw0lf.github.io/")!
    private let coffeeURL = URL(string: "https://buymeacoffee.com/thomasjohnston")!

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                appIconView
                    .frame(width: 96, height: 96)
                    .shadow(radius: 6, y: 3)

                VStack(spacing: 4) {
                    Text("BareCrypt")
                        .font(.title.bold())
                    Text("Version \(state.appVersion) (Build \(state.appBuild))")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    Text("Native macOS 26+ Open-Standard File Encryption")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                VStack(spacing: 8) {
                    HStack(spacing: 10) {
                        Link(destination: websiteURL) {
                            Label("p4cketw0lf.github.io", systemImage: "globe")
                        }
                        .buttonStyle(.borderedProminent)

                        Link(destination: coffeeURL) {
                            Label("Buy Me a Coffee", systemImage: "cup.and.saucer")
                        }
                        .buttonStyle(.bordered)

                        Button {
                            state.checkForUpdates(silentIfUpToDate: false)
                        } label: {
                            if state.isCheckingUpdates {
                                HStack(spacing: 6) {
                                    ProgressView()
                                        .controlSize(.small)
                                    Text("Checking...")
                                }
                            } else {
                                Text("Check for Updates...")
                            }
                        }
                        .disabled(state.isCheckingUpdates)
                    }

                    Text("BareCrypt is free and open-standard. If it helps protect your files, you can support development.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }

                Divider()

                VStack(alignment: .leading, spacing: 10) {
                    Text("Privacy Commitment")
                        .font(.headline)
                    Text("BareCrypt runs 100% locally on your Mac. It collects zero analytics or telemetry and never uploads your files, passphrases, or keys. Network access is used only when checking GitHub Releases for app updates.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)

                    Text("Open Standards & Credits")
                        .font(.headline)
                        .padding(.top, 4)

                    Text("BareCrypt is built exclusively on Apple's native macOS frameworks (CryptoKit, CommonCrypto, zlib, tar, hdiutil) with zero bundled third-party binaries, implementing the following open specifications:")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)

                    VStack(alignment: .leading, spacing: 6) {
                        creditRow("age Encryption Format (v1 & mlkem768x25519)", "Open specification by Filippo Valsorda and the C2SP community (age-encryption.org).")
                        creditRow("NIST FIPS 203 (ML-KEM-768) & RFC 9180 (HPKE)", "Post-quantum hybrid key encapsulation provided natively by Apple CryptoKit.")
                        creditRow("OpenSSL enc Format (AES-256-CBC + PBKDF2)", "Interoperable Salted__ stream format compatible with standard OpenSSL / LibreSSL.")
                        creditRow("WinZip AE-2 (AES-256 ZIP)", "Open AES-256 ZIP encryption specification compatible with 7-Zip, Keka, and WinZip.")
                        creditRow("Apple APFS Encrypted Disk Image (.dmg)", "Native macOS encrypted vault via built-in hdiutil.")
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(24)
        }
    }

    @ViewBuilder
    private var appIconView: some View {
        if let iconImage = NSApp.applicationIconImage {
            Image(nsImage: iconImage)
                .resizable()
                .scaledToFit()
        } else {
            Image(systemName: "lock.shield.fill")
                .resizable()
                .scaledToFit()
                .foregroundStyle(.tint)
        }
    }

    private func creditRow(_ title: String, _ detail: String) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(title)
                .font(.caption.weight(.semibold))
            Text(detail)
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }
}
