import BareCryptCore
import SwiftUI

struct InstructionsView: View {
    @State private var copiedCommand: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("BareCrypt Instructions")
                        .font(.largeTitle.bold())
                    Text("Simple, open-standard file encryption for macOS.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }

                GroupBox("1. Quick Start") {
                    VStack(alignment: .leading, spacing: 8) {
                        stepRow("1", "Drag and drop any files or folders into BareCrypt (or click Add Files / Add Folder).")
                        stepRow("2", "Choose an encryption level from 1 (Broadest Compatibility) to 5 (Post-Quantum Key File).")
                        stepRow("3", "Enter a strong passphrase (or click Generate), or create/select a Post-Quantum key file for Level 5.")
                        stepRow("4", "Click Encrypt Now. Your encrypted file is saved right next to your originals.")
                        stepRow("5", "To decrypt, drop an encrypted file onto BareCrypt (it automatically switches to Decrypt mode) and enter your passphrase or key file.")
                    }
                    .padding(6)
                }

                GroupBox("2. Right-Click Menu in Finder (Quick Actions)") {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("You can encrypt or decrypt files and folders directly from Finder without opening BareCrypt first:")
                            .font(.callout)
                        Text("Right-click any file or folder in Finder -> Quick Actions -> Encrypt with BareCrypt (or Decrypt with BareCrypt).")
                            .font(.callout.weight(.medium))
                            .padding(8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 6))
                        Text("You can also drag files onto the BareCrypt icon in your Dock, or double-click .age and .enc files.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(6)
                }

                GroupBox("3. Understanding the 5 Encryption Levels") {
                    VStack(alignment: .leading, spacing: 12) {
                        ForEach(EncryptionTier.allCases) { tier in
                            VStack(alignment: .leading, spacing: 3) {
                                HStack {
                                    Text("Level \(tier.levelNumber): \(tier.title)")
                                        .font(.callout.weight(.semibold))
                                    Spacer()
                                    Text(tier.badgeText)
                                        .font(.caption2)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(.quaternary, in: Capsule())
                                }
                                Text(tier.tooltipHelp)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Text("Standard: \(tier.standardReference)")
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                            if tier != EncryptionTier.allCases.last {
                                Divider()
                            }
                        }
                    }
                    .padding(6)
                }

                GroupBox("4. What Does Post-Quantum Mean?") {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Future quantum computers could eventually break older public-key encryption (like RSA or classical X25519). BareCrypt gives you two ways to stay quantum-safe:")
                            .font(.callout)
                        Text("• Level 4 (Strong Modern): Uses 256-bit ChaCha20-Poly1305 with a passphrase. 256-bit symmetric encryption is already considered quantum-resistant.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text("• Level 5 (Post-Quantum Key File): Uses NIST FIPS 203 ML-KEM-768 combined with X25519 (hybrid post-quantum) via Apple CryptoKit. Keep your generated key file backed up safely, because lost keys cannot be recovered.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(6)
                }

                GroupBox("5. Decrypt Without BareCrypt (Open Standards)") {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("BareCrypt never locks your data into a proprietary format. You can decrypt your files on any computer using standard tools:")
                            .font(.callout)

                        ForEach(EncryptionTier.allCases) { tier in
                            let sample = "example.\(tier.fileExtension)"
                            let cmd = tier.manualDecryptCommand(fileName: sample)
                            VStack(alignment: .leading, spacing: 4) {
                                Text("Level \(tier.levelNumber) (\(tier.title))")
                                    .font(.caption.weight(.semibold))
                                HStack {
                                    Text(cmd)
                                        .font(.caption.monospaced())
                                        .textSelection(.enabled)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                    Button(copiedCommand == cmd ? "Copied" : "Copy") {
                                        AppState.shared.copyToClipboard(cmd, notice: "Command copied")
                                        copiedCommand = cmd
                                    }
                                    .controlSize(.small)
                                }
                                .padding(8)
                                .background(.black.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
                            }
                        }
                    }
                    .padding(6)
                }
            }
            .padding(24)
        }
    }

    private func stepRow(_ number: String, _ text: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Text(number)
                .font(.caption.bold())
                .frame(width: 20, height: 20)
                .background(Color.accentColor.opacity(0.18), in: Circle())
            Text(text)
                .font(.callout)
        }
    }
}
