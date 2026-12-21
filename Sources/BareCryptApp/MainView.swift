import AppKit
import BareCryptCore
import SwiftUI
import UniformTypeIdentifiers

struct MainView: View {
    @State private var state = AppState.shared
    @State private var isDropTargeted = false
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()

            if let result = state.lastResult {
                successScreen(result)
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 18) {
                        if let banner = state.updateStatusBanner {
                            HStack {
                                Image(systemName: "info.circle.fill")
                                    .foregroundStyle(.secondary)
                                Text(banner)
                                    .font(.callout)
                                Spacer()
                                Button("Dismiss") { state.updateStatusBanner = nil }
                                    .buttonStyle(.borderless)
                            }
                            .padding(10)
                            .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 8))
                        }

                        dropZoneSection

                        if !state.stagedURLs.isEmpty {
                            stagedItemsSection
                        }

                        if state.mode == .encrypt {
                            securityTierSection
                        } else if let detected = state.detectedDecryptTier {
                            detectedDecryptBanner(for: detected)
                        }

                        credentialsSection

                        if state.mode == .encrypt {
                            optionsSection
                        }

                        if let error = state.errorMessage {
                            HStack(alignment: .top, spacing: 8) {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .foregroundStyle(.red)
                                Text(error)
                                    .font(.callout)
                                    .foregroundStyle(.red)
                                    .textSelection(.enabled)
                            }
                            .padding(12)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.red.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
                        }
                    }
                    .padding(20)
                }

                Divider()
                actionFooter
            }
        }
        .onChange(of: state.mode) { _, _ in
            state.lastResult = nil
            state.errorMessage = nil
        }
        .sheet(isPresented: $state.showUpdateSheet) {
            if let info = state.updateInfo {
                UpdateSheetView(info: info)
            }
        }
        .overlay(alignment: .topTrailing) {
            if let notice = state.copiedNotice {
                Text(notice)
                    .font(.caption.weight(.medium))
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(.regularMaterial, in: Capsule())
                    .shadow(radius: 4)
                    .padding(16)
                    .transition(.opacity)
            }
        }
    }

    // MARK: - Header Bar

    private var headerBar: some View {
        HStack(spacing: 12) {
            HStack(spacing: 8) {
                Image(systemName: "lock.shield.fill")
                    .font(.title2)
                    .foregroundStyle(.tint)
                VStack(alignment: .leading, spacing: 1) {
                    Text("BareCrypt")
                        .font(.headline)
                    Text("Open-Standard File Encryption")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Spacer()

            Picker("Mode", selection: $state.mode) {
                ForEach(OperationMode.allCases) { mode in
                    Text(mode.rawValue).tag(mode)
                }
            }
            .pickerStyle(.segmented)
            .frame(width: 190)
            .help("Switch between encrypting files/folders and decrypting encrypted archives.")

            Spacer()

            HStack(spacing: 8) {
                Button {
                    openWindow(id: "instructions")
                } label: {
                    Label("Instructions", systemImage: "book")
                }
                .help("Open the built-in BareCrypt guide and manual decryption commands.")

                Link(destination: URL(string: "https://buymeacoffee.com/thomasjohnston")!) {
                    Image(systemName: "cup.and.saucer.fill")
                        .foregroundStyle(.orange)
                }
                .buttonStyle(.bordered)
                .help("Support BareCrypt (Buy Me a Coffee)")

                Button {
                    openWindow(id: "about")
                } label: {
                    Image(systemName: "info.circle")
                }
                .help("About BareCrypt, open standards, and credits.")
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 12)
        .background(.bar)
    }

    // MARK: - Drop Zone

    private var dropZoneSection: some View {
        VStack(spacing: 10) {
            Image(systemName: state.mode == .encrypt ? "arrow.down.doc.fill" : "lock.open.fill")
                .font(.system(size: 32))
                .foregroundStyle(isDropTargeted ? Color.accentColor : Color.secondary)

            Text(state.mode == .encrypt
                 ? "Drop files or folders here to encrypt"
                 : "Drop encrypted files here to decrypt")
                .font(.headline)

            Text("You can drop multiple files and folders together, or right-click items in Finder -> Services.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)

            HStack(spacing: 10) {
                Button {
                    state.pickFiles(directoriesOnly: false)
                } label: {
                    Label("Add Files...", systemImage: "doc.badge.plus")
                }
                .help("Select one or more files from Finder.")

                if state.mode == .encrypt {
                    Button {
                        state.pickFiles(directoriesOnly: true)
                    } label: {
                        Label("Add Folder...", systemImage: "folder.badge.plus")
                    }
                    .help("Select one or more folders to include.")
                }

                if !state.stagedURLs.isEmpty {
                    Button("Clear", role: .destructive) {
                        state.clearAll()
                    }
                }
            }
            .padding(.top, 2)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 22)
        .padding(.horizontal, 16)
        .background(
            RoundedRectangle(cornerRadius: 12)
                .fill(isDropTargeted ? Color.accentColor.opacity(0.1) : Color.secondary.opacity(0.06))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .strokeBorder(
                    isDropTargeted ? Color.accentColor : Color.secondary.opacity(0.3),
                    style: StrokeStyle(lineWidth: isDropTargeted ? 2 : 1.2, dash: [6, 4])
                )
        )
        .onDrop(of: [.fileURL], isTargeted: $isDropTargeted) { providers in
            handleDrop(providers: providers)
        }
    }

    // MARK: - Staged Items

    private var stagedItemsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("\(state.stagedURLs.count) item\(state.stagedURLs.count == 1 ? "" : "s") selected (\(state.formattedTotalSize))")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                if state.mode == .encrypt && state.stagedURLs.count > 1 {
                    Toggle("Combine into one package", isOn: $state.combineIntoOne)
                        .toggleStyle(.switch)
                        .controlSize(.small)
                    InfoPopoverButton(
                        title: "Combine vs. Separate",
                        message: "When enabled, all selected files and folders are bundled into a single encrypted file. Turn off to create a separate encrypted file for each item."
                    )
                }
            }

            VStack(spacing: 4) {
                ForEach(state.stagedURLs, id: \.self) { url in
                    HStack(spacing: 8) {
                        Image(nsImage: NSWorkspace.shared.icon(forFile: url.path))
                            .resizable()
                            .frame(width: 18, height: 18)
                        Text(url.lastPathComponent)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Spacer()
                        Text(url.deletingLastPathComponent().lastPathComponent)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Button {
                            state.removeURL(url)
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .help("Remove this item from the list.")
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 6))
                }
            }

            if state.mode == .encrypt && state.combineIntoOne && state.stagedURLs.count > 1 {
                HStack {
                    Text("Output Name:")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    TextField("BareCrypt-Archive", text: $state.archiveBaseName)
                        .textFieldStyle(.roundedBorder)
                    Text(".\(state.selectedTier.fileExtension)")
                        .font(.callout.monospaced())
                        .foregroundStyle(.secondary)
                }
                .padding(.top, 4)
            }
        }
    }

    // MARK: - Security Tier Picker

    private var securityTierSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Text("Encryption Level (Least to Most Secure)")
                    .font(.subheadline.weight(.semibold))
                InfoPopoverButton(
                    title: "Choosing an Encryption Level",
                    message: "All 5 levels use open standards so you can always decrypt your files without BareCrypt. Level 4 (Strong Modern) is best for most people; Level 5 adds Post-Quantum ML-KEM-768 key files."
                )
            }

            VStack(spacing: 6) {
                ForEach(EncryptionTier.allCases) { tier in
                    let isSelected = state.selectedTier == tier
                    HStack(alignment: .center, spacing: 10) {
                        Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                            .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)

                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text("\(tier.levelNumber). \(tier.title)")
                                    .font(.callout.weight(.semibold))
                                Text(tier.badgeText)
                                    .font(.caption2.weight(.medium))
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(
                                        isSelected ? Color.accentColor.opacity(0.18) : Color.secondary.opacity(0.14),
                                        in: Capsule()
                                    )
                            }
                            Text(tier.summary)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }

                        Spacer()

                        InfoPopoverButton(title: tier.title, message: tier.tooltipHelp)
                    }
                    .padding(10)
                    .contentShape(Rectangle())
                    .background(
                        RoundedRectangle(cornerRadius: 8)
                            .fill(isSelected ? Color.accentColor.opacity(0.08) : Color.secondary.opacity(0.04))
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 8)
                            .strokeBorder(isSelected ? Color.accentColor : Color.secondary.opacity(0.2), lineWidth: isSelected ? 1.5 : 1)
                    )
                    .onTapGesture {
                        state.selectedTier = tier
                    }
                    .help(tier.tooltipHelp)
                }
            }
        }
    }

    private func detectedDecryptBanner(for tier: EncryptionTier) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "sparkle.magnifyingglass")
                .foregroundStyle(.tint)
            VStack(alignment: .leading, spacing: 2) {
                Text("Detected Format: \(tier.title)")
                    .font(.callout.weight(.semibold))
                Text(tier.standardReference)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding(10)
        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
    }

    // MARK: - Credentials (Passphrase or Post-Quantum Key File)

    private var credentialsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            if state.needsKeyFile {
                HStack(spacing: 6) {
                    Text("Post-Quantum Key File (ML-KEM-768 + X25519)")
                        .font(.subheadline.weight(.semibold))
                    InfoPopoverButton(
                        title: "How Post-Quantum Key Files Work",
                        message: "Instead of typing a password, BareCrypt locks your files using a standard age Post-Quantum key file. Click 'Create Key File...' once, keep that file safe, and select it whenever you encrypt or decrypt."
                    )
                }

                HStack(spacing: 10) {
                    if let keyURL = state.keyFileURL {
                        Label(keyURL.lastPathComponent, systemImage: "key.fill")
                            .font(.callout.monospaced())
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 6))
                    } else {
                        Text("No key file selected")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }

                    Spacer()

                    if state.mode == .encrypt {
                        Button("Create Key File...") {
                            state.createPostQuantumKeyFile()
                        }
                        .help("Generate a brand-new NIST FIPS 203 ML-KEM-768 + X25519 key file.")
                    }

                    Button("Choose Key File...") {
                        state.chooseKeyFile()
                    }
                    .help("Pick an existing BareCrypt / age Post-Quantum key file.")
                }
            } else {
                HStack(spacing: 6) {
                    Text("Passphrase")
                        .font(.subheadline.weight(.semibold))
                    InfoPopoverButton(
                        title: "Passphrase Tips",
                        message: "Use a long, memorable passphrase (4 to 5 random words is much stronger and easier to remember than short symbols). BareCrypt never stores your passphrase."
                    )
                    Spacer()
                    if state.mode == .encrypt {
                        let strength = PassphraseHelper.evaluateStrength(state.passphrase)
                        if strength != .empty {
                            Text(strength.label)
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(colorForStrength(strength))
                        }
                    }
                }

                HStack(spacing: 8) {
                    Group {
                        if state.showPassphrase {
                            TextField("Enter passphrase...", text: $state.passphrase)
                        } else {
                            SecureField("Enter passphrase...", text: $state.passphrase)
                        }
                    }
                    .textFieldStyle(.roundedBorder)

                    Button {
                        state.showPassphrase.toggle()
                    } label: {
                        Image(systemName: state.showPassphrase ? "eye.slash" : "eye")
                    }
                    .help(state.showPassphrase ? "Hide passphrase" : "Show passphrase")

                    if state.mode == .encrypt {
                        Button("Generate") {
                            state.generatePassphrase()
                        }
                        .help("Generate a strong, easy-to-read random passphrase.")

                        if !state.passphrase.isEmpty {
                            Button {
                                state.copyToClipboard(
                                    state.passphrase,
                                    autoClearSeconds: 60,
                                    notice: "Passphrase copied (clears in 60s)"
                                )
                            } label: {
                                Image(systemName: "doc.on.doc")
                            }
                            .help("Copy passphrase to clipboard (automatically clears after 60 seconds).")
                        }
                    }
                }
            }
        }
    }

    // MARK: - Options

    private var optionsSection: some View {
        HStack(spacing: 6) {
            Toggle("Move original files to Trash after encrypting", isOn: $state.trashOriginals)
                .font(.callout)
            InfoPopoverButton(
                title: "About Removing Originals on macOS",
                message: "Moves the original unencrypted files to the Trash after encryption succeeds. On modern Mac SSDs (APFS), traditional multi-pass shredding does not reliably overwrite flash storage, so using FileVault + emptying Trash is recommended."
            )
            Spacer()
        }
    }

    // MARK: - Dedicated Success Screen

    private func successScreen(_ result: OperationResult) -> some View {
        ScrollView {
            VStack(spacing: 20) {
                Spacer(minLength: 16)

                Image(systemName: result.mode == .encrypt ? "checkmark.seal.fill" : "lock.open.fill")
                    .font(.system(size: 56))
                    .foregroundStyle(.green)

                VStack(spacing: 6) {
                    Text(result.mode == .encrypt ? "Encrypted Successfully!" : "Decrypted Successfully!")
                        .font(.title.bold())
                    Text(result.mode == .encrypt
                         ? "Your file is locked with \(result.tierUsed.title)."
                         : "Your files have been restored and are ready to use.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }

                VStack(alignment: .leading, spacing: 8) {
                    Text(result.outputURLs.count == 1 ? "Saved File" : "Saved Items (\(result.outputURLs.count))")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)

                    ForEach(result.outputURLs, id: \.self) { url in
                        HStack(spacing: 10) {
                            Image(nsImage: NSWorkspace.shared.icon(forFile: url.path))
                                .resizable()
                                .frame(width: 24, height: 24)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(url.lastPathComponent)
                                    .font(.callout.weight(.semibold))
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Text(url.deletingLastPathComponent().path)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .truncationMode(.head)
                            }
                            Spacer()
                        }
                        .padding(10)
                        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
                    }
                }
                .padding(16)
                .frame(maxWidth: 540, alignment: .leading)
                .background(Color.green.opacity(0.08), in: RoundedRectangle(cornerRadius: 12))
                .overlay(
                    RoundedRectangle(cornerRadius: 12)
                        .strokeBorder(Color.green.opacity(0.3), lineWidth: 1)
                )

                HStack(spacing: 12) {
                    Button {
                        state.revealOutputsInFinder()
                    } label: {
                        Label("Open in Finder", systemImage: "folder.fill")
                            .frame(minWidth: 150)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)

                    Button {
                        state.clearAll()
                    } label: {
                        Text(result.mode == .encrypt ? "Encrypt Another File" : "Done")
                            .frame(minWidth: 140)
                    }
                    .controlSize(.large)
                }

                if let cmd = result.manualDecryptCommand {
                    VStack(alignment: .leading, spacing: 6) {
                        DisclosureGroup("How to decrypt without BareCrypt", isExpanded: $state.showManualDecryptCommand) {
                            HStack(spacing: 8) {
                                Text(cmd)
                                    .font(.caption.monospaced())
                                    .textSelection(.enabled)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                Button("Copy") {
                                    state.copyToClipboard(cmd, notice: "Command copied")
                                }
                                .controlSize(.small)
                            }
                            .padding(10)
                            .background(.black.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
                        }
                        .font(.callout.weight(.medium))
                    }
                    .padding(14)
                    .frame(maxWidth: 540, alignment: .leading)
                    .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 10))
                }

                Spacer(minLength: 16)
            }
            .frame(maxWidth: .infinity)
            .padding(24)
        }
        .onDrop(of: [.fileURL], isTargeted: $isDropTargeted) { providers in
            handleDrop(providers: providers)
        }
    }

    // MARK: - Footer

    private var actionFooter: some View {
        HStack(spacing: 12) {
            if state.isProcessing {
                ProgressView(value: state.progress)
                    .frame(maxWidth: 260)
                Text(state.statusMessage)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                Button("Cancel", role: .cancel) {
                    state.cancelOperation()
                }
            } else {
                Text(state.stagedURLs.isEmpty
                     ? "Ready. Drop files or folders above to begin."
                     : "Output saves next to your selected files.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                Button {
                    state.runOperation()
                } label: {
                    Label(
                        state.mode == .encrypt ? "Encrypt Now" : "Decrypt Now",
                        systemImage: state.mode == .encrypt ? "lock.fill" : "lock.open.fill"
                    )
                    .frame(minWidth: 130)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .disabled(!state.canRun)
                .keyboardShortcut(.return, modifiers: .command)
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 12)
        .background(.bar)
    }

    // MARK: - Helpers

    private func handleDrop(providers: [NSItemProvider]) -> Bool {
        var matched = false
        for provider in providers {
            if provider.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) {
                matched = true
                provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
                    var resolvedURL: URL?
                    if let data = item as? Data,
                       let str = String(data: data, encoding: .utf8),
                       let url = URL(string: str) {
                        resolvedURL = url
                    } else if let url = item as? URL {
                        resolvedURL = url
                    }
                    if let url = resolvedURL {
                        Task { @MainActor in
                            AppState.shared.addURLs([url])
                        }
                    }
                }
            }
        }
        return matched
    }

    private func colorForStrength(_ strength: PassphraseStrength) -> Color {
        switch strength {
        case .empty: return .secondary
        case .weak: return .red
        case .fair: return .orange
        case .strong: return .blue
        case .veryStrong: return .green
        }
    }
}

struct InfoPopoverButton: View {
    let title: String
    let message: String
    @State private var isPresented = false

    var body: some View {
        Button {
            isPresented.toggle()
        } label: {
            Image(systemName: "questionmark.circle")
                .foregroundStyle(.secondary)
        }
        .buttonStyle(.plain)
        .help(message)
        .popover(isPresented: $isPresented, arrowEdge: .trailing) {
            VStack(alignment: .leading, spacing: 6) {
                Text(title)
                    .font(.headline)
                Text(message)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(14)
            .frame(width: 280)
        }
    }
}
