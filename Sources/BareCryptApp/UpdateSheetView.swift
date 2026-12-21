import AppKit
import BareCryptCore
import SwiftUI

struct UpdateSheetView: View {
    let info: ReleaseUpdateInfo
    var onClose: (() -> Void)? = nil
    @Environment(\.dismiss) private var dismiss

    private func closeSheet() {
        if let onClose {
            onClose()
        } else {
            dismiss()
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                Image(systemName: "arrow.down.circle.fill")
                    .font(.system(size: 36))
                    .foregroundStyle(.tint)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Update Available")
                        .font(.title3.bold())
                    Text("\(info.releaseName) (v\(info.latestVersion))")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            }

            Divider()

            Text("What's New:")
                .font(.callout.weight(.semibold))

            ScrollView {
                Text(info.releaseNotes)
                    .font(.callout)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
            }
            .frame(minHeight: 110, maxHeight: 200)
            .padding(10)
            .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 8))

            Text("Open the downloaded .dmg and drag BareCrypt into your Applications folder to update.")
                .font(.caption)
                .foregroundStyle(.secondary)

            HStack {
                Button("View on GitHub") {
                    NSWorkspace.shared.open(info.releasePageURL)
                }
                Spacer()
                Button("Later") {
                    closeSheet()
                }
                Button("Download Update (.dmg)") {
                    NSWorkspace.shared.open(info.dmgDownloadURL ?? info.releasePageURL)
                    closeSheet()
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 460)
    }
}
