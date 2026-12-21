import Foundation

public struct ReleaseUpdateInfo: Sendable, Equatable {
    public let latestVersion: String
    public let releaseName: String
    public let releaseNotes: String
    public let releasePageURL: URL
    public let dmgDownloadURL: URL?

    public init(
        latestVersion: String,
        releaseName: String,
        releaseNotes: String,
        releasePageURL: URL,
        dmgDownloadURL: URL?
    ) {
        self.latestVersion = latestVersion
        self.releaseName = releaseName
        self.releaseNotes = releaseNotes
        self.releasePageURL = releasePageURL
        self.dmgDownloadURL = dmgDownloadURL
    }
}

public enum UpdateCheckResult: Sendable, Equatable {
    case upToDate(currentVersion: String)
    case updateAvailable(ReleaseUpdateInfo)
    case notPublishedYet
}

public enum UpdateChecker {
    public static let defaultRepoOwner = "p4cketw0lf"
    public static let defaultRepoName = "BareCrypt"

    public static func checkForUpdates(
        currentVersion: String,
        owner: String = defaultRepoOwner,
        repo: String = defaultRepoName
    ) async throws -> UpdateCheckResult {
        guard let url = URL(string: "https://api.github.com/repos/\(owner)/\(repo)/releases/latest") else {
            throw BareCryptError.ioError("Invalid GitHub releases URL.")
        }

        var request = URLRequest(url: url)
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        request.setValue("BareCrypt/\(currentVersion)", forHTTPHeaderField: "User-Agent")
        request.timeoutInterval = 15

        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw BareCryptError.ioError("Unexpected network response.")
        }
        if http.statusCode == 404 {
            return .notPublishedYet
        }
        guard (200..<300).contains(http.statusCode) else {
            throw BareCryptError.ioError("GitHub returned HTTP \(http.statusCode).")
        }

        let payload = try JSONDecoder().decode(GitHubReleasePayload.self, from: data)
        let latest = normalizeVersion(payload.tagName)
        let current = normalizeVersion(currentVersion)

        if isVersion(latest, newerThan: current) {
            let dmgURL = payload.assets.first(where: { $0.name.lowercased().hasSuffix(".dmg") })
                .flatMap { URL(string: $0.browserDownloadURL) }
            let htmlURL = URL(string: payload.htmlURL) ?? URL(string: "https://github.com/\(owner)/\(repo)/releases")!
            return .updateAvailable(
                ReleaseUpdateInfo(
                    latestVersion: latest,
                    releaseName: payload.name?.isEmpty == false ? payload.name! : "BareCrypt \(latest)",
                    releaseNotes: payload.body ?? "Bug fixes and improvements.",
                    releasePageURL: htmlURL,
                    dmgDownloadURL: dmgURL
                )
            )
        }

        return .upToDate(currentVersion: current)
    }

    public static func normalizeVersion(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.lowercased().hasPrefix("v") {
            s.removeFirst()
        }
        return s
    }

    public static func isVersion(_ candidate: String, newerThan current: String) -> Bool {
        let a = parseSemVer(candidate)
        let b = parseSemVer(current)
        let count = max(a.count, b.count)
        for i in 0..<count {
            let av = i < a.count ? a[i] : 0
            let bv = i < b.count ? b[i] : 0
            if av != bv {
                return av > bv
            }
        }
        return false
    }

    private static func parseSemVer(_ version: String) -> [Int] {
        let core = normalizeVersion(version).split(separator: "-").first.map(String.init) ?? version
        return core.split(separator: ".").map { Int($0) ?? 0 }
    }

    private struct GitHubReleasePayload: Decodable {
        let tagName: String
        let name: String?
        let body: String?
        let htmlURL: String
        let assets: [Asset]

        enum CodingKeys: String, CodingKey {
            case tagName = "tag_name"
            case name
            case body
            case htmlURL = "html_url"
            case assets
        }

        struct Asset: Decodable {
            let name: String
            let browserDownloadURL: String

            enum CodingKeys: String, CodingKey {
                case name
                case browserDownloadURL = "browser_download_url"
            }
        }
    }
}
