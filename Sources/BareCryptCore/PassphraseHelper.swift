import Foundation
import Security

public enum PassphraseStrength: Int, Sendable {
    case empty = 0
    case weak = 1
    case fair = 2
    case strong = 3
    case veryStrong = 4

    public var label: String {
        switch self {
        case .empty: return ""
        case .weak: return "Weak"
        case .fair: return "Fair"
        case .strong: return "Strong"
        case .veryStrong: return "Very Strong"
        }
    }
}

public enum PassphraseHelper {
    private static let words: [String] = [
        "acorn", "alder", "amber", "anchor", "apple", "apron", "arrow", "aspen",
        "atlas", "autumn", "badge", "baker", "bamboo", "banjo", "barley", "basin",
        "beacon", "berry", "birch", "bison", "blade", "bloom", "board", "boulder",
        "branch", "breeze", "bridge", "brook", "brush", "cabin", "cactus", "candle",
        "canyon", "canvas", "carpet", "castle", "cedar", "chalk", "cherry", "chime",
        "cider", "citrus", "cliff", "clock", "cloud", "clover", "cobalt", "coffee",
        "compass", "copper", "coral", "cotton", "cradle", "crane", "creek", "crest",
        "crown", "crystal", "cypress", "dagger", "daisy", "dawn", "delta", "desert",
        "dolphin", "dragon", "drift", "drum", "dune", "eagle", "earth", "echo",
        "elm", "ember", "emerald", "falcon", "feather", "fennel", "fern", "field",
        "finch", "fjord", "flame", "flint", "flora", "flute", "forest", "fossil",
        "fountain", "fox", "frost", "garden", "garnet", "geyser", "ginger", "glacier",
        "glade", "globe", "granite", "grape", "gravel", "grove", "harbor", "harvest",
        "hawk", "hazel", "hearth", "heather", "helmet", "heron", "hollow", "honey",
        "horizon", "iceberg", "indigo", "island", "ivory", "ivy", "jacket", "jade",
        "jasmine", "jasper", "juniper", "kayak", "kelp", "kestrel", "kettle", "lantern",
        "larch", "laurel", "lavender", "ledge", "lemon", "lichen", "lighthouse", "lilac",
        "linden", "linen", "lotus", "lumber", "lynx", "magnet", "magpie", "maple",
        "marble", "meadow", "melon", "mercury", "mesa", "mint", "mirror", "mist",
        "monarch", "moss", "mountain", "mulberry", "nectar", "needle", "nest", "nickel",
        "north", "nutmeg", "oak", "oasis", "obsidian", "ocean", "olive", "onyx",
        "opal", "orchard", "orchid", "oriole", "osprey", "otter", "owl", "paddle",
        "palace", "palm", "panther", "paper", "paprika", "pebble", "pelican", "pepper",
        "petal", "pewter", "phoenix", "picket", "pine", "planet", "plaza", "plover",
        "plum", "pocket", "poplar", "porch", "prairie", "prism", "puffin", "quartz",
        "quiver", "rabbit", "radish", "rain", "raven", "redwood", "reef", "ribbon",
        "ridge", "river", "robin", "rocket", "rosemary", "ruby", "saddle", "saffron",
        "sage", "sail", "salmon", "sand", "sapphire", "scarf", "schooner", "sequoia",
        "shadow", "shell", "shelter", "shield", "shingle", "shore", "silver", "slate",
        "snow", "solar", "sparrow", "spruce", "star", "stone", "storm", "stream",
        "summit", "sunflower", "sunrise", "sycamore", "tangerine", "teacup", "thistle", "thunder",
        "timber", "topaz", "torch", "trail", "trillium", "trout", "tulip", "tundra",
        "turtle", "twilight", "valley", "velvet", "verbena", "violet", "voyage", "walnut",
        "waterfall", "wave", "willow", "wind", "winter", "wisteria", "wolf", "yarrow"
    ]

    public static func generateMemorablePassphrase(wordCount: Int = 5) -> String {
        let count = max(4, min(wordCount, 8))
        var chosen: [String] = []
        chosen.reserveCapacity(count)
        for _ in 0..<count {
            let idx = randomIndex(upperBound: words.count)
            chosen.append(words[idx])
        }
        let digit = randomIndex(upperBound: 90) + 10
        return chosen.joined(separator: "-") + "-\(digit)"
    }

    public static func evaluateStrength(_ passphrase: String) -> PassphraseStrength {
        if passphrase.isEmpty { return .empty }
        var poolSize = 0
        if passphrase.contains(where: { $0.isLowercase }) { poolSize += 26 }
        if passphrase.contains(where: { $0.isUppercase }) { poolSize += 26 }
        if passphrase.contains(where: { $0.isNumber }) { poolSize += 10 }
        if passphrase.contains(where: { !$0.isLetter && !$0.isNumber }) { poolSize += 32 }

        let entropy = Double(passphrase.count) * log2(Double(max(poolSize, 1)))
        if passphrase.count < 8 || entropy < 40 { return .weak }
        if entropy < 60 { return .fair }
        if entropy < 85 { return .strong }
        return .veryStrong
    }

    private static func randomIndex(upperBound: Int) -> Int {
        var value: UInt32 = 0
        let status = SecRandomCopyBytes(kSecRandomDefault, MemoryLayout<UInt32>.size, &value)
        if status == errSecSuccess {
            return Int(value) % upperBound
        }
        return Int.random(in: 0..<upperBound)
    }
}
