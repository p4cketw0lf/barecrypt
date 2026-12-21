# BareCrypt

**BareCrypt** is a 100% native macOS 26+ (Apple Silicon) Swift and SwiftUI file encryption app built for everyday users using open encryption standards and zero bundled third-party binaries.

## Features

* **5 Open-Standard Encryption Tiers (Least to Most Secure):**
  1. **Compatible ZIP (AES-256 / WinZip AE-2)** - Opens on macOS, Windows, and Linux (7-Zip, Keka, WinZip, The Unarchiver).
  2. **Mac-Native Vault (`.dmg`, AES-256 APFS)** - Double-click on any Mac to unlock without extra software.
  3. **Standard OpenSSL (`.tar.enc`, AES-256-CBC + PBKDF2)** - Hides filenames; decryptable on any Mac/Linux Terminal via built-in `openssl` and `tar`.
  4. **Strong Modern (`.tar.age`, `age` v1 `scrypt` + `ChaCha20-Poly1305`)** - Authenticated, tamper-proof, hides filenames, quantum-resistant 256-bit symmetric cipher.
  5. **Post-Quantum Key File (`.tar.age`, `age` v1.3 `mlkem768x25519`)** - Hybrid NIST FIPS 203 ML-KEM-768 + X25519 via native Apple `CryptoKit`.
* **Drag-and-Drop & Multi-Selection:** Drop mixed files and folders together into one encrypted package (or encrypt individually), with automatic Encrypt/Decrypt mode detection.
* **Finder Right-Click Services:** Right-click any files or folders in Finder -> **Services -> Encrypt with BareCrypt / Decrypt with BareCrypt**.
* **Inline Tooltips, Built-In Instructions & About Page:** Plain-English `?` popovers, copyable manual CLI decryption commands, open-standard credits, and a link to [p4cketw0lf.github.io](https://p4cketw0lf.github.io/).
* **GitHub Releases Update Check:** Checks GitHub Releases and lets users update via classic `.dmg` drag-and-drop into Applications.

## Installation

1. Download the latest `BareCrypt` `.dmg` from the [GitHub Releases](https://github.com/p4cketw0lf/barecrypt/releases/latest) page.
2. Open the downloaded `.dmg` and drag **BareCrypt** into your **Applications** folder.
3. Launch **BareCrypt** once to register the Finder right-click **Services** menu options.

**Requirements:** macOS 26 or later on Apple Silicon.
