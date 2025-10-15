# Lockbox
Lockbox is an open‑source, lightweight Bitcoin wallet and encrypted vault. It provides a secure, low‑cost way to store BTC keys, extended public keys (xpub/ypub/zpub) and arbitrary sensitive text (passwords, API keys, notes) inside a single encrypted vault file.

## Key features
Create and import Bitcoin wallets (mnemonic/xprv/xpub)

Encrypted vault file for wallets and arbitrary text entries (Password Vault)

View derived addresses from extended public keys (xpub/ypub/zpub/tpub)

Export and import encrypted vault file for backup and restore

Local-only signing workflows and offline export of transaction hex (optional)

Simple, privacy-minded integration with block explorers or your own node for UTXO queries

## Security and cryptography
Lockbox secures all sensitive data inside a single vault file using an authenticated encryption envelope and a password-derived key. Implementation details:

Key derivation: PBKDF2-like HMAC-SHA256 stretching with a random salt and high iteration count (example: 100000 iterations) to derive a 256-bit encryption key from the user password.

Encryption: AES-256 in CBC mode encrypts the JSON payload (wallets, notes, metadata).

Integrity and authentication: HMAC-SHA256 computed over IV + ciphertext is stored as a tag and verified on unlock to detect wrong passwords or tampering.

Vault format: JSON containing base64 salt and an envelope object with base64 iv, ciphertext and tag. The app only decrypts in-memory after successful integrity check.

Secrets handling: mnemonics and xprv remain in memory only while the vault is unlocked; the app clears them on lock, timeout or app exit. Clipboard operations and export actions warn the user and provide explicit controls to clear the clipboard.

Notes and additional text entries: stored inside the same encrypted vault and treated with the same protections.

## Security notes and recommendations
Always choose a strong vault password; the strength of the protection depends on it.

Prefer signing on an offline device or hardware wallet when possible; do not paste mnemonics into third‑party websites.

Keep an encrypted backup of the vault file in a safe place; test restore on a separate device if possible.

Use the app’s auto-lock and biometric settings to reduce exposure if the device is lost or stolen.

Verify any broadcast of raw transaction hex using a trusted node or explorer.

## How it works (high level)
Vault creation: app generates vault metadata and a random salt, derives encryption key from the user password and writes vault.lockbox with salt and encrypted envelope.

Unlocking: user provides password; app derives key, verifies HMAC tag, decrypts JSON and loads wallets/notes into memory.

Save/update: modifications update the JSON structure in memory and the app re-encrypts the full vault with the same salt and overwrites the file.

Backup/restore: vault.lockbox is portable; restoring is just placing the file on a device and unlocking with the same password.

## Getting started
Clone the repository: git clone https://github.com/youruser/lockbox.git

Install dependencies and build: flutter pub get flutter run

Create a new vault or import an existing encrypted vault file. Use the Password Vault feature to store short secure texts (tweet-sized entries) inside the encrypted vault.


## Contribution and license
Lockbox is open source. Contributions, bug reports and feature requests are welcome via GitHub Pull Requests and Issues. Include tests for cryptographic changes and clearly document any migration steps for vault format updates.

Suggested license: MIT (or choose a license that fits your goals).

## Contact and safety
Never share your mnemonic, xprv or raw private keys.

Use secure backups and consider hardware wallets for large holdings.

For security issues, open an issue on the repository and mark it sensitive; do not publish private keys publicly.