# PasswordVault

Local, offline, terminal-based password manager.
Encrypted with AES-256-GCM. No accounts, no cloud, no telemetry.
All data stays on the machine that created it.

---

## Security model

| Layer | Implementation |
|---|---|
| Cipher | AES-256-GCM — authenticated encryption. Detects tampering via auth tag. |
| Key derivation | PBKDF2-HMAC-SHA256, 600 000 iterations (NIST SP 800-132 compliant) |
| Salt | 32 cryptographically random bytes, unique per vault, stored in vault header |
| Nonce | 12 random bytes, regenerated on every write |
| Storage | Single binary file — no plaintext ever written to disk |
| Session cache | Derived key cached in `%TEMP%` with configurable sliding inactivity timeout |
| Brute-force protection | Progressive lockout after 5 consecutive failures (doubling, capped at 10 min) |
| Dictionary detection | 50+ common passwords and keyboard walks detected and flagged |
| Shell history | Sensitive commands auto-removed from PSReadLine history on Windows |

Wrong master password or any byte-level tampering → immediate rejection via GCM auth tag verification.
The master password itself is never stored — not even a hash of it.

---

## Requirements

- Python 3.10 or later
- Windows / Linux / macOS

---

## Installation

**Windows (recommended)**

```powershell
cd C:\path\to\PasswordVault
.\install.ps1
```

The installer adds the project directory to the current user's PATH and installs dependencies.
No administrator rights required.

**Linux / macOS**

```bash
pip install -r requirements.txt
python cli/password.py init
```

---

## Quick start

```powershell
password init                       # create a new vault (prompts for master password)
password add github                 # add an entry
password get github                 # show entry (password masked)
password get github --show          # show entry with password in plaintext
password edit github                # edit fields one by one (Enter = keep current)
password list                       # list all entry names
password search git                 # fuzzy-search by name, username, or URL
password copy github                # copy password to clipboard
password delete github              # permanently remove an entry
password generate --length 32       # generate a strong password (not stored)
password backup                     # encrypted backup to backups/
password lock                       # clear session (force re-auth on next command)
password guide                      # full command reference
```

---

## Crypto wallets

Wallet entries store address, private key, and seed phrase in the same encrypted vault.
Backup creates a separately-encrypted file that does not require the master password to decrypt.

```powershell
password wallet add bitcoin
password wallet get bitcoin
password wallet get bitcoin --show  # reveal private key and seed phrase
password wallet edit bitcoin        # edit fields one by one
password wallet list
password wallet delete bitcoin
password wallet backup bitcoin      # export to encrypted file (separate export password)
password wallet restore <file>      # decrypt and display backup
```

---

## Session timeout

The derived key is cached so PBKDF2 (600 000 iterations) only runs once per session.
The cache expires automatically after inactivity.

Default timeout: 30 minutes. Override with an environment variable:

```powershell
$env:SESSION_TIMEOUT_MINUTES = 60   # Windows PowerShell
export SESSION_TIMEOUT_MINUTES=60   # Linux / macOS
```

Set to `0` to disable caching (always prompt).

---

## DEV_MODE

Copy `example/config.sample` to `config.json` (project root) and set `"DEV_MODE": true`
to enable verbose debug output. `config.json` is git-ignored and never committed.

---

## Project structure

```
PasswordVault/
├── cli/
│   ├── password.py       CLI entry point — all commands
│   ├── crypto.py         AES-256-GCM + PBKDF2 (no business logic)
│   ├── vault.py          vault model, serialisation, fuzzy search
│   ├── session.py        inactivity auto-lock
│   └── bruteforce.py     brute-force / dictionary attack detection
├── .github/
│   └── workflows/
│       └── scan.yml      CI: sensitive-file scan, lint, tests, dep audit
├── .githooks/
│   └── prevent_secrets.sh  pre-commit hook (activate: git config core.hooksPath .githooks)
├── example/
│   ├── config.sample     copy to config.json to configure DEV_MODE
│   ├── entry.sample      example password entry structure (no real data)
│   └── wallet.sample     example wallet entry structure (no real data)
├── tests/
│   └── test_edit_command.py  unit tests for edit functionality
├── vault.example         annotated vault structure reference (no real data)
├── vault.enc             your encrypted vault (git-ignored)
├── backups/              encrypted timestamped backups (git-ignored)
├── config.json           local configuration (git-ignored)
├── install.ps1           Windows PATH installer
├── uninstall.ps1         clean removal
├── password.bat          Windows command wrapper
└── requirements.txt
```

---

## Dependencies

```
cryptography>=41.0.0   # AES-256-GCM, PBKDF2 — widely audited
pyperclip>=1.8.2       # clipboard support (optional)
```

Two runtime dependencies. Both are standard, widely audited libraries.

---

## What is NOT stored

- Master password (not even a hash)
- Any plaintext credential at any point during a write operation
- Any data outside the local vault file
- Any data transmitted over a network

---

## Activating the pre-commit hook

```bash
git config core.hooksPath .githooks
```

Blocks commits containing `vault.enc`, files inside `backups/`, `.env` files,
private key files, and PasswordVault session/state files.

---

## Running tests

```bash
pip install pytest
python -m pytest tests/ -v
```

---

## License

Non-Commercial — free to use, modify, and share.
**Selling this software or using it as part of a commercial product is not permitted**
without explicit written permission from the copyright holder.
See [LICENSE](LICENSE) for full terms.

---

## Disclaimer

This software is provided as-is for personal use and educational purposes.
Encryption is only as strong as the master password chosen by the user.
The author assumes no liability for data loss, credential exposure, or any
damages arising from the use or misuse of this software.
Back up your vault file. Back up your master password in a secure location.
There is no recovery mechanism if the master password is lost.

---

## Author / Dev / Owner

**sealedkey**

Contributions, issue reports, and pull requests are welcome.
