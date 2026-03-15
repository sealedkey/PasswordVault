# PasswordVault

A local, offline password manager for the terminal.
All data is encrypted with **AES-256-GCM** and never leaves your machine.

---

## Project structure

```
PasswordVault/
├── vault.enc          ← encrypted vault (created on first init)
├── backups/           ← timestamped encrypted backups
├── requirements.txt
└── cli/
    ├── password.py    ← entry point / CLI
    ├── crypto.py      ← AES-256-GCM + PBKDF2 engine
    ├── vault.py       ← vault data model & persistence
    └── session.py     ← auto-lock / session cache
```

---

## Installation

**Requires Python 3.10 or newer.**

```powershell
# 1. Navigate to the project folder
cd PasswordVault

# 2. (Recommended) create a virtual environment
python -m venv .venv
.venv\Scripts\Activate.ps1      # PowerShell
# source .venv/bin/activate     # Linux / macOS

# 3. Install dependencies
pip install -r requirements.txt
```

---

## Quick start

```powershell
# Create your vault (first time only)
python cli/password.py init

# Add a password
python cli/password.py add github

# Retrieve it
python cli/password.py get github

# Show the password in plaintext
python cli/password.py get github --show

# Copy password to clipboard
python cli/password.py copy github
```

---

## All commands

| Command | Description |
|---|---|
| `init` | Create a new vault |
| `add <name>` | Add a new entry (prompts for all fields) |
| `get <name>` | Display a stored entry (password masked by default) |
| `get <name> --show` | Display with password visible |
| `list` | List all entry names |
| `search <query>` | Fuzzy-search by name, username, or URL |
| `generate` | Generate a random password |
| `generate --length 32` | Specify length |
| `generate --no-symbols` | Exclude symbols |
| `backup` | Save encrypted backup to `backups/` |
| `copy <name>` | Copy password to clipboard |
| `delete <name>` | Permanently remove an entry |
| `lock` | Lock vault (clears session) |

---

## Security model

| Layer | Detail |
|---|---|
| **Cipher** | AES-256-GCM (authenticated — detects tampering) |
| **Key derivation** | PBKDF2-HMAC-SHA256, 600 000 iterations |
| **Salt** | 32 random bytes, unique per vault |
| **Nonce** | 12 random bytes, regenerated on every save |
| **Storage** | One encrypted binary file — no plaintext ever written |
| **Session** | Derived key cached in `%TEMP%` for 15 min (configurable) |

### Change the session timeout

Set the environment variable before running any command:

```powershell
$env:SESSION_TIMEOUT_MINUTES = "5"    # lock after 5 minutes
$env:SESSION_TIMEOUT_MINUTES = "0"    # always prompt (most secure)
```

---

## Clipboard note

`password copy` requires **pyperclip**.
On Linux you also need a clipboard backend:

```bash
sudo apt install xclip   # or xsel
```

---

## Backups

Backups are encrypted with the **same master password** as the live vault.
To restore a backup, copy it over `vault.enc`:

```powershell
copy backups\vault_backup_20260314_120000.enc vault.enc
```

---

## Troubleshooting

**"Wrong master password or corrupted vault"**
→ You entered the wrong password, or `vault.enc` is damaged.
→ Restore from a backup if available.

**Clipboard doesn't work on Windows**
→ Make sure you are running in a real terminal (not inside an IDE output pane).

**Script execution policy on PowerShell**
```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```
