"""
vault.py — Vault data model & persistence for PasswordVault
============================================================
Handles the in-memory representation of entries, serialisation to JSON,
and encrypted read/write of the vault file.

Vault-file binary layout (vault.enc):
  ┌─────────────────────────────────────┐
  │  salt        (32 bytes)             │  ← PBKDF2 salt, stored in plaintext
  │  nonce       (12 bytes)             │  ┐
  │  ciphertext  (variable)             │  │ AES-256-GCM blob
  │  GCM tag     (16 bytes)             │  ┘
  └─────────────────────────────────────┘

The plaintext that gets encrypted is a UTF-8 JSON document:
  {
    "version": 1,
    "entries": {
      "<name>": {
        "username": "...", "password": "...",
        "url": "...", "notes": "...",
        "created": "ISO-8601", "modified": "ISO-8601"
      }
    },
    "wallets": {
      "<name>": {
        "address": "...", "private_key": "...",
        "seed_phrase": "...", "notes": "...",
        "created": "ISO-8601", "modified": "ISO-8601"
      }
    }
  }
"""

import json
import shutil

from datetime import datetime
from pathlib  import Path
from typing   import Dict, List, Optional

import crypto  # local sibling module

VAULT_FORMAT_VERSION = 1


# ── Data model ────────────────────────────────────────────────────────────────
class VaultEntry:
    """
    Immutable-ish container for a single password record.
    All fields are plain strings; encryption happens at the vault level.
    """

    __slots__ = ("name", "username", "password", "url", "notes", "created", "modified")

    def __init__(
        self,
        name:     str,
        username: str = "",
        password: str = "",
        url:      str = "",
        notes:    str = "",
        created:  Optional[str] = None,
        modified: Optional[str] = None,
    ) -> None:
        now = datetime.now().isoformat(timespec="seconds")
        self.name     = name
        self.username = username
        self.password = password
        self.url      = url
        self.notes    = notes
        self.created  = created  or now
        self.modified = modified or now

    # ── Serialisation helpers ─────────────────────────────────────────────────
    def to_dict(self) -> dict:
        """Return a plain dict suitable for JSON serialisation (without *name*)."""
        return {
            "username": self.username,
            "password": self.password,
            "url":      self.url,
            "notes":    self.notes,
            "created":  self.created,
            "modified": self.modified,
        }

    @classmethod
    def from_dict(cls, name: str, data: dict) -> "VaultEntry":
        """Reconstruct a VaultEntry from a deserialised JSON dict."""
        return cls(
            name     = name,
            username = data.get("username", ""),
            password = data.get("password", ""),
            url      = data.get("url",      ""),
            notes    = data.get("notes",    ""),
            created  = data.get("created"),
            modified = data.get("modified"),
        )

    def touch(self) -> None:
        """Update the *modified* timestamp to right now."""
        self.modified = datetime.now().isoformat(timespec="seconds")


# ── Wallet data model ─────────────────────────────────────────────────────────
class WalletEntry:
    """
    Container for a single crypto wallet record.
    Stores address, private key OR seed phrase, and optional notes.
    Encrypted at the vault level — nothing is stored in plaintext.
    """

    __slots__ = ("name", "address", "private_key", "seed_phrase",
                 "notes", "created", "modified")

    def __init__(
        self,
        name:         str,
        address:      str = "",
        private_key:  str = "",
        seed_phrase:  str = "",
        notes:        str = "",
        created:      Optional[str] = None,
        modified:     Optional[str] = None,
    ) -> None:
        now = datetime.now().isoformat(timespec="seconds")
        self.name        = name
        self.address     = address
        self.private_key = private_key
        self.seed_phrase = seed_phrase
        self.notes       = notes
        self.created     = created  or now
        self.modified    = modified or now

    def to_dict(self) -> dict:
        return {
            "address":     self.address,
            "private_key": self.private_key,
            "seed_phrase": self.seed_phrase,
            "notes":       self.notes,
            "created":     self.created,
            "modified":    self.modified,
        }

    @classmethod
    def from_dict(cls, name: str, data: dict) -> "WalletEntry":
        return cls(
            name        = name,
            address     = data.get("address",     ""),
            private_key = data.get("private_key", ""),
            seed_phrase = data.get("seed_phrase", ""),
            notes       = data.get("notes",       ""),
            created     = data.get("created"),
            modified    = data.get("modified"),
        )

    def touch(self) -> None:
        self.modified = datetime.now().isoformat(timespec="seconds")


# ── Vault manager ──────────────────────────────────────────────────────────────
class VaultManager:
    """
    High-level interface for the password vault.

    Typical lifecycle
    -----------------
    1. ``vm = VaultManager()``
    2. ``vm.init(path, master)``     ← first time
       **or**
       ``vm.load(path, master)``     ← subsequent runs
    3. ``vm.add_entry(...)`` / ``vm.get_entry(...)`` / …
    4. Changes are persisted automatically after every mutating operation.
    """

    def __init__(self) -> None:
        self._entries:    Dict[str, VaultEntry]  = {}
        self._wallets:    Dict[str, WalletEntry] = {}
        self._key:        Optional[bytes]         = None
        self._salt:       Optional[bytes]         = None
        self._vault_path: Optional[Path]          = None

    # ── Initialisation & loading ──────────────────────────────────────────────
    def init(self, vault_path: Path, master_password: str) -> None:
        """
        Create a brand-new, empty vault at *vault_path*.

        Raises FileExistsError if a vault already exists at that path.
        """
        if vault_path.exists():
            raise FileExistsError(
                f"A vault already exists at '{vault_path}'.\n"
                "Delete it manually or choose a different location."
            )

        vault_path.parent.mkdir(parents=True, exist_ok=True)

        self._salt       = crypto.generate_salt()
        self._key        = crypto.derive_key(master_password, self._salt)
        self._entries    = {}
        self._vault_path = vault_path

        self._persist()

    def load(self, vault_path: Path, master_password: str) -> None:
        """
        Load and decrypt an existing vault.

        Raises
        ------
        FileNotFoundError   If vault_path does not exist.
        ValueError          If the master password is wrong or the file is corrupt.
        """
        if not vault_path.exists():
            raise FileNotFoundError(
                f"No vault found at '{vault_path}'.\n"
                "Run  python password.py init  to create one."
            )

        raw = vault_path.read_bytes()

        # First 32 bytes are the PBKDF2 salt (stored in plaintext)
        salt      = raw[:crypto.SALT_SIZE]
        encrypted = raw[crypto.SALT_SIZE:]

        key = crypto.derive_key(master_password, salt)

        try:
            plaintext = crypto.decrypt(encrypted, key)
        except Exception:
            # AESGCM raises InvalidTag on wrong key or tampered data
            raise ValueError("Wrong master password or corrupted vault file.")

        data = json.loads(plaintext.decode("utf-8"))

        self._salt       = salt
        self._key        = key
        self._vault_path = vault_path
        self._entries    = {
            name: VaultEntry.from_dict(name, entry_data)
            for name, entry_data in data.get("entries", {}).items()
        }
        # Wallets section — empty dict if vault was created before wallet support
        self._wallets = {
            name: WalletEntry.from_dict(name, w)
            for name, w in data.get("wallets", {}).items()
        }

    def reload_with_new_key(self, master_password: str) -> None:
        """
        Re-derive the key from a new master password and re-save the vault.
        Used when the user wants to change their master password.
        """
        if self._vault_path is None:
            raise RuntimeError("Vault not loaded.")
        self._salt = crypto.generate_salt()   # fresh salt for new password
        self._key  = crypto.derive_key(master_password, self._salt)
        self._persist()

    # ── CRUD operations ───────────────────────────────────────────────────────
    def add_entry(self, entry: VaultEntry) -> None:
        """
        Insert a new entry.

        Raises KeyError if an entry with the same name already exists
        (comparison is case-insensitive).
        """
        if self._name_exists(entry.name):
            raise KeyError(
                f"An entry named '{entry.name}' already exists. "
                "Use a unique name or delete the old entry first."
            )
        self._entries[entry.name] = entry
        self._persist()

    def update_entry(self, entry: VaultEntry) -> None:
        """Replace an existing entry (same name). Raises KeyError if not found."""
        existing_key = self._canonical_key(entry.name)
        if existing_key is None:
            raise KeyError(f"Entry '{entry.name}' not found.")
        entry.touch()
        del self._entries[existing_key]
        self._entries[entry.name] = entry
        self._persist()

    def get_entry(self, name: str) -> Optional[VaultEntry]:
        """Retrieve an entry by name (case-insensitive). Returns None if missing."""
        key = self._canonical_key(name)
        return self._entries[key] if key else None

    def delete_entry(self, name: str) -> bool:
        """
        Remove an entry by name (case-insensitive).

        Returns True on success, False if not found.
        """
        key = self._canonical_key(name)
        if key is None:
            return False
        del self._entries[key]
        self._persist()
        return True

    def list_entries(self) -> List[str]:
        """Return all entry names sorted alphabetically (case-insensitive)."""
        return sorted(self._entries.keys(), key=str.lower)

    def search(self, query: str) -> List[VaultEntry]:
        """
        Fuzzy-search entries.

        Scores each entry against *query* across name, username, and URL fields.
        Returns entries sorted from best to worst match, duplicates removed.
        """
        q = query.lower()
        scored: List[tuple] = []

        for entry in self._entries.values():
            score = max(
                _fuzzy_score(q, entry.name.lower()),
                _fuzzy_score(q, entry.username.lower()),
                _fuzzy_score(q, entry.url.lower()),
            )
            if score > 0:
                scored.append((score, entry))

        scored.sort(key=lambda t: -t[0])
        return [e for _, e in scored]

    # ── Backup ────────────────────────────────────────────────────────────────
    def backup(self, backup_dir: Path) -> Path:
        """
        Copy the encrypted vault file to *backup_dir* with a timestamp suffix.

        Returns the path of the created backup file.
        """
        if self._vault_path is None:
            raise RuntimeError("Vault not loaded — cannot backup.")

        backup_dir.mkdir(parents=True, exist_ok=True)
        timestamp   = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_path = backup_dir / f"vault_backup_{timestamp}.enc"
        shutil.copy2(self._vault_path, backup_path)
        return backup_path

    # ── Properties ────────────────────────────────────────────────────────────
    @property
    def entry_count(self) -> int:
        return len(self._entries)

    @property
    def key(self) -> Optional[bytes]:
        """Expose the derived key so the session layer can cache it."""
        return self._key

    @property
    def salt(self) -> Optional[bytes]:
        return self._salt

    # ── Internal helpers ──────────────────────────────────────────────────────
    def _persist(self) -> None:
        """Serialise entries + wallets to JSON, encrypt, write to disk."""
        payload = {
            "version": VAULT_FORMAT_VERSION,
            "entries": {
                name: entry.to_dict()
                for name, entry in self._entries.items()
            },
            "wallets": {
                name: w.to_dict()
                for name, w in self._wallets.items()
            },
        }
        plaintext = json.dumps(payload, ensure_ascii=False, indent=None).encode("utf-8")
        blob      = crypto.encrypt(plaintext, self._key)
        self._vault_path.write_bytes(self._salt + blob)

    def _name_exists(self, name: str) -> bool:
        return any(k.lower() == name.lower() for k in self._entries)

    def _canonical_key(self, name: str) -> Optional[str]:
        target = name.lower()
        for k in self._entries:
            if k.lower() == target:
                return k
        return None

    def _wallet_key(self, name: str) -> Optional[str]:
        target = name.lower()
        for k in self._wallets:
            if k.lower() == target:
                return k
        return None

    # ── Wallet CRUD ───────────────────────────────────────────────────────────
    def add_wallet(self, wallet: "WalletEntry") -> None:
        if self._wallet_key(wallet.name):
            raise KeyError(f"Wallet '{wallet.name}' already exists.")
        self._wallets[wallet.name] = wallet
        self._persist()

    def get_wallet(self, name: str) -> Optional["WalletEntry"]:
        key = self._wallet_key(name)
        return self._wallets[key] if key else None

    def update_wallet(self, wallet: "WalletEntry") -> None:
        key = self._wallet_key(wallet.name)
        if key is None:
            raise KeyError(f"Wallet '{wallet.name}' not found.")
        wallet.touch()
        del self._wallets[key]
        self._wallets[wallet.name] = wallet
        self._persist()

    def delete_wallet(self, name: str) -> bool:
        key = self._wallet_key(name)
        if key is None:
            return False
        del self._wallets[key]
        self._persist()
        return True

    def list_wallets(self) -> List[str]:
        return sorted(self._wallets.keys(), key=str.lower)

    @property
    def wallet_count(self) -> int:
        return len(self._wallets)


# ── Fuzzy scoring ─────────────────────────────────────────────────────────────
def _fuzzy_score(query: str, target: str) -> int:
    """
    Lightweight substring/subsequence scorer — no external deps needed.

    Scoring tiers:
      100 + 2×len  Exact substring match (highest priority)
      1..len-1     All query characters appear in order (subsequence)
      0            No match
    """
    if not query:
        return 0

    # Tier 1: exact substring
    if query in target:
        return 100 + len(query) * 2

    # Tier 2: subsequence — every char of query appears in order inside target
    qi = 0
    for ch in target:
        if qi < len(query) and ch == query[qi]:
            qi += 1
    if qi == len(query):
        return qi  # score equals number of matched chars

    return 0
