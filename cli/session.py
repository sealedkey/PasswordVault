"""
session.py — Auto-lock / session caching for PasswordVault
============================================================
Because every CLI invocation is a fresh process, "keeping the vault
unlocked" means persisting the derived AES key between processes.

How it works
------------
After a successful master-password prompt the derived key + salt are
base64-encoded and written to a small JSON file in the system temp
directory. The file is named with a hash of the vault path so multiple
vaults can coexist without conflicts.

On the next invocation that file is read back and, if it hasn't expired,
the user is NOT asked for their master password again.

Security trade-offs
-------------------
• Storing any key material on disk is inherently a trade-off between
  usability and security. The session file is written with mode 0o600
  (owner-read-only) where the OS supports it (Linux/macOS). Windows
  does not honour chmod, but the file lives in a user-private TEMP dir.
• The session expires after DEFAULT_TIMEOUT_MINUTES of inactivity and
  is deleted on explicit `password lock`.
• Users who want maximum security can set SESSION_TIMEOUT_MINUTES=0 in
  their environment to disable session caching entirely (always prompt).

File layout  (~/.vault_session_<8-char vault hash>.json)
---------------------------------------------------------
{
  "key":     "<base64-encoded 32-byte AES key>",
  "salt":    "<base64-encoded 32-byte PBKDF2 salt>",
  "expires": <unix timestamp float>
}
"""

import base64
import hashlib
import json
import os
import tempfile
import time

from pathlib import Path
from typing  import Optional, Tuple

# ── Configuration ─────────────────────────────────────────────────────────────
_DEFAULT_TIMEOUT_MINUTES: int = 15

# Allow env override: SESSION_TIMEOUT_MINUTES=0  → always prompt
_TIMEOUT_SECONDS: int = int(
    os.environ.get("SESSION_TIMEOUT_MINUTES", _DEFAULT_TIMEOUT_MINUTES)
) * 60


def _session_file(vault_path: Path) -> Path:
    """
    Return a unique session-file path in the system temp dir derived from
    the canonical absolute vault path.  This allows multiple vaults to
    maintain independent sessions.
    """
    canon  = str(vault_path.resolve())
    digest = hashlib.sha256(canon.encode()).hexdigest()[:8]
    return Path(tempfile.gettempdir()) / f".pv_session_{digest}.json"


# ── Public API ────────────────────────────────────────────────────────────────
def save(vault_path: Path, key: bytes, salt: bytes) -> None:
    """
    Persist *key* and *salt* to a time-limited session file.

    If SESSION_TIMEOUT_MINUTES is 0 (or negative) the session is never
    written, effectively disabling the cache.
    """
    if _TIMEOUT_SECONDS <= 0:
        return  # session caching disabled by the user

    payload = {
        "key":     base64.b64encode(key).decode(),
        "salt":    base64.b64encode(salt).decode(),
        "expires": time.time() + _TIMEOUT_SECONDS,
    }

    sf = _session_file(vault_path)
    sf.write_text(json.dumps(payload))

    # Restrict to owner-only on POSIX systems
    try:
        os.chmod(sf, 0o600)
    except (AttributeError, NotImplementedError, OSError):
        pass  # Windows — file is in a user-private TEMP dir anyway


def load(vault_path: Path) -> Optional[Tuple[bytes, bytes]]:
    """
    Try to load a cached session for *vault_path*.

    Returns
    -------
    (key, salt) if a valid, non-expired session exists; otherwise None.
    """
    if _TIMEOUT_SECONDS <= 0:
        return None

    sf = _session_file(vault_path)
    if not sf.exists():
        return None

    try:
        data = json.loads(sf.read_text())
    except (json.JSONDecodeError, OSError):
        clear(vault_path)
        return None

    if time.time() > data.get("expires", 0):
        clear(vault_path)
        return None

    try:
        key  = base64.b64decode(data["key"])
        salt = base64.b64decode(data["salt"])
        return key, salt
    except (KeyError, ValueError):
        clear(vault_path)
        return None


def refresh(vault_path: Path) -> None:
    """
    Reset the expiry timer on an existing session (called after every
    successful command to implement sliding-window inactivity timeout).
    """
    if _TIMEOUT_SECONDS <= 0:
        return

    sf = _session_file(vault_path)
    if not sf.exists():
        return

    try:
        data = json.loads(sf.read_text())
        data["expires"] = time.time() + _TIMEOUT_SECONDS
        sf.write_text(json.dumps(data))
    except (json.JSONDecodeError, OSError):
        pass


def clear(vault_path: Path) -> bool:
    """
    Delete the session file, effectively locking the vault.

    Returns True if a session was present and deleted, False otherwise.
    """
    sf = _session_file(vault_path)
    if sf.exists():
        try:
            sf.unlink()
            return True
        except OSError:
            pass
    return False


def timeout_minutes() -> int:
    """Return the configured session timeout in whole minutes (for display)."""
    return _TIMEOUT_SECONDS // 60
