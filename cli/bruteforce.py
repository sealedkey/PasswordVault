"""
bruteforce.py - Brute-force & dictionary attack detection
==========================================================
Tracks failed unlock attempts per vault file and implements:

  - Progressive lockout after MAX_ATTEMPTS consecutive failures
    (lockout duration doubles on each repeat attack, capped at 10 min)
  - Common-password / dictionary pattern detection
  - Playful but professional warning messages

State is stored in a small JSON file in the system temp directory,
named with a hash of the vault path so multiple vaults are independent.

State file layout:
  {
    "failures":    <int>,    <- consecutive failed attempts since last success
    "locked_until": <float>, <- unix timestamp; 0 if not locked
    "total_locks":  <int>    <- how many lockouts have occurred (drives backoff)
  }

Nothing sensitive is stored in this file.
"""

import hashlib
import json
import random
import tempfile
import time

from pathlib import Path
from typing  import Optional

# ── Tuning constants ──────────────────────────────────────────────────────────
MAX_ATTEMPTS      = 5    # consecutive failures before lockout
BASE_LOCKOUT_SEC  = 60   # lockout duration for the first offence
MAX_LOCKOUT_SEC   = 600  # hard cap (10 minutes)

# ── Top common / dictionary passwords ────────────────────────────────────────
# Inline subset — enough to catch wordlist spraying without shipping rockyou.
_COMMON: set[str] = {
    "password", "123456", "12345678", "qwerty", "abc123", "monkey",
    "1234567", "letmein", "trustno1", "dragon", "baseball", "iloveyou",
    "master", "sunshine", "shadow", "passw0rd", "123123", "654321",
    "superman", "qazwsx", "michael", "football", "welcome", "login",
    "admin", "admin123", "root", "toor", "pass", "test", "guest",
    "default", "1234", "12345", "123456789", "111111", "000000",
    "696969", "121212", "777777", "hunter2", "qwerty123", "princess",
    "rockyou", "abc", "password1", "password2", "changeme", "letmein1",
    "zxcvbnm", "1q2w3e4r", "qwertyuiop", "iloveyou1", "myspace1",
}

# Keyboard walks and sequential runs
_WALKS: list[str] = [
    "1234", "2345", "3456", "4567", "5678", "6789", "7890",
    "abcd", "bcde", "qwer", "wert", "asdf", "sdfg", "zxcv",
]

# ── Message banks ─────────────────────────────────────────────────────────────
_MSG_LOCKOUT: list[str] = [
    "Too many failed attempts. Vault temporarily locked. Coffee break?",
    "Access denied. Maybe the password is written somewhere safe.",
    "Vault locked. If you forgot it, it is gone. That is the point.",
    "Multiple failed attempts detected. Taking a break on your behalf.",
    "Vault is taking a nap. Try again later.",
]

_MSG_DICT: list[str] = [
    "Dictionary attack detected. This vault deserves better.",
    "Common password list detected. Bold strategy. Vault disagrees.",
    "Scanning attempt pattern... predictable.",
    "Password list recognised. Impressive collection, wrong target.",
    "rockyou.txt vibes detected. Respectfully: no.",
]

_MSG_WRONG: list[str] = [
    "Wrong password.",
    "Incorrect master password.",
    "Access denied.",
    "Not quite.",
]


# ── Internal helpers ──────────────────────────────────────────────────────────
def _state_path(vault_path: Path) -> Path:
    digest = hashlib.sha256(str(vault_path.resolve()).encode()).hexdigest()[:8]
    return Path(tempfile.gettempdir()) / f".pv_bf_{digest}.json"


def _load(vault_path: Path) -> dict:
    p = _state_path(vault_path)
    if not p.exists():
        return {"failures": 0, "locked_until": 0.0, "total_locks": 0}
    try:
        return json.loads(p.read_text())
    except Exception:
        return {"failures": 0, "locked_until": 0.0, "total_locks": 0}


def _save(vault_path: Path, state: dict) -> None:
    try:
        _state_path(vault_path).write_text(json.dumps(state))
    except Exception:
        pass


# ── Public API ────────────────────────────────────────────────────────────────
def check_lockout(vault_path: Path) -> Optional[float]:
    """
    Return remaining lockout seconds if the vault is currently locked,
    or None if the user may attempt authentication.
    """
    state = _load(vault_path)
    remaining = state.get("locked_until", 0.0) - time.time()
    return remaining if remaining > 0 else None


def record_success(vault_path: Path) -> None:
    """Reset failure counter after a successful unlock."""
    try:
        _state_path(vault_path).unlink(missing_ok=True)
    except Exception:
        pass


def record_failure(vault_path: Path, attempted: str) -> dict:
    """
    Record one failed attempt.

    Returns
    -------
    dict with keys:
      locked      bool    — vault is now locked
      remaining   float   — seconds until unlock (if locked)
      message     str     — human-readable message to display
      is_dict     bool    — pattern looks like a wordlist attempt
    """
    state   = _load(vault_path)
    is_dict = _looks_like_dict(attempted)

    state["failures"] = state.get("failures", 0) + 1
    attempts_left     = MAX_ATTEMPTS - state["failures"]

    result = {
        "locked":    False,
        "remaining": 0.0,
        "message":   random.choice(_MSG_DICT) if is_dict else random.choice(_MSG_WRONG),
        "is_dict":   is_dict,
        "attempts_left": max(0, attempts_left),
    }

    if state["failures"] >= MAX_ATTEMPTS:
        locks    = state.get("total_locks", 0)
        duration = min(BASE_LOCKOUT_SEC * (2 ** locks), MAX_LOCKOUT_SEC)

        state["locked_until"] = time.time() + duration
        state["total_locks"]  = locks + 1
        state["failures"]     = 0

        result.update({
            "locked":    True,
            "remaining": duration,
            "message":   random.choice(_MSG_LOCKOUT),
        })

    _save(vault_path, state)
    return result


def failure_count(vault_path: Path) -> int:
    return _load(vault_path).get("failures", 0)


def _looks_like_dict(password: str) -> bool:
    """Heuristic: does this look like a wordlist / trivial attempt?"""
    pw = password.lower().strip()
    if pw in _COMMON:
        return True
    if len(password) < 5:
        return True
    for walk in _WALKS:
        if walk in pw:
            return True
    return False
