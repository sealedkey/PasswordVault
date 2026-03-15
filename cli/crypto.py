"""
crypto.py — Encryption engine for PasswordVault
================================================
All cryptographic operations live here. Nothing else in the project
touches raw bytes or keys directly.

Algorithms used:
  • Key derivation : PBKDF2-HMAC-SHA256  (600 000 iterations, 32-byte key)
  • Encryption     : AES-256-GCM          (authenticated, no padding needed)
  • Salt           : 32 random bytes      (unique per vault)
  • Nonce          : 12 random bytes      (unique per write operation)
  • Auth tag       : 16 bytes             (appended automatically by AESGCM)

Binary layout of an encrypted blob:
  [ nonce: 12 bytes ][ ciphertext + GCM tag: N+16 bytes ]

Binary layout of vault.enc on disk:
  [ salt: 32 bytes ][ encrypted blob ]
"""

import os
import secrets
import string

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

# ── Constants ────────────────────────────────────────────────────────────────
PBKDF2_ITERATIONS = 600_000   # NIST-recommended minimum as of 2023
SALT_SIZE  = 32               # bytes — stored at the front of vault.enc
KEY_SIZE   = 32               # bytes — 256-bit AES key
NONCE_SIZE = 12               # bytes — 96-bit nonce for GCM (RFC 5116)


# ── Key derivation ────────────────────────────────────────────────────────────
def derive_key(master_password: str, salt: bytes) -> bytes:
    """
    Stretch a human-chosen master password into a 256-bit cryptographic key.

    Parameters
    ----------
    master_password : str   Plain-text master password entered by the user.
    salt            : bytes 32 random bytes stored in the vault file header.

    Returns
    -------
    bytes  32-byte derived key suitable for AES-256.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(master_password.encode("utf-8"))


# ── Symmetric encryption / decryption ─────────────────────────────────────────
def encrypt(plaintext: bytes, key: bytes) -> bytes:
    """
    Encrypt *plaintext* with AES-256-GCM.

    A fresh 12-byte nonce is generated for every call so encrypting the same
    data twice yields different ciphertexts (IND-CPA security).

    Returns
    -------
    bytes  nonce (12 B) + ciphertext + GCM authentication tag (16 B).
    """
    nonce  = os.urandom(NONCE_SIZE)
    aesgcm = AESGCM(key)
    # AESGCM.encrypt returns ciphertext || tag (tag is always 16 bytes)
    ct     = aesgcm.encrypt(nonce, plaintext, associated_data=None)
    return nonce + ct


def decrypt(blob: bytes, key: bytes) -> bytes:
    """
    Decrypt an AES-256-GCM *blob* produced by :func:`encrypt`.

    Raises
    ------
    cryptography.exceptions.InvalidTag
        If the key is wrong **or** the data has been tampered with.
        The caller catches this and surfaces it as "Wrong master password."
    """
    nonce      = blob[:NONCE_SIZE]
    ciphertext = blob[NONCE_SIZE:]
    aesgcm     = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, associated_data=None)


# ── Helpers ───────────────────────────────────────────────────────────────────
def generate_salt() -> bytes:
    """Return 32 cryptographically-secure random bytes for use as a PBKDF2 salt."""
    return os.urandom(SALT_SIZE)


def generate_password(
    length:      int  = 20,
    use_upper:   bool = True,
    use_digits:  bool = True,
    use_symbols: bool = True,
) -> str:
    """
    Generate a strong random password using the *secrets* module (CSPRNG).

    At least one character from each enabled character class is guaranteed
    to be present; the rest of the password is filled randomly and then
    shuffled so the guaranteed characters don't always appear at fixed offsets.

    Parameters
    ----------
    length      : int   Total password length (minimum 8, default 20).
    use_upper   : bool  Include A-Z.
    use_digits  : bool  Include 0-9.
    use_symbols : bool  Include special characters.

    Returns
    -------
    str  The generated password.
    """
    if length < 8:
        length = 8

    # Build alphabet and seed required characters
    alphabet: str = string.ascii_lowercase
    required: list[str] = [secrets.choice(string.ascii_lowercase)]

    if use_upper:
        alphabet += string.ascii_uppercase
        required.append(secrets.choice(string.ascii_uppercase))

    if use_digits:
        alphabet += string.digits
        required.append(secrets.choice(string.digits))

    if use_symbols:
        symbols   = "!@#$%^&*()-_=+[]{}|;:,.<>?"
        alphabet += symbols
        required.append(secrets.choice(symbols))

    # Fill remaining slots from the full alphabet
    filler   = [secrets.choice(alphabet) for _ in range(length - len(required))]
    password = required + filler

    # Shuffle in-place using the CSPRNG
    secrets.SystemRandom().shuffle(password)
    return "".join(password)
