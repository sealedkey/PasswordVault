#!/usr/bin/env python3
"""
password.py — PasswordVault CLI entry point
============================================
Run from the PasswordVault/ project root:

    python cli/password.py <command> [args]

Or from inside cli/:

    python password.py <command> [args]

Available commands
------------------
  init                 Create a new vault
  add  <name>          Add a new password entry
  get  <name>          Show a stored entry
  list                 List all account names
  search <query>       Fuzzy-search entries
  generate             Generate a strong random password
  backup               Create an encrypted backup
  copy <name>          Copy password to clipboard  (requires pyperclip)
  delete <name>        Permanently remove an entry
  lock                 Clear the session (force re-auth next time)
"""

# ── Stdlib ────────────────────────────────────────────────────────────────────
import argparse
import getpass
import os
import sys
import textwrap
from pathlib import Path

# ── Make sibling modules importable regardless of CWD ────────────────────────
_CLI_DIR = Path(__file__).resolve().parent
if str(_CLI_DIR) not in sys.path:
    sys.path.insert(0, str(_CLI_DIR))

import crypto      # noqa: E402
import vault       # noqa: E402
import session     # noqa: E402
import bruteforce  # noqa: E402

# ── Project paths ─────────────────────────────────────────────────────────────
_PROJECT_DIR = _CLI_DIR.parent
_VAULT_FILE  = _PROJECT_DIR / "vault.enc"
_BACKUP_DIR  = _PROJECT_DIR / "backups"
_CONFIG_FILE = _PROJECT_DIR / "config.json"


# ── DEV_MODE ──────────────────────────────────────────────────────────────────
def _load_dev_mode() -> bool:
    """
    Return True if DEV_MODE is enabled in config.json.

    config.json is git-ignored and never committed.
    Copy example/config.sample → config.json and set "DEV_MODE": true
    to enable development mode.

    DEV_MODE effects:
      - Verbose output for session / brute-force events
      - Extended error messages with internal state hints
      - Humorous lockout messages are always shown (not randomly selected)
    """
    try:
        import json
        cfg = json.loads(_CONFIG_FILE.read_text(encoding="utf-8"))
        return bool(cfg.get("DEV_MODE", False))
    except Exception:
        return False

DEV_MODE: bool = _load_dev_mode()


# ══════════════════════════════════════════════════════════════════════════════
#  PowerShell history protection
# ══════════════════════════════════════════════════════════════════════════════
def _clear_ps_history() -> None:
    """
    Remove the last line from the PSReadLine history file so that
    sensitive commands (init, add, get --show, wallet add/get) are not
    persisted to disk in plaintext.

    Only runs on Windows; silently skips on Linux/macOS.
    """
    if sys.platform != "win32":
        return
    try:
        history_file = (
            Path.home()
            / "AppData/Roaming/Microsoft/Windows/PowerShell"
            / "PSReadLine/ConsoleHost_history.txt"
        )
        if not history_file.exists():
            return
        lines = history_file.read_text(encoding="utf-8", errors="replace").splitlines()
        if lines:
            # Remove the last entry (the command that just ran)
            history_file.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
    except Exception:
        pass  # Never crash the main flow over a history-cleanup failure


# ══════════════════════════════════════════════════════════════════════════════
#  Terminal colour helpers (no external deps — pure ANSI)
# ══════════════════════════════════════════════════════════════════════════════
def _supports_color() -> bool:
    """True when the terminal is likely to render ANSI codes."""
    if os.environ.get("NO_COLOR"):
        return False
    if sys.platform == "win32":
        # Windows 10 1607+ supports ANSI in conhost / Windows Terminal
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32          # type: ignore[attr-defined]
            # Enable VIRTUAL_TERMINAL_PROCESSING (flag 0x0004)
            kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
            return True
        except Exception:
            return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


_COLOR = _supports_color()

def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _COLOR else text

def green(t: str)   -> str: return _c("32", t)
def red(t: str)     -> str: return _c("31", t)
def yellow(t: str)  -> str: return _c("33", t)
def cyan(t: str)    -> str: return _c("36", t)
def bold(t: str)    -> str: return _c("1",  t)
def dim(t: str)     -> str: return _c("2",  t)

def ok(msg: str)    -> None: print(green(f"  ✔  {msg}"))
def err(msg: str)   -> None: print(red(  f"  ✖  {msg}"), file=sys.stderr)
def info(msg: str)  -> None: print(cyan( f"  ℹ  {msg}"))
def warn(msg: str)  -> None: print(yellow(f"  ⚠  {msg}"))

def _hr(char: str = "─", width: int = 56) -> None:
    print(dim(char * width))

def _field(label: str, value: str, mask: bool = False) -> None:
    if not value:
        shown = dim("(empty)")
    elif mask:
        shown = "•" * min(len(value), 16)   # masked: bullet dots, max 16
    else:
        shown = value                        # plain display
    print(f"  {cyan(label + ':'): <22} {shown}")


# ══════════════════════════════════════════════════════════════════════════════
#  Master-password prompt & session management
# ══════════════════════════════════════════════════════════════════════════════
def _prompt_master(confirm: bool = False) -> str:
    """
    Prompt the user for their master password.

    Parameters
    ----------
    confirm : bool  If True (used during `init`), ask twice and verify they match.
    """
    while True:
        pw = getpass.getpass(cyan("  Master password: "))
        if not pw:
            err("Master password cannot be empty.")
            continue
        if not confirm:
            return pw
        pw2 = getpass.getpass(cyan("  Confirm master password: "))
        if pw == pw2:
            return pw
        err("Passwords do not match. Try again.")


def _load_vault_authed(vm: vault.VaultManager) -> bool:
    """
    Unlock *vm* either from a cached session or by prompting.

    Returns True on success, False if anything goes wrong.
    """
    # 1. Try cached session first (no prompt needed)
    cached = session.load(_VAULT_FILE)
    if cached:
        key, salt = cached
        try:
            # Re-use the cached key directly by patching the manager internals.
            # This avoids re-deriving (slow PBKDF2) on every command.
            raw       = _VAULT_FILE.read_bytes()
            encrypted = raw[crypto.SALT_SIZE:]
            plaintext = crypto.decrypt(encrypted, key)

            import json
            data = json.loads(plaintext.decode("utf-8"))
            vm._salt       = salt
            vm._key        = key
            vm._vault_path = _VAULT_FILE
            vm._entries    = {
                name: vault.VaultEntry.from_dict(name, e)
                for name, e in data.get("entries", {}).items()
            }
            # FIX: also restore wallets — was missing, causing wallet list/get
            # to always return empty when a session cache was active
            vm._wallets = {
                name: vault.WalletEntry.from_dict(name, w)
                for name, w in data.get("wallets", {}).items()
            }
            # Refresh the sliding-window timer
            session.refresh(_VAULT_FILE)
            if DEV_MODE:
                info(f"[DEV] Session cache hit — PBKDF2 skipped  "
                     f"entries={len(vm._entries)}  wallets={len(vm._wallets)}")
            return True
        except Exception as _exc:
            if DEV_MODE:
                warn(f"[DEV] Session cache invalid — forcing re-auth: {_exc}")
            session.clear(_VAULT_FILE)  # stale / corrupt session → re-auth

    # 2. Full authentication — with brute-force / lockout protection
    for attempt in range(3):

        # Check lockout before every attempt
        remaining = bruteforce.check_lockout(_VAULT_FILE)
        if remaining:
            mins = int(remaining // 60)
            secs = int(remaining % 60)
            err(f"Vault is locked. Try again in {mins}m {secs}s.")
            return False

        master = _prompt_master()
        try:
            vm.load(_VAULT_FILE, master)
            bruteforce.record_success(_VAULT_FILE)
            session.save(_VAULT_FILE, vm.key, vm.salt)
            if DEV_MODE:
                info(f"[DEV] Auth OK — PBKDF2 derived key cached to session")
            return True
        except ValueError:
            result = bruteforce.record_failure(_VAULT_FILE, master)
            err(result["message"])
            if DEV_MODE:
                info(f"[DEV] bruteforce state: failures={bruteforce.failure_count(_VAULT_FILE)}  "
                     f"is_dict={result['is_dict']}  locked={result['locked']}")
            if result["locked"]:
                mins = int(result["remaining"] // 60)
                secs = int(result["remaining"] % 60)
                warn(f"Vault locked for {mins}m {secs}s.")
                return False
            if result["is_dict"]:
                info("Hint: your master password should be something unique.")
            left = result.get("attempts_left", 0)
            if left > 0:
                warn(f"{left} attempt(s) remaining before lockout.")

    return False


# ══════════════════════════════════════════════════════════════════════════════
#  Command handlers
# ══════════════════════════════════════════════════════════════════════════════

# ── init ──────────────────────────────────────────────────────────────────────
def cmd_init(_args: argparse.Namespace) -> int:
    """Create a new, empty vault."""
    if _VAULT_FILE.exists():
        err(f"A vault already exists at '{_VAULT_FILE}'.")
        info("Delete vault.enc manually to start fresh.")
        return 1

    print()
    info("Creating a new password vault.")
    info("Choose a strong master password — it cannot be recovered if lost.")
    print()

    master = _prompt_master(confirm=True)

    vm = vault.VaultManager()
    try:
        vm.init(_VAULT_FILE, master)
    except Exception as exc:
        err(f"Failed to create vault: {exc}")
        return 1

    session.save(_VAULT_FILE, vm.key, vm.salt)
    print()
    ok(f"Vault created at '{_VAULT_FILE}'")
    info(f"Session will auto-lock after {session.timeout_minutes()} minutes of inactivity.")
    print()
    return 0


# ── add ───────────────────────────────────────────────────────────────────────
def cmd_add(args: argparse.Namespace) -> int:
    """Interactively add a new entry."""
    vm = vault.VaultManager()
    if not _load_vault_authed(vm):
        return 1

    name = args.name.strip()
    if not name:
        err("Entry name cannot be empty.")
        return 1

    if vm.get_entry(name):
        err(f"Entry '{name}' already exists. Use a different name.")
        return 1

    print()
    _hr()
    print(bold(f"  Adding entry: {name}"))
    _hr()

    # FIX: Print colored prompt first, then call input("") with no prompt.
    # Passing ANSI codes directly into input("...") breaks on Windows PowerShell
    # because the escape sequences interfere with the console readline buffer,
    # causing the typed text to be discarded and the field saved as empty.

    print(cyan("  Username / email  : "), end="", flush=True)
    username = input("").strip()

    print(cyan("  URL               : "), end="", flush=True)
    url = input("").strip()

    # Password: Enter to generate, or type directly (hidden via getpass).
    # getpass writes its own prompt via the TTY, so we print ours first.
    print(cyan("  Password          : ") + dim("[Enter = generate  |  type = use directly]"),
          flush=True)
    pw_raw = getpass.getpass(prompt="")
    if not pw_raw:
        pw = crypto.generate_password()
        print(f"  {dim('Generated:')} {green(pw)}")
    else:
        pw = pw_raw

    print(cyan("  Notes (optional)  : "), end="", flush=True)
    notes = input("").strip()

    # Validate: at minimum one identifying field must be filled
    if not username and not pw:
        err("Entry must have at least a username or password. Nothing saved.")
        return 1

    entry = vault.VaultEntry(
        name     = name,
        username = username,
        password = pw,
        url      = url,
        notes    = notes,
    )

    try:
        vm.add_entry(entry)
    except KeyError as exc:
        err(str(exc))
        return 1

    print()
    ok(f"Entry '{name}' saved.")
    info(f"Fields stored — username: {'yes' if username else 'empty'}  "
         f"password: {'yes' if pw else 'empty'}  "
         f"url: {'yes' if url else 'empty'}")
    _clear_ps_history()
    print()
    return 0


# ── get ───────────────────────────────────────────────────────────────────────
def cmd_get(args: argparse.Namespace) -> int:
    """Display all fields of a single entry."""
    vm = vault.VaultManager()
    if not _load_vault_authed(vm):
        return 1

    entry = vm.get_entry(args.name)
    if entry is None:
        err(f"No entry found for '{args.name}'.")
        return 1

    print()
    _hr()
    print(bold(f"  {entry.name}"))
    _hr()
    _field("Username",  entry.username)
    _field("Password",  entry.password, mask=not args.show)
    _field("URL",       entry.url)
    _field("Notes",     entry.notes)
    print()
    _field("Created",   entry.created)
    _field("Modified",  entry.modified)
    _hr()
    if not args.show:
        info("Use  --show  flag to reveal the password in plaintext.")
    if args.show:
        _clear_ps_history()  # command contained sensitive flag — scrub it
    print()
    return 0


# ── list ──────────────────────────────────────────────────────────────────────
def cmd_list(_args: argparse.Namespace) -> int:
    """Print all entry names."""
    vm = vault.VaultManager()
    if not _load_vault_authed(vm):
        return 1

    names = vm.list_entries()
    print()

    if not names:
        info("The vault is empty. Use  add <name>  to add your first entry.")
        print()
        return 0

    _hr()
    print(bold(f"  Vault — {len(names)} entr{'y' if len(names)==1 else 'ies'}"))
    _hr()
    for i, name in enumerate(names, 1):
        e = vm.get_entry(name)
        suffix = dim(f"  {e.username}") if e and e.username else ""
        print(f"  {dim(str(i).rjust(3))}  {cyan(name)}{suffix}")
    _hr()
    print()
    return 0


# ── search ────────────────────────────────────────────────────────────────────
def cmd_search(args: argparse.Namespace) -> int:
    """Fuzzy-search entries by name, username, or URL."""
    vm = vault.VaultManager()
    if not _load_vault_authed(vm):
        return 1

    results = vm.search(args.query)
    print()

    if not results:
        warn(f"No entries match '{args.query}'.")
        print()
        return 0

    _hr()
    print(bold(f"  Search: '{args.query}'  —  {len(results)} result(s)"))
    _hr()
    for e in results:
        url_hint = dim(f"  {e.url}") if e.url else ""
        usr_hint = dim(f"  [{e.username}]") if e.username else ""
        print(f"  {cyan(e.name)}{usr_hint}{url_hint}")
    _hr()
    print()
    return 0


# ── generate ──────────────────────────────────────────────────────────────────
def cmd_generate(args: argparse.Namespace) -> int:
    """Generate and print a strong random password (does not store it)."""
    pw = crypto.generate_password(
        length      = args.length,
        use_upper   = not args.no_upper,
        use_digits  = not args.no_digits,
        use_symbols = not args.no_symbols,
    )
    print()
    _hr()
    print(bold("  Generated Password"))
    _hr()
    print(f"  {green(pw)}")
    _hr()
    info(f"Length: {len(pw)} characters")
    print()

    # Offer to copy straight to clipboard
    try:
        import pyperclip
        pyperclip.copy(pw)
        ok("Copied to clipboard.")
    except Exception:
        pass

    return 0


# ── backup ────────────────────────────────────────────────────────────────────
def cmd_backup(_args: argparse.Namespace) -> int:
    """Copy the encrypted vault file to the backups/ directory."""
    vm = vault.VaultManager()
    if not _load_vault_authed(vm):
        return 1

    try:
        backup_path = vm.backup(_BACKUP_DIR)
    except Exception as exc:
        err(f"Backup failed: {exc}")
        return 1

    print()
    ok(f"Backup saved → {backup_path.name}")
    info(f"Location: {backup_path}")
    info(f"The backup is encrypted with the same master password.")
    print()
    return 0


# ── copy ──────────────────────────────────────────────────────────────────────
def cmd_copy(args: argparse.Namespace) -> int:
    """Copy a stored password to the clipboard."""
    try:
        import pyperclip
    except ImportError:
        err("pyperclip is not installed.  Run:  pip install pyperclip")
        return 1

    vm = vault.VaultManager()
    if not _load_vault_authed(vm):
        return 1

    entry = vm.get_entry(args.name)
    if entry is None:
        err(f"No entry found for '{args.name}'.")
        return 1

    if not entry.password:
        warn(f"Entry '{args.name}' has no password stored.")
        return 1

    try:
        pyperclip.copy(entry.password)
    except pyperclip.PyperclipException as exc:
        err(f"Clipboard error: {exc}")
        info("On Linux, install xclip or xsel:  sudo apt install xclip")
        return 1

    print()
    ok(f"Password for '{entry.name}' copied to clipboard.")
    warn("Remember to clear your clipboard when done!")
    print()
    return 0


# ── delete ────────────────────────────────────────────────────────────────────
def cmd_delete(args: argparse.Namespace) -> int:
    """Permanently remove an entry (asks for confirmation)."""
    vm = vault.VaultManager()
    if not _load_vault_authed(vm):
        return 1

    entry = vm.get_entry(args.name)
    if entry is None:
        err(f"No entry found for '{args.name}'.")
        return 1

    print()
    warn(f"You are about to permanently delete '{bold(entry.name)}'.")
    confirm = input(yellow("  Type the entry name to confirm: ")).strip()

    if confirm.lower() != entry.name.lower():
        info("Deletion cancelled.")
        print()
        return 0

    vm.delete_entry(args.name)
    print()
    ok(f"Entry '{args.name}' deleted.")
    print()
    return 0


# ── lock ──────────────────────────────────────────────────────────────────────
def cmd_lock(_args: argparse.Namespace) -> int:
    """Clear the session — the vault requires re-authentication next time."""
    had_session = session.clear(_VAULT_FILE)
    print()
    if had_session:
        ok("Vault locked. Master password will be required on next command.")
    else:
        info("Vault was already locked.")
    print()
    return 0


# ── wallet ────────────────────────────────────────────────────────────────────
def cmd_wallet_add(args: argparse.Namespace) -> int:
    """Add a new crypto wallet entry."""
    vm = vault.VaultManager()
    if not _load_vault_authed(vm):
        return 1

    name = args.name.strip()
    if vm.get_wallet(name):
        err(f"Wallet '{name}' already exists.")
        return 1

    print()
    _hr()
    print(bold(f"  Adding wallet: {name}"))
    _hr()
    info("Leave a field empty to skip it.")
    print()

    print(cyan("  Address                : "), end="", flush=True)
    address = input("").strip()

    print(cyan("  Private key            : ") + dim("[Enter to skip]"), flush=True)
    private_key = getpass.getpass(prompt="")

    print(cyan("  Seed phrase            : ") + dim("[Enter to skip]"), flush=True)
    seed_phrase = getpass.getpass(prompt="")

    print(cyan("  Notes (optional)       : "), end="", flush=True)
    notes = input("").strip()

    if not address and not private_key and not seed_phrase:
        err("Nothing to save — all sensitive fields are empty.")
        return 1

    w = vault.WalletEntry(
        name        = name,
        address     = address,
        private_key = private_key,
        seed_phrase = seed_phrase,
        notes       = notes,
    )
    try:
        vm.add_wallet(w)
    except KeyError as exc:
        err(str(exc))
        return 1

    _clear_ps_history()
    print()
    ok(f"Wallet '{name}' saved and encrypted.")
    print()
    return 0


def cmd_wallet_get(args: argparse.Namespace) -> int:
    """Display a stored wallet entry."""
    vm = vault.VaultManager()
    if not _load_vault_authed(vm):
        return 1

    w = vm.get_wallet(args.name)
    if w is None:
        err(f"No wallet found for '{args.name}'.")
        return 1

    print()
    _hr()
    print(bold(f"  Wallet: {w.name}"))
    _hr()
    _field("Address",     w.address)
    _field("Private key", w.private_key, mask=not args.show)
    _field("Seed phrase", w.seed_phrase, mask=not args.show)
    _field("Notes",       w.notes)
    print()
    _field("Created",     w.created)
    _field("Modified",    w.modified)
    _hr()
    if not args.show:
        info("Use  --show  to reveal private key and seed phrase.")
    if args.show:
        _clear_ps_history()
    print()
    return 0


def cmd_wallet_list(_args: argparse.Namespace) -> int:
    """List all stored wallet names."""
    vm = vault.VaultManager()
    if not _load_vault_authed(vm):
        return 1

    names = vm.list_wallets()
    print()
    if not names:
        info("No wallets stored. Use  password wallet add <name>  to add one.")
        print()
        return 0

    _hr()
    print(bold(f"  Wallets — {len(names)} entr{'y' if len(names)==1 else 'ies'}"))
    _hr()
    for i, name in enumerate(names, 1):
        w = vm.get_wallet(name)
        hint = dim(f"  {w.address[:20]}...") if w and w.address else ""
        print(f"  {dim(str(i).rjust(3))}  {cyan(name)}{hint}")
    _hr()
    print()
    return 0


def cmd_wallet_delete(args: argparse.Namespace) -> int:
    """Permanently remove a wallet entry."""
    vm = vault.VaultManager()
    if not _load_vault_authed(vm):
        return 1

    w = vm.get_wallet(args.name)
    if w is None:
        err(f"No wallet found for '{args.name}'.")
        return 1

    print()
    warn(f"You are about to permanently delete wallet '{bold(w.name)}'.")
    info("This cannot be undone. Make sure you have a backup of your keys.")
    print()
    print(cyan("  Type the wallet name to confirm: "), end="", flush=True)
    confirm = input("").strip()

    if confirm.lower() != w.name.lower():
        info("Deletion cancelled.")
        print()
        return 0

    vm.delete_wallet(args.name)
    print()
    ok(f"Wallet '{args.name}' permanently deleted.")
    print()
    return 0


def cmd_wallet_backup(args: argparse.Namespace) -> int:
    """
    Export a wallet's seed phrase and private key to an AES-256 encrypted
    backup file in the backups/ directory.

    The backup file is encrypted with a separate export password so it can
    be stored anywhere (USB, cloud, printed QR) without needing the master
    password.  To read it later: password wallet restore <file>
    """
    vm = vault.VaultManager()
    if not _load_vault_authed(vm):
        return 1

    w = vm.get_wallet(args.name)
    if w is None:
        err(f"No wallet found for '{args.name}'.")
        return 1

    if not w.private_key and not w.seed_phrase:
        warn(f"Wallet '{args.name}' has no private key or seed phrase to back up.")
        info("Only the address and notes would be exported.")

    print()
    _hr()
    print(bold(f"  Wallet Backup — {w.name}"))
    _hr()
    info("The backup file will be encrypted with a separate export password.")
    info("Store this password separately from the file itself.")
    print()

    # Choose export password (separate from master password)
    while True:
        print(cyan("  Export password        : "), flush=True)
        export_pw = getpass.getpass(prompt="")
        if not export_pw:
            err("Export password cannot be empty.")
            continue
        print(cyan("  Confirm export password: "), flush=True)
        confirm_pw = getpass.getpass(prompt="")
        if export_pw == confirm_pw:
            break
        err("Passwords do not match. Try again.")

    # Build plaintext backup content
    from datetime import datetime
    now       = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    separator = "=" * 52
    content   = "\n".join([
        separator,
        f"  WALLET BACKUP — {w.name}",
        f"  Created : {now}",
        separator,
        "",
        f"  Address      : {w.address     or '(not set)'}",
        f"  Private Key  : {w.private_key or '(not set)'}",
        "",
        "  Seed Phrase:",
    ])

    # Print seed words numbered for readability
    if w.seed_phrase:
        words = w.seed_phrase.split()
        for i, word in enumerate(words, 1):
            content += f"\n    {str(i).rjust(2)}.  {word}"
    else:
        content += "\n    (not set)"

    content += "\n\n" + f"  Notes : {w.notes or '(none)'}" + "\n" + separator + "\n"

    # Encrypt with export password
    export_salt = crypto.generate_salt()
    export_key  = crypto.derive_key(export_pw, export_salt)
    blob        = crypto.encrypt(content.encode("utf-8"), export_key)

    # Save to backups/
    _BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    timestamp   = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_name   = "".join(c if c.isalnum() or c in "-_" else "_" for c in w.name)
    backup_path = _BACKUP_DIR / f"wallet_{safe_name}_{timestamp}.enc"
    backup_path.write_bytes(export_salt + blob)

    _clear_ps_history()
    print()
    ok(f"Backup saved → {backup_path.name}")
    info(f"Location : {backup_path}")
    info(f"Words    : {len(w.seed_phrase.split()) if w.seed_phrase else 0} seed words encrypted")
    warn("Keep the export password separate from the backup file.")
    print()
    return 0


def cmd_wallet_restore(args: argparse.Namespace) -> int:
    """
    Decrypt a wallet backup file and display its contents.
    Does NOT import into the vault automatically — copy manually if needed.
    """
    backup_path = Path(args.file_path)
    if not backup_path.exists():
        err(f"File not found: '{backup_path}'")
        return 1

    print()
    info(f"Decrypting backup: {backup_path.name}")
    print(cyan("  Export password: "), flush=True)
    export_pw = getpass.getpass(prompt="")

    try:
        raw         = backup_path.read_bytes()
        export_salt = raw[:crypto.SALT_SIZE]
        blob        = raw[crypto.SALT_SIZE:]
        export_key  = crypto.derive_key(export_pw, export_salt)
        plaintext   = crypto.decrypt(blob, export_key).decode("utf-8")
    except Exception:
        err("Wrong export password or corrupted backup file.")
        return 1

    print()
    _hr()
    print(plaintext)
    _hr()
    _clear_ps_history()
    print()
    return 0


def cmd_wallet(args: argparse.Namespace) -> int:
    """Dispatcher for wallet subcommands."""
    handlers = {
        "add":     cmd_wallet_add,
        "get":     cmd_wallet_get,
        "list":    cmd_wallet_list,
        "delete":  cmd_wallet_delete,
        "backup":  cmd_wallet_backup,
        "restore": cmd_wallet_restore,
        "edit":    cmd_wallet_edit,
    }
    fn = handlers.get(getattr(args, "wallet_cmd", None))
    if fn is None:
        err("Unknown wallet subcommand. Use: add | get | list | delete | backup | restore | edit")
        return 1
    return fn(args)


# ── edit (password entry) ─────────────────────────────────────────────────────
def cmd_edit(args: argparse.Namespace) -> int:
    """
    Edit an existing password entry field by field.

    Shows the current value of each field and prompts for a new one.
    Press Enter (empty input) to keep the current value unchanged.
    For the password field, an empty input keeps the existing password;
    entering a new value replaces it (hidden via getpass).
    """
    vm = vault.VaultManager()
    if not _load_vault_authed(vm):
        return 1

    entry = vm.get_entry(args.name)
    if entry is None:
        err(f"No entry found for '{args.name}'.")
        info("Use  password list  to see all stored entries.")
        return 1

    print()
    _hr()
    print(bold(f"  Editing entry: {entry.name}"))
    _hr()
    info("Press Enter to keep the current value. Type a new value to replace it.")
    print()

    # ── Username ──────────────────────────────────────────────────────────────
    current_user = entry.username or ""
    hint = dim(f"[current: {current_user}]") if current_user else dim("[current: (empty)]")
    print(cyan("  Username / email  : ") + hint, flush=True)
    print(cyan("  → "), end="", flush=True)
    new_user = input("").strip()
    username = new_user if new_user else current_user

    # ── URL ───────────────────────────────────────────────────────────────────
    current_url = entry.url or ""
    hint = dim(f"[current: {current_url}]") if current_url else dim("[current: (empty)]")
    print(cyan("  URL               : ") + hint, flush=True)
    print(cyan("  → "), end="", flush=True)
    new_url = input("").strip()
    url = new_url if new_url else current_url

    # ── Password ──────────────────────────────────────────────────────────────
    has_pw = bool(entry.password)
    hint = dim("[current: set  |  Enter = keep  |  type = replace]") if has_pw \
        else dim("[current: (empty)  |  Enter = keep empty  |  type = set new]")
    print(cyan("  Password          : ") + hint, flush=True)
    new_pw_raw = getpass.getpass(prompt="")
    password = new_pw_raw if new_pw_raw else (entry.password or "")

    # ── Notes ─────────────────────────────────────────────────────────────────
    current_notes = entry.notes or ""
    has_notes = bool(current_notes)
    hint = dim(f"[{len(current_notes)} chars  |  Enter = keep]") if has_notes \
        else dim("[current: (empty)]")
    print(cyan("  Notes             : ") + hint, flush=True)
    print(cyan("  → "), end="", flush=True)
    new_notes = input("").strip()
    notes = new_notes if new_notes else current_notes

    # ── Detect changes ────────────────────────────────────────────────────────
    changed = (
        username != (entry.username or "")
        or url      != (entry.url      or "")
        or password != (entry.password or "")
        or notes    != (entry.notes    or "")
    )

    if not changed:
        print()
        info("No changes detected. Entry unchanged.")
        print()
        return 0

    # ── Apply ─────────────────────────────────────────────────────────────────
    entry.username = username
    entry.url      = url
    entry.password = password
    entry.notes    = notes
    entry.touch()                   # update modified timestamp
    vm.update_entry(entry)

    _clear_ps_history()
    print()
    ok(f"Entry '{entry.name}' updated.")
    info("Use  password get " + entry.name + "  to verify.")
    print()
    return 0


# ── edit (wallet entry) ───────────────────────────────────────────────────────
def cmd_wallet_edit(args: argparse.Namespace) -> int:
    """
    Edit an existing wallet entry field by field.

    Shows hints for each field. Enter = keep current value.
    Private key and seed phrase are handled via getpass (hidden input).
    """
    vm = vault.VaultManager()
    if not _load_vault_authed(vm):
        return 1

    w = vm.get_wallet(args.name)
    if w is None:
        err(f"No wallet found for '{args.name}'.")
        info("Use  password wallet list  to see all stored wallets.")
        return 1

    print()
    _hr()
    print(bold(f"  Editing wallet: {w.name}"))
    _hr()
    info("Press Enter to keep the current value. Type a new value to replace it.")
    print()

    # ── Address ───────────────────────────────────────────────────────────────
    current_addr = w.address or ""
    hint = dim(f"[current: {current_addr[:30]}{'...' if len(current_addr) > 30 else ''}]") \
        if current_addr else dim("[current: (empty)]")
    print(cyan("  Address                : ") + hint, flush=True)
    print(cyan("  → "), end="", flush=True)
    new_addr = input("").strip()
    address = new_addr if new_addr else current_addr

    # ── Private key ───────────────────────────────────────────────────────────
    has_pk = bool(w.private_key)
    hint = dim("[currently set  |  Enter = keep  |  type = replace]") if has_pk \
        else dim("[currently empty  |  Enter = keep empty  |  type = set new]")
    print(cyan("  Private key            : ") + hint, flush=True)
    new_pk = getpass.getpass(prompt="")
    private_key = new_pk if new_pk else (w.private_key or "")

    # ── Seed phrase ───────────────────────────────────────────────────────────
    has_seed = bool(w.seed_phrase)
    hint = dim("[currently set  |  Enter = keep  |  type = replace]") if has_seed \
        else dim("[currently empty  |  Enter = keep empty  |  type = set new]")
    print(cyan("  Seed phrase            : ") + hint, flush=True)
    new_seed = getpass.getpass(prompt="")
    seed_phrase = new_seed if new_seed else (w.seed_phrase or "")

    # ── Notes ─────────────────────────────────────────────────────────────────
    current_notes = w.notes or ""
    has_notes = bool(current_notes)
    hint = dim(f"[{len(current_notes)} chars  |  Enter = keep]") if has_notes \
        else dim("[current: (empty)]")
    print(cyan("  Notes                  : ") + hint, flush=True)
    print(cyan("  → "), end="", flush=True)
    new_notes = input("").strip()
    notes = new_notes if new_notes else current_notes

    # ── Detect changes ────────────────────────────────────────────────────────
    changed = (
        address     != (w.address     or "")
        or private_key != (w.private_key or "")
        or seed_phrase != (w.seed_phrase or "")
        or notes       != (w.notes       or "")
    )

    if not changed:
        print()
        info("No changes detected. Wallet unchanged.")
        print()
        return 0

    # ── Apply ─────────────────────────────────────────────────────────────────
    w.address     = address
    w.private_key = private_key
    w.seed_phrase = seed_phrase
    w.notes       = notes
    w.touch()                       # update modified timestamp
    vm.update_wallet(w)

    _clear_ps_history()
    print()
    ok(f"Wallet '{w.name}' updated.")
    info("Use  password wallet get " + w.name + "  to verify.")
    print()
    return 0


# ── guide ─────────────────────────────────────────────────────────────────────
def cmd_guide(_args: argparse.Namespace) -> int:
    """Print a formatted help guide for all available commands."""
    print()
    _hr("═")
    print(bold("  PasswordVault — Command Guide"))
    _hr("═")

    sections = [
        ("Vault setup", [
            ("password init",              "Create a new encrypted vault"),
            ("password lock",              "Lock vault (clears session cache)"),
        ]),
        ("Password entries", [
            ("password add <name>",        "Add a new entry (prompts for fields)"),
            ("password get <name>",        "Show entry (password masked)"),
            ("password get <name> --show", "Show entry with password in plaintext"),
            ("password edit <name>",       "Edit existing entry field by field"),
            ("password list",              "List all entry names"),
            ("password search <query>",    "Fuzzy-search by name, username, or URL"),
            ("password delete <name>",     "Permanently remove an entry"),
        ]),
        ("Crypto wallets", [
            ("password wallet add <name>",     "Add wallet (address, key, seed phrase)"),
            ("password wallet get <name>",     "Show wallet (secrets masked)"),
            ("password wallet get --show",     "Show wallet with secrets revealed"),
            ("password wallet edit <name>",    "Edit existing wallet field by field"),
            ("password wallet list",           "List all wallet names"),
            ("password wallet delete <name>",  "Permanently delete a wallet"),
            ("password wallet backup <name>",  "Export seed phrase/key to encrypted file"),
            ("password wallet restore <file>", "Decrypt and display a backup file"),
        ]),
        ("Tools", [
            ("password generate",             "Generate a strong random password"),
            ("password generate --length 32", "Specify length"),
            ("password generate --no-symbols","Exclude symbols"),
            ("password copy <name>",          "Copy password to clipboard"),
            ("password import-file <n> <f>",  "Import text file into notes field"),
            ("password backup",               "Create encrypted backup in backups/"),
        ]),
        ("Security info", [
            ("Encryption",    "AES-256-GCM authenticated encryption"),
            ("Key derivation","PBKDF2-HMAC-SHA256, 600 000 iterations"),
            ("Lockout",       f"Vault locks after {bruteforce.MAX_ATTEMPTS} wrong attempts"),
            ("Session",       f"Auto-locks after {session.timeout_minutes()} min inactivity"),
            ("PS history",    "Sensitive commands auto-removed from history"),
        ]),
    ]

    for section, items in sections:
        print()
        print(f"  {yellow(section)}")
        print(dim("  " + "─" * 52))
        for cmd_text, desc in items:
            print(f"  {cyan(cmd_text): <42} {dim(desc)}")

    print()
    _hr("═")
    print()
    return 0


# ── import-file ───────────────────────────────────────────────────────────────
def cmd_import_file(args: argparse.Namespace) -> int:
    """
    Read a plain-text file and store its content in the notes field
    of a vault entry.  The text is encrypted like every other field.
    """
    file_path = Path(args.file_path)

    # ── 1. Validate the file ──────────────────────────────────────────────────
    if not file_path.exists():
        err(f"File not found: '{file_path}'")
        return 1
    if not file_path.is_file():
        err(f"'{file_path}' is not a regular file.")
        return 1

    # Soft size guard — notes field is stored in the encrypted JSON blob.
    # Warn (but don't block) if the file is large.
    size_kb = file_path.stat().st_size / 1024
    if size_kb > 512:
        warn(f"File is {size_kb:.0f} KB — vault size will grow accordingly.")

    # ── 2. Read file as plain text ────────────────────────────────────────────
    try:
        file_content = file_path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        # Fallback: try system default encoding (e.g. cp1252 on German Windows)
        try:
            file_content = file_path.read_text(encoding=None)
        except Exception as exc:
            err(f"Could not read file as text: {exc}")
            info("Make sure the file is a plain-text file (not binary).")
            return 1
    except OSError as exc:
        err(f"Could not open file: {exc}")
        return 1

    if not file_content.strip():
        err("File is empty — nothing to import.")
        return 1

    # ── 3. Unlock vault ───────────────────────────────────────────────────────
    vm = vault.VaultManager()
    if not _load_vault_authed(vm):
        return 1

    entry_name    = args.entry_name
    existing      = vm.get_entry(entry_name)

    print()
    _hr()

    # ── 4a. Entry already exists — ask append or replace ─────────────────────
    if existing is not None:
        print(bold(f"  Entry '{existing.name}' already exists."))
        _hr()
        if existing.notes:
            info(f"Current notes length: {len(existing.notes)} characters")
        else:
            info("Current notes field is empty.")
        print()
        print(f"  {cyan('1')}  Append file content after existing notes")
        print(f"  {cyan('2')}  Replace existing notes with file content")
        print(f"  {cyan('3')}  Cancel")
        print()

        while True:
            print(cyan("  Choice [1/2/3]: "), end="", flush=True)
            choice = input("").strip()
            if choice == "1":
                separator = "\n\n--- imported from: " + file_path.name + " ---\n"
                new_notes = (existing.notes or "") + separator + file_content
                action    = "appended"
                break
            elif choice == "2":
                new_notes = file_content
                action    = "replaced"
                break
            elif choice == "3":
                info("Import cancelled.")
                print()
                return 0
            else:
                warn("Please enter 1, 2 or 3.")

        existing.notes    = new_notes
        existing.touch()                     # update modified timestamp
        vm.update_entry(existing)

    # ── 4b. No existing entry — create a new one ──────────────────────────────
    else:
        print(bold(f"  Creating new entry: '{entry_name}'"))
        _hr()
        info(f"Source file : {file_path.name}")
        info(f"Characters  : {len(file_content)}")

        new_entry = vault.VaultEntry(
            name  = entry_name,
            notes = file_content,
        )
        try:
            vm.add_entry(new_entry)
        except KeyError as exc:
            err(str(exc))
            return 1
        action = "created"

    # ── 5. Confirmation ───────────────────────────────────────────────────────
    print()
    ok(f"Imported '{file_path.name}' into entry '{entry_name}' ({action}).")
    info(f"View with:  password get {entry_name} --show")
    print()
    return 0


# ══════════════════════════════════════════════════════════════════════════════
#  CLI wiring
# ══════════════════════════════════════════════════════════════════════════════
def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog        = "password",
        description = bold("PasswordVault — AES-256 encrypted local password manager"),
        formatter_class = argparse.RawDescriptionHelpFormatter,
        epilog      = textwrap.dedent("""\
            Examples:
              python cli/password.py init
              python cli/password.py add github
              python cli/password.py get github --show
              python cli/password.py list
              python cli/password.py search git
              python cli/password.py generate --length 32
              python cli/password.py copy github
              python cli/password.py backup
              python cli/password.py lock
        """),
    )

    sub = parser.add_subparsers(dest="command", metavar="<command>")
    sub.required = True

    # init
    sub.add_parser("init", help="Create a new vault")

    # add
    p_add = sub.add_parser("add", help="Add a new password entry")
    p_add.add_argument("name", help="Unique name / label for the entry (e.g. 'github')")

    # get
    p_get = sub.add_parser("get", help="Display a stored entry")
    p_get.add_argument("name", help="Entry name")
    p_get.add_argument("--show", action="store_true",
                       help="Show the password in plaintext (default: masked)")

    # list
    sub.add_parser("list", help="List all account names")

    # search
    p_search = sub.add_parser("search", help="Fuzzy-search entries")
    p_search.add_argument("query", help="Search term (matches name, username, URL)")

    # generate
    p_gen = sub.add_parser("generate", help="Generate a strong random password")
    p_gen.add_argument("--length",     type=int, default=20,
                       help="Password length (default: 20)")
    p_gen.add_argument("--no-upper",   action="store_true",
                       help="Exclude uppercase letters")
    p_gen.add_argument("--no-digits",  action="store_true",
                       help="Exclude digits")
    p_gen.add_argument("--no-symbols", action="store_true",
                       help="Exclude symbols")

    # backup
    sub.add_parser("backup", help="Create an encrypted backup in backups/")

    # copy
    p_copy = sub.add_parser("copy", help="Copy password to clipboard (requires pyperclip)")
    p_copy.add_argument("name", help="Entry name")

    # edit
    p_edit = sub.add_parser("edit", help="Edit an existing entry field by field")
    p_edit.add_argument("name", help="Entry name")

    # delete
    p_del = sub.add_parser("delete", help="Permanently delete an entry")
    p_del.add_argument("name", help="Entry name")

    # lock
    sub.add_parser("lock", help="Lock vault (clear session)")

    # import-file
    p_imp = sub.add_parser(
        "import-file",
        help="Import a text file's content into an entry's notes field",
    )
    p_imp.add_argument("entry_name", help="Vault entry name (created if it doesn't exist)")
    p_imp.add_argument("file_path",  help="Path to the plain-text file to import")

    # wallet (nested subparser)
    p_wal = sub.add_parser("wallet", help="Manage crypto wallets")
    w_sub = p_wal.add_subparsers(dest="wallet_cmd", metavar="<action>")
    w_sub.required = True

    w_sub.add_parser("list", help="List all wallet names")

    p_w_add = w_sub.add_parser("add", help="Add a new wallet entry")
    p_w_add.add_argument("name", help="Wallet name / label")

    p_w_get = w_sub.add_parser("get", help="Display a wallet entry")
    p_w_get.add_argument("name", help="Wallet name")
    p_w_get.add_argument("--show", action="store_true",
                         help="Reveal private key and seed phrase")

    p_w_edit = w_sub.add_parser("edit", help="Edit an existing wallet entry field by field")
    p_w_edit.add_argument("name", help="Wallet name")

    p_w_del = w_sub.add_parser("delete", help="Permanently delete a wallet entry")
    p_w_del.add_argument("name", help="Wallet name")

    p_w_bak = w_sub.add_parser("backup",  help="Export seed phrase/key to encrypted backup file")
    p_w_bak.add_argument("name", help="Wallet name")

    p_w_res = w_sub.add_parser("restore", help="Decrypt and display a wallet backup file")
    p_w_res.add_argument("file_path", help="Path to the .enc backup file")

    # guide
    sub.add_parser("guide", help="Print full command reference")

    return parser


_COMMANDS = {
    "init":        cmd_init,
    "add":         cmd_add,
    "get":         cmd_get,
    "edit":        cmd_edit,
    "list":        cmd_list,
    "search":      cmd_search,
    "generate":    cmd_generate,
    "backup":      cmd_backup,
    "copy":        cmd_copy,
    "delete":      cmd_delete,
    "lock":        cmd_lock,
    "import-file": cmd_import_file,
    "wallet":      cmd_wallet,
    "guide":       cmd_guide,
}


def main() -> None:
    parser = _build_parser()
    args   = parser.parse_args()

    handler = _COMMANDS.get(args.command)
    if handler is None:
        parser.print_help()
        sys.exit(1)

    # Guard: every command except 'init' requires the vault to exist
    if args.command not in ("init", "generate", "lock") and not _VAULT_FILE.exists():
        print()
        err("No vault found.")
        info("Run  python cli/password.py init  to create one first.")
        print()
        sys.exit(1)

    try:
        exit_code = handler(args)
    except KeyboardInterrupt:
        print()
        warn("Interrupted.")
        sys.exit(130)
    except Exception as exc:
        err(f"Unexpected error: {exc}")
        sys.exit(1)

    sys.exit(exit_code or 0)


if __name__ == "__main__":
    main()
