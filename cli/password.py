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

import crypto   # noqa: E402
import vault    # noqa: E402
import session  # noqa: E402

# ── Project paths ─────────────────────────────────────────────────────────────
_PROJECT_DIR = _CLI_DIR.parent
_VAULT_FILE  = _PROJECT_DIR / "vault.enc"
_BACKUP_DIR  = _PROJECT_DIR / "backups"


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
    shown = ("*" * len(value)) if mask and value else dim("(empty)")
    if not value:
        shown = dim("(empty)")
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
            # Refresh the sliding-window timer
            session.refresh(_VAULT_FILE)
            return True
        except Exception:
            session.clear(_VAULT_FILE)  # stale / corrupt session → re-auth

    # 2. Full authentication
    for attempt in range(3):
        master = _prompt_master()
        try:
            vm.load(_VAULT_FILE, master)
            # Cache key for future commands
            session.save(_VAULT_FILE, vm.key, vm.salt)
            return True
        except ValueError as exc:
            err(str(exc))
            if attempt < 2:
                warn("Try again.")
    err("Too many failed attempts.")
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

    username = input(cyan("  Username / email  : ")).strip()
    url      = input(cyan("  URL               : ")).strip()

    # Password: offer to generate one
    print(cyan("  Password          : "), end="", flush=True)
    choice = input("[enter to generate | type manually] ").strip()
    if choice == "":
        pw = crypto.generate_password()
        print(f"  {dim('Generated:')} {green(pw)}")
    else:
        pw = getpass.getpass(cyan("  Enter password    : "))
        if not pw:
            pw = choice  # they typed it on the same line accidentally

    notes = input(cyan("  Notes (optional)  : ")).strip()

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

    # delete
    p_del = sub.add_parser("delete", help="Permanently delete an entry")
    p_del.add_argument("name", help="Entry name")

    # lock
    sub.add_parser("lock", help="Lock vault (clear session)")

    return parser


_COMMANDS = {
    "init":     cmd_init,
    "add":      cmd_add,
    "get":      cmd_get,
    "list":     cmd_list,
    "search":   cmd_search,
    "generate": cmd_generate,
    "backup":   cmd_backup,
    "copy":     cmd_copy,
    "delete":   cmd_delete,
    "lock":     cmd_lock,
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
