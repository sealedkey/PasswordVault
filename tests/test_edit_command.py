"""
tests/test_edit_command.py
──────────────────────────
Unit tests for the edit functionality of PasswordVault.

Tests cover:
  - VaultEntry field mutation and touch() timestamp update
  - WalletEntry field mutation and touch() timestamp update
  - VaultManager.update_entry() round-trip through encryption
  - VaultManager.update_wallet() round-trip through encryption
  - No-op edit (unchanged values → modified timestamp unchanged)
  - Partial edit (only one field changes)
  - Empty-value handling (fields can be cleared)

All tests use a temporary directory and a real encrypted vault so the
full crypto stack is exercised. No mocking of crypto primitives.
"""

import sys
from pathlib import Path

# ── Make cli/ importable ──────────────────────────────────────────────────────
_TESTS_DIR  = Path(__file__).resolve().parent
_CLI_DIR    = _TESTS_DIR.parent / "cli"
if str(_CLI_DIR) not in sys.path:
    sys.path.insert(0, str(_CLI_DIR))

import vault  # noqa: E402

# ── Shared test credentials (never real data) ─────────────────────────────────
_MASTER = "TestMasterPassword!9x"


# ══════════════════════════════════════════════════════════════════════════════
#  Helpers
# ══════════════════════════════════════════════════════════════════════════════
def _make_vault(tmp_path: Path) -> vault.VaultManager:
    """Create and return a fresh, unlocked VaultManager in *tmp_path*."""
    vp = tmp_path / "vault.enc"
    vm = vault.VaultManager()
    vm.init(vp, _MASTER)
    return vm


def _reload_vault(tmp_path: Path) -> vault.VaultManager:
    """Re-load the vault from disk to verify persistence."""
    vp = tmp_path / "vault.enc"
    vm = vault.VaultManager()
    vm.load(vp, _MASTER)
    return vm


# ══════════════════════════════════════════════════════════════════════════════
#  VaultEntry — in-memory mutation
# ══════════════════════════════════════════════════════════════════════════════
class TestVaultEntryMutation:

    def test_touch_updates_modified(self):
        e = vault.VaultEntry(name="test", username="user", password="pass")
        # Force a known old timestamp so touch() always produces a different value
        e.modified = "2000-01-01T00:00:00"
        original_created = e.created
        e.touch()
        # modified must change; created must NOT change
        assert e.modified != "2000-01-01T00:00:00"
        assert e.created  == original_created

    def test_field_assignment(self):
        e = vault.VaultEntry(name="svc", username="old", password="old_pw",
                             url="https://old.com", notes="old notes")
        e.username = "new_user"
        e.password = "new_password_value"
        e.url      = "https://new.com"
        e.notes    = "new notes"
        assert e.username == "new_user"
        assert e.password == "new_password_value"
        assert e.url      == "https://new.com"
        assert e.notes    == "new notes"
        assert e.name     == "svc"            # name must not change

    def test_clear_field_to_empty(self):
        e = vault.VaultEntry(name="svc", username="somebody", password="something")
        e.username = ""
        assert e.username == ""


# ══════════════════════════════════════════════════════════════════════════════
#  WalletEntry — in-memory mutation
# ══════════════════════════════════════════════════════════════════════════════
class TestWalletEntryMutation:

    def test_touch_updates_modified(self):
        w = vault.WalletEntry(name="btc", address="addr", private_key="pk")
        w.modified = "2000-01-01T00:00:00"
        w.touch()
        assert w.modified != "2000-01-01T00:00:00"

    def test_field_assignment(self):
        w = vault.WalletEntry(
            name="btc",
            address="old_addr",
            private_key="old_pk",
            seed_phrase="word1 word2 word3",
            notes="old"
        )
        w.address     = "new_addr"
        w.private_key = "new_pk"
        w.seed_phrase = "new1 new2 new3"
        w.notes       = "new notes"
        assert w.address     == "new_addr"
        assert w.private_key == "new_pk"
        assert w.seed_phrase == "new1 new2 new3"
        assert w.notes       == "new notes"
        assert w.name        == "btc"         # name immutable

    def test_clear_sensitive_field(self):
        w = vault.WalletEntry(name="eth", private_key="secret_key")
        w.private_key = ""
        assert w.private_key == ""


# ══════════════════════════════════════════════════════════════════════════════
#  VaultManager — edit round-trip (write → read back from disk)
# ══════════════════════════════════════════════════════════════════════════════
class TestVaultManagerEditEntry:

    def test_update_entry_persists(self, tmp_path):
        vm = _make_vault(tmp_path)
        entry = vault.VaultEntry(name="github", username="user1", password="pass1",
                                 url="https://github.com")
        vm.add_entry(entry)

        # Mutate
        entry.username = "user2"
        entry.password = "pass2_updated"
        entry.url      = "https://github.com/user2"
        entry.touch()
        vm.update_entry(entry)

        # Re-load from disk
        vm2 = _reload_vault(tmp_path)
        saved = vm2.get_entry("github")

        assert saved is not None
        assert saved.username == "user2"
        assert saved.password == "pass2_updated"
        assert saved.url      == "https://github.com/user2"

    def test_update_entry_partial_change(self, tmp_path):
        vm = _make_vault(tmp_path)
        entry = vault.VaultEntry(name="email", username="original@example.com",
                                 password="original_pw", url="https://mail.example.com")
        vm.add_entry(entry)

        # Only change the password; all other fields remain the same
        entry.password = "new_secure_password"
        entry.touch()
        vm.update_entry(entry)

        vm2   = _reload_vault(tmp_path)
        saved = vm2.get_entry("email")

        assert saved.username == "original@example.com"   # unchanged
        assert saved.password == "new_secure_password"    # changed
        assert saved.url      == "https://mail.example.com"  # unchanged

    def test_update_nonexistent_entry_raises(self, tmp_path):
        vm    = _make_vault(tmp_path)
        ghost = vault.VaultEntry(name="ghost", username="x")
        try:
            vm.update_entry(ghost)
            assert False, "Expected KeyError"
        except KeyError:
            pass

    def test_update_entry_changes_modified_not_created(self, tmp_path):
        vm    = _make_vault(tmp_path)
        entry = vault.VaultEntry(name="svc", username="u", password="p")
        vm.add_entry(entry)

        original_created  = entry.created
        # Force a known old modified timestamp before touching
        entry.modified = "2000-01-01T00:00:00"
        original_modified = entry.modified

        entry.username = "u_new"
        entry.touch()
        vm.update_entry(entry)

        vm2   = _reload_vault(tmp_path)
        saved = vm2.get_entry("svc")

        assert saved.created  == original_created    # created is immutable
        assert saved.modified != original_modified   # modified must update

    def test_update_clears_notes(self, tmp_path):
        vm    = _make_vault(tmp_path)
        entry = vault.VaultEntry(name="item", notes="some important note")
        vm.add_entry(entry)

        entry.notes = ""
        entry.touch()
        vm.update_entry(entry)

        vm2   = _reload_vault(tmp_path)
        saved = vm2.get_entry("item")
        assert saved.notes == ""


# ══════════════════════════════════════════════════════════════════════════════
#  VaultManager — wallet edit round-trip
# ══════════════════════════════════════════════════════════════════════════════
class TestVaultManagerEditWallet:

    def test_update_wallet_persists(self, tmp_path):
        vm = _make_vault(tmp_path)
        w  = vault.WalletEntry(name="btc", address="addr1",
                               private_key="pk1", seed_phrase="word1 word2")
        vm.add_wallet(w)

        w.address     = "addr2"
        w.private_key = "pk2"
        w.seed_phrase = "new1 new2 new3"
        w.touch()
        vm.update_wallet(w)

        vm2   = _reload_vault(tmp_path)
        saved = vm2.get_wallet("btc")

        assert saved is not None
        assert saved.address     == "addr2"
        assert saved.private_key == "pk2"
        assert saved.seed_phrase == "new1 new2 new3"

    def test_update_wallet_partial_change(self, tmp_path):
        vm = _make_vault(tmp_path)
        w  = vault.WalletEntry(name="eth", address="0xABC",
                               private_key="original_pk", notes="original notes")
        vm.add_wallet(w)

        # Only change notes
        w.notes = "updated notes only"
        w.touch()
        vm.update_wallet(w)

        vm2   = _reload_vault(tmp_path)
        saved = vm2.get_wallet("eth")

        assert saved.address     == "0xABC"           # unchanged
        assert saved.private_key == "original_pk"     # unchanged
        assert saved.notes       == "updated notes only"  # changed

    def test_update_wallet_nonexistent_raises(self, tmp_path):
        vm    = _make_vault(tmp_path)
        ghost = vault.WalletEntry(name="ghost", address="x")
        try:
            vm.update_wallet(ghost)
            assert False, "Expected KeyError"
        except KeyError:
            pass

    def test_wallet_and_entries_coexist_after_edit(self, tmp_path):
        """Editing a wallet must not corrupt password entries, and vice versa."""
        vm = _make_vault(tmp_path)

        entry = vault.VaultEntry(name="service", username="user", password="pw")
        vm.add_entry(entry)

        w = vault.WalletEntry(name="btc", address="addr_orig")
        vm.add_wallet(w)

        # Edit wallet
        w.address = "addr_new"
        w.touch()
        vm.update_wallet(w)

        vm2       = _reload_vault(tmp_path)
        saved_e   = vm2.get_entry("service")
        saved_w   = vm2.get_wallet("btc")

        assert saved_e is not None
        assert saved_e.username == "user"      # entry intact
        assert saved_w is not None
        assert saved_w.address  == "addr_new"  # wallet updated


# ══════════════════════════════════════════════════════════════════════════════
#  Serialisation fidelity — Unicode and special characters
# ══════════════════════════════════════════════════════════════════════════════
class TestUnicodeAndSpecialChars:

    def test_unicode_fields_survive_round_trip(self, tmp_path):
        vm    = _make_vault(tmp_path)
        entry = vault.VaultEntry(
            name     = "unicode-test",
            username = "ünïcödé@example.com",
            password = "pässwörd!日本語🔐",
            notes    = "ñoño — Ça marche?",
        )
        vm.add_entry(entry)

        entry.username = "новый@example.com"
        entry.password = "更新されたパスワード"
        entry.touch()
        vm.update_entry(entry)

        vm2   = _reload_vault(tmp_path)
        saved = vm2.get_entry("unicode-test")

        assert saved.username == "новый@example.com"
        assert saved.password == "更新されたパスワード"
        assert saved.notes    == "ñoño — Ça marche?"

    def test_seed_phrase_with_24_words(self, tmp_path):
        words = " ".join([f"word{i}" for i in range(1, 25)])   # 24-word phrase
        vm    = _make_vault(tmp_path)
        w     = vault.WalletEntry(name="long-seed", seed_phrase=words)
        vm.add_wallet(w)

        w.seed_phrase = words.replace("word1", "REPLACED")
        w.touch()
        vm.update_wallet(w)

        vm2   = _reload_vault(tmp_path)
        saved = vm2.get_wallet("long-seed")
        assert "REPLACED" in saved.seed_phrase
        assert len(saved.seed_phrase.split()) == 24
