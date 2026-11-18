"""Unit tests for the component-based structure.

Run with:  python -m unittest test_components -v

These tests deliberately avoid opening real Tk windows so they also run on
machines without a display.
"""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

import password_manager as legacy
from pmapp import (
    CATEGORIES,
    CryptoManager,
    PasswordEntry,
    SessionManager,
    VaultModel,
    format_timestamp,
)


class PublicApiTests(unittest.TestCase):
    """The legacy module must stay a drop-in replacement."""

    def test_legacy_imports_point_to_components(self) -> None:
        self.assertIs(legacy.CryptoManager, CryptoManager)
        self.assertIs(legacy.PasswordEntry, PasswordEntry)
        self.assertIs(legacy.VaultModel, VaultModel)
        self.assertEqual(legacy.CATEGORIES, CATEGORIES)
        self.assertTrue(callable(legacy.main))

    def test_timestamp_formatting_tolerates_bad_values(self) -> None:
        self.assertEqual(format_timestamp("2026-03-07T10:00:00"), "2026-03-07 10:00")
        self.assertEqual(format_timestamp(""), "Unknown")
        self.assertEqual(format_timestamp(None), "Unknown")


class VaultModelTests(unittest.TestCase):
    """CRUD and error reporting without touching the real home directory."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.vault = VaultModel(Path(self.tmp.name))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_vault_lifecycle_and_crud(self) -> None:
        self.assertFalse(self.vault.vault_exists())
        self.vault.create_vault("masterpass1")
        self.assertTrue(self.vault.vault_exists())
        self.assertTrue(self.vault.authenticate("masterpass1"))
        self.assertFalse(self.vault.authenticate("wrongpass"))

        entry_id = self.vault.add_password(PasswordEntry(
            website="example.com", username="user", password="pw",
        ))
        self.assertEqual(len(self.vault.get_all_passwords()), 1)
        self.assertEqual(len(self.vault.search_passwords("EXAMPLE")), 1)
        self.assertEqual(len(self.vault.search_passwords("nobody")), 0)

        self.assertTrue(self.vault.update_password(entry_id, PasswordEntry(
            website="renamed.com", username="user", password="pw",
        )))
        self.assertEqual(self.vault.get_password(entry_id).website, "renamed.com")
        self.assertTrue(self.vault.delete_password(entry_id))
        self.assertIsNone(self.vault.get_password(entry_id))

    def test_change_master_password(self) -> None:
        self.vault.create_vault("masterpass1")
        self.assertFalse(self.vault.change_master_password("wrong", "newpassword"))
        self.assertTrue(self.vault.change_master_password("masterpass1", "newpassword"))
        self.assertTrue(self.vault.authenticate("newpassword"))

    def test_failed_import_reports_a_reason(self) -> None:
        bad_file = Path(self.tmp.name) / "bad.json"
        bad_file.write_text("not valid json")
        self.assertFalse(self.vault.import_vault(str(bad_file)))
        self.assertTrue(self.vault.last_error)


class SessionManagerTests(unittest.TestCase):
    """The inactivity/dialog lifecycle is testable without a real Tk root."""

    def test_activation_binding_and_timeout(self) -> None:
        root = MagicMock()
        fired = []
        session = SessionManager(root, 5, lambda: fired.append(True))
        dialog = MagicMock()
        dialog.winfo_exists.return_value = True
        session.track_dialog(dialog)

        session.activate()
        self.assertEqual(root.bind.call_count, len(SessionManager.ACTIVITY_EVENTS))
        self.assertTrue(root.after.called)

        session.reset_timer()
        self.assertTrue(root.after_cancel.called)
        session._fire_timeout()
        self.assertEqual(fired, [True])

        session.deactivate()
        self.assertEqual(root.unbind.call_count, len(SessionManager.ACTIVITY_EVENTS))
        self.assertTrue(dialog.destroy.called)
        self.assertEqual(session.dialogs, [])

    def test_reset_is_ignored_while_locked(self) -> None:
        root = MagicMock()
        session = SessionManager(root, 5, lambda: None)
        session.reset_timer()
        root.after.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
