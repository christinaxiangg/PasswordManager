"""Unit tests for the component-based structure.

Run with:  python -m unittest test_components -v

These tests deliberately avoid opening real Tk windows so they also run on
machines without a display.
"""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import password_manager as legacy
from pmapp import (
    CATEGORIES,
    THEME,
    ClipboardService,
    CryptoManager,
    PasswordEntry,
    SessionManager,
    VaultModel,
    format_timestamp,
)
from pmapp.views import sort_entries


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

    def test_search_matches_website_username_category_and_notes(self) -> None:
        self.vault.create_vault("masterpass1")
        self.vault.add_password(PasswordEntry(
            website="example.com", username="alice", password="pw",
            category="Work", notes="shared with ops team",
        ))
        self.vault.add_password(PasswordEntry(
            website="other.com", username="bob", password="pw",
            category="Personal", notes="",
        ))
        # matches website / username (existing behaviour)
        self.assertEqual(len(self.vault.search_passwords("EXAMPLE")), 1)
        self.assertEqual(len(self.vault.search_passwords("alice")), 1)
        # matches category and notes (new behaviour)
        self.assertEqual(len(self.vault.search_passwords("work")), 1)
        self.assertEqual(len(self.vault.search_passwords("ops team")), 1)
        # no match
        self.assertEqual(len(self.vault.search_passwords("nomatch")), 0)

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


class ClipboardAutoClearTests(unittest.TestCase):
    """Copied secrets are wiped unless the user copied something else."""

    def setUp(self) -> None:
        self.root = MagicMock()

    def _scheduled_callback(self):
        args, _ = self.root.after.call_args
        self.assertEqual(args[0], 1000)
        return args[1]

    def test_clear_after_delay_when_value_unchanged(self) -> None:
        service = ClipboardService(self.root, THEME, clear_delay_ms=1000)
        with patch("pmapp.ui_common.CLIPBOARD_AVAILABLE", True), \
             patch("pmapp.ui_common.pyperclip") as clip:
            clip.paste.return_value = "secret"
            service.copy("secret")
            clip.copy.assert_called_with("secret")

            self._scheduled_callback()()
            clip.copy.assert_called_with("")

    def test_user_copy_is_preserved(self) -> None:
        service = ClipboardService(self.root, THEME, clear_delay_ms=1000)
        with patch("pmapp.ui_common.CLIPBOARD_AVAILABLE", True), \
             patch("pmapp.ui_common.pyperclip") as clip:
            clip.paste.return_value = "something else"
            service.copy("secret")
            calls_before = clip.copy.call_count

            self._scheduled_callback()()
            self.assertEqual(clip.copy.call_count, calls_before)

    def test_zero_delay_disables_automatic_clear(self) -> None:
        service = ClipboardService(self.root, THEME, clear_delay_ms=0)
        with patch("pmapp.ui_common.CLIPBOARD_AVAILABLE", True), \
             patch("pmapp.ui_common.pyperclip"):
            service.copy("secret")
            self.root.after.assert_not_called()


class SortEntriesTests(unittest.TestCase):
    """Sorting is a pure helper, testable without a Tk window."""

    def setUp(self) -> None:
        self.entries = {
            "first": PasswordEntry(
                website="zebra.com", username="anna", password="p",
                category="Work", modified="2026-01-01T00:00:00",
            ),
            "second": PasswordEntry(
                website="Alpha.com", username="Zoe", password="p",
                category="Email", modified="2026-03-01T00:00:00",
            ),
        }

    def test_sort_by_column_is_case_insensitive(self) -> None:
        self.assertEqual(list(sort_entries(self.entries, "Website")),
                         ["second", "first"])
        self.assertEqual(list(sort_entries(self.entries, "Username")),
                         ["first", "second"])

    def test_reverse_sort(self) -> None:
        self.assertEqual(list(sort_entries(self.entries, "Modified")),
                         ["first", "second"])
        self.assertEqual(
            list(sort_entries(self.entries, "Modified", reverse=True)),
            ["second", "first"],
        )

    def test_unknown_column_keeps_insertion_order(self) -> None:
        self.assertEqual(list(sort_entries(self.entries, "")),
                         ["first", "second"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
