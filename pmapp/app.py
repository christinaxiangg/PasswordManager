"""Application controller.

The controller is intentionally thin: it validates input, calls the model and
wires views/dialogs together.  Widget construction lives in ``views.py`` and
``dialogs.py``; encryption and file I/O live in ``vault.py``.
"""

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Optional

from login_helper import auto_login

from .dependencies import AUTOFILL_AVAILABLE, CRYPTO_AVAILABLE
from .dialogs import (
    ChangeMasterPasswordDialog,
    EntryDialog,
    ExportDialog,
    ImportPasswordDialog,
    PasswordDetailsDialog,
    PasswordGeneratorDialog,
)
from .models import PasswordEntry
from .session import SessionManager
from .theme import THEME, Theme
from .ui_common import ClipboardService
from .vault import VaultModel
from .views import LoginView, MainView


class PasswordManager:
    """Main password manager application (controller)."""

    INACTIVITY_TIMEOUT = 300  # seconds (5 minutes)

    # ── Lifecycle ─────────────────────────────────────────────────────────

    def __init__(self, theme: Theme = THEME) -> None:
        self.theme = theme

        self.root = tk.Tk()
        self.root.title("Secure Password Manager")
        self.root.geometry("1200x800")
        self.root.configure(bg=theme.bg_dark)

        try:
            self.root.iconbitmap(default="password.ico")
        except Exception:
            pass

        self.model = VaultModel()
        self.current_filter = ""
        self.vault_unlocked = False
        self.login_view: Optional[LoginView] = None
        self.main_view: Optional[MainView] = None

        self.clipboard = ClipboardService(self.root, theme)
        self.session = SessionManager(
            self.root, self.INACTIVITY_TIMEOUT, self._handle_inactivity_timeout
        )

        self._setup_styles()
        self._show_login_screen()

    def run(self) -> None:
        self.root.mainloop()

    # Backwards-compatible aliases for code that inspected these attributes
    # before the session/service components were extracted.
    @property
    def inactivity_timer(self):
        return self.session.timer_id

    @inactivity_timer.setter
    def inactivity_timer(self, value) -> None:
        self.session.timer_id = value

    @property
    def open_dialogs(self):
        return self.session.dialogs

    # ── Styles ────────────────────────────────────────────────────────────

    def _setup_styles(self) -> None:
        """Configure ttk styles to match the dark theme."""
        style = ttk.Style()
        style.theme_use("default")
        style.configure("Treeview",
                        background=self.theme.bg_medium,
                        foreground=self.theme.fg_primary,
                        fieldbackground=self.theme.bg_medium,
                        rowheight=30,
                        font=self.theme.font_tree)
        style.configure("Treeview.Heading",
                        background=self.theme.bg_dark,
                        foreground=self.theme.fg_primary,
                        font=self.theme.font_tree_hd)
        style.map("Treeview", background=[("selected", self.theme.blue)])

    # ── Delegated services ────────────────────────────────────────────────

    def _track_dialog(self, dialog: tk.Toplevel) -> tk.Toplevel:
        return self.session.track_dialog(dialog)

    def _copy_to_clipboard(
        self, text: str, btn: Optional[tk.Button] = None
    ) -> None:
        self.clipboard.copy(text, btn)

    def _paste_from_clipboard(self, widget: tk.Widget) -> None:
        self.clipboard.paste(widget)

    def _get_selected_entry_id(self, warn_label: str = "an entry") -> Optional[str]:
        return self.main_view.selected_entry_id(warn_label)

    # ── Session / logout ──────────────────────────────────────────────────

    def _reset_inactivity_timer(self, event=None) -> None:
        self.session.reset_timer(event)

    def _handle_inactivity_timeout(self) -> None:
        if self.vault_unlocked:
            self._logout()

    def _logout(self) -> None:
        """Lock the vault, close every dialog and return to the login screen."""
        self.model.key = None
        self.vault_unlocked = False
        self.session.deactivate()

        for widget in self.root.winfo_children():
            try:
                widget.destroy()
            except Exception:
                pass

        self.login_view = None
        self.main_view = None
        self.current_filter = ""
        self._show_login_screen()

    # ── Login screen ──────────────────────────────────────────────────────

    def _show_login_screen(self) -> None:
        self.login_view = LoginView(
            self.root, self.theme, self.clipboard,
            vault_path=self.model.data_dir,
            vault_exists=self.model.vault_exists(),
            on_login=self._handle_login,
            on_create=self._handle_create_vault,
        )
        # Legacy attribute alias.
        self.login_frame = self.login_view.frame

    def _handle_login(self, password: str) -> None:
        if not password:
            messagebox.showerror("Error", "Please enter your master password")
            return
        try:
            if self.model.authenticate(password):
                self.login_view.destroy()
                self.vault_unlocked = True
                self._show_main_app()
            else:
                messagebox.showerror("Error", "Incorrect master password")
                self.login_view.clear_password()
        except Exception as exc:
            messagebox.showerror("Error", f"Authentication failed: {exc}")

    def _handle_create_vault(self, password: str, confirm: str) -> None:
        if not password or not confirm:
            messagebox.showerror("Error", "Please fill in all fields")
            return
        if password != confirm:
            messagebox.showerror("Error", "Passwords do not match")
            return
        if len(password) < 8:
            messagebox.showerror("Error", "Password must be at least 8 characters")
            return
        try:
            self.model.create_vault(password)
            messagebox.showinfo("Success", "Vault created successfully!")
            self.login_view.destroy()
            self.vault_unlocked = True
            self._show_main_app()
        except Exception as exc:
            messagebox.showerror("Error", f"Failed to create vault: {exc}")

    # ── Main screen ───────────────────────────────────────────────────────

    def _show_main_app(self) -> None:
        commands = {
            "search_changed": self._filter_passwords,
            "add":            self._add_password,
            "view":           self._view_password,
            "edit":           self._edit_password,
            "delete":         self._delete_password,
            "auto_fill":      self._auto_fill,
            "export":         self._export_vault,
            "import":         self._import_vault,
            "change_master":  self._change_master_password,
            "logout":         self._logout,
        }
        self.main_view = MainView(self.root, self.theme, commands)

        # Legacy widget aliases.
        self.tree = self.main_view.tree
        self.search_var = self.main_view.search_var
        self.status_label = self.main_view.status_label

        self._refresh_password_list()
        self.session.activate()

    # ── Password list ─────────────────────────────────────────────────────

    def _refresh_password_list(self) -> None:
        passwords = (
            self.model.search_passwords(self.current_filter)
            if self.current_filter
            else self.model.get_all_passwords()
        )
        self.main_view.set_entries(passwords)

    def _filter_passwords(self) -> None:
        self.current_filter = self.main_view.search_text
        self._refresh_password_list()

    # ── Add / edit ────────────────────────────────────────────────────────

    def _add_password(self) -> None:
        EntryDialog(
            self.root, self.theme, self.clipboard,
            on_save=self._save_entry,
            open_generator=self._open_generator_dialog,
            tracker=self._track_dialog,
        ).show()

    def _edit_password(self) -> None:
        entry_id = self._get_selected_entry_id("a password to edit")
        if entry_id:
            EntryDialog(
                self.root, self.theme, self.clipboard,
                entry=self.model.get_password(entry_id),
                entry_id=entry_id,
                on_save=self._save_entry,
                open_generator=self._open_generator_dialog,
                tracker=self._track_dialog,
            ).show()

    def _save_entry(self, entry: PasswordEntry, entry_id: Optional[str]) -> bool:
        """Persist an entry added/edited through :class:`EntryDialog`."""
        try:
            if entry_id:
                if not self.model.update_password(entry_id, entry):
                    messagebox.showerror("Error", "That entry no longer exists")
                    return False
                message = "Password updated successfully!"
            else:
                self.model.add_password(entry)
                message = "Password added successfully!"
        except Exception as exc:
            messagebox.showerror("Error", f"Failed to save password: {exc}")
            return False

        self._refresh_password_list()
        messagebox.showinfo("Success", message)
        return True

    def _open_generator_dialog(self, target_entry: tk.Entry) -> None:
        """Open the generator dialog and write the result into *target_entry*."""
        generator = PasswordGeneratorDialog(
            self.root, tracker=self._track_dialog, theme=self.theme
        )
        password = generator.show()
        if password:
            target_entry.delete(0, tk.END)
            target_entry.insert(0, password)

    # ── View / delete ─────────────────────────────────────────────────────

    def _view_password(self) -> None:
        entry_id = self._get_selected_entry_id("a password to view")
        if not entry_id:
            return
        entry = self.model.get_password(entry_id)
        if not entry:
            return
        PasswordDetailsDialog(
            self.root, self.theme, self.clipboard, entry,
            tracker=self._track_dialog,
        ).show()

    def _delete_password(self) -> None:
        entry_id = self._get_selected_entry_id("a password to delete")
        if not entry_id:
            return
        if not messagebox.askyesno(
            "Confirm Delete",
            "Are you sure you want to delete this password?\n\n"
            "This action cannot be undone.",
        ):
            return
        try:
            self.model.delete_password(entry_id)
            self._refresh_password_list()
            messagebox.showinfo("Success", "Password deleted successfully!")
        except Exception as exc:
            messagebox.showerror("Error", f"Failed to delete password: {exc}")

    # ── Auto-fill ─────────────────────────────────────────────────────────

    def _auto_fill(self) -> None:
        if not AUTOFILL_AVAILABLE:
            messagebox.showwarning(
                "Feature Unavailable",
                "Auto-fill requires pyautogui.\n\n"
                "Install with: pip install pyautogui",
            )
            return

        entry_id = self._get_selected_entry_id("a password for auto-fill")
        if not entry_id:
            return
        entry = self.model.get_password(entry_id)
        if not entry:
            return

        if messagebox.askyesno(
            "Auto-Fill",
            f"This will:\n1. Open {entry.website}\n"
            "2. Auto-type username and password\n\n"
            "Make sure your browser window is ready.\n\nContinue?",
        ):
            result = auto_login(entry.website, entry.username, entry.password)
            if result.success:
                messagebox.showinfo("Success", result.message)
            else:
                messagebox.showerror("Error", result.message)

    # ── Export / import ───────────────────────────────────────────────────

    def _export_vault(self) -> None:
        filepath = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
            title="Export Vault",
        )
        if not filepath:
            return
        ExportDialog(
            self.root, self.theme, self.clipboard, filepath,
            on_export=lambda password: self._write_export(filepath, password),
            tracker=self._track_dialog,
        ).show()

    def _write_export(self, filepath: str, password: str) -> bool:
        """Perform the export requested by :class:`ExportDialog`."""
        try:
            success = self.model.export_vault(filepath, password)
        except Exception as exc:
            messagebox.showerror("Error", f"Export failed: {exc}")
            return False
        if not success:
            messagebox.showerror(
                "Error", self.model.last_error or "Failed to export vault"
            )
            return False

        if password:
            msg = (
                f"Vault exported (encrypted) to:\n{filepath}\n\n"
                "✓ Keep this file secure!"
            )
        else:
            msg = (
                f"Vault exported (plaintext) to:\n{filepath}\n\n"
                "⚠ Keep this file VERY secure - it contains unencrypted passwords!"
            )
        messagebox.showinfo("Success", msg)
        return True

    def _import_vault(self) -> None:
        filepath = filedialog.askopenfilename(
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
            title="Import Vault",
        )
        if not filepath:
            return

        try:
            data = Path(filepath).read_bytes()
            try:
                is_encrypted = data.decode().startswith("encrypted$")
            except UnicodeDecodeError:
                is_encrypted = True
        except Exception as exc:
            messagebox.showerror("Error", f"Failed to read file: {exc}")
            return

        if is_encrypted:
            ImportPasswordDialog(
                self.root, self.theme, self.clipboard,
                on_submit=lambda password: self._perform_import(filepath, password),
                tracker=self._track_dialog,
            ).show()
        else:
            self._perform_import(filepath, "")

    def _perform_import(self, filepath: str, password: str) -> None:
        try:
            if self.model.import_vault(filepath, password):
                self._refresh_password_list()
                messagebox.showinfo(
                    "Success",
                    "Imported passwords successfully!\n\n"
                    f"Total passwords: {len(self.model.get_all_passwords())}",
                )
            else:
                messagebox.showerror(
                    "Error",
                    self.model.last_error
                    or "Failed to import vault. Check password and file format.",
                )
        except Exception as exc:
            messagebox.showerror("Error", f"Import failed: {exc}")

    # ── Change master password ────────────────────────────────────────────

    def _change_master_password(self) -> None:
        ChangeMasterPasswordDialog(
            self.root, self.theme, self.clipboard,
            on_change=self._change_master,
            tracker=self._track_dialog,
        ).show()

    def _change_master(self, old_password: str, new_password: str) -> bool:
        """Apply the master-password change requested by the dialog."""
        try:
            if self.model.change_master_password(old_password, new_password):
                messagebox.showinfo(
                    "Success",
                    "Master password changed successfully!\n\n"
                    "Please remember your new password.",
                )
                return True
        except Exception as exc:
            messagebox.showerror("Error", f"Failed to change password: {exc}")
            return False
        messagebox.showerror("Error", "Old password is incorrect")
        return False


# ── Entry point ───────────────────────────────────────────────────────────

def main() -> None:
    if not CRYPTO_AVAILABLE:
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror(
            "Missing Dependencies",
            "Required library 'cryptography' is not installed.\n\n"
            "Please install it using:\n"
            "pip install cryptography\n\n"
            "Optional libraries for full functionality:\n"
            "pip install pyperclip pyautogui",
        )
        return

    PasswordManager().run()
