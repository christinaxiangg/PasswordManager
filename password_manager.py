"""
Enhanced Local Password Manager
A secure, user-friendly password manager with encryption and auto-fill capabilities.

Refactoring summary (behaviour is unchanged):
  - Theme dataclass: every color and font in one place; no more magic strings
  - CATEGORIES constant: defined once, used everywhere
  - CryptoManager._make_kdf(): five identical PBKDF2HMAC blocks collapsed to one
  - VaultModel(data_dir): injectable path makes the model unit-testable
  - _get_selected_entry_id(): extracted from four duplicated copy-paste sites
  - _copy_to_clipboard(): promoted from nested closure to a real method
  - _make_copy_button() / _make_labeled_entry(): UI micro-helpers cut form boilerplate
  - _show_entry_dialog(): merged _add_password + _edit_password (were ~85% identical)
  - _show_main_app() split into _build_toolbar / _build_password_list /
    _build_action_buttons / _build_status_bar — each does one thing
  - All bare `except:` replaced with `except Exception:`
  - Removed: redundant `import pyperclip` inside method, unused `dialog_count`
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import json
import os
import base64
import hashlib
import secrets
import string
import webbrowser
import time
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from login_helper import auto_login

try:
    import pyperclip
    CLIPBOARD_AVAILABLE = True
except ImportError:
    CLIPBOARD_AVAILABLE = False

try:
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes, hmac
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False
    print("Warning: cryptography library not installed. Install with: pip install cryptography")
    Fernet = None       # type: ignore[assignment]
    PBKDF2HMAC = None   # type: ignore[assignment]
    hashes = None       # type: ignore[assignment]

try:
    import pyautogui
    AUTOFILL_AVAILABLE = True
except ImportError:
    pyautogui = None    # type: ignore[assignment]
    AUTOFILL_AVAILABLE = False


# ===========================================================================
# Theme — all colors and fonts in one place
#
# To add a light theme: subclass Theme, override the fields, and pass the
# new instance to PasswordManager.  No other code needs to change.
# ===========================================================================

@dataclass(frozen=True)
class Theme:
    # ── Backgrounds ──────────────────────────────────────────────────────
    bg_dark:   str = '#2c3e50'
    bg_medium: str = '#34495e'

    # ── Text ─────────────────────────────────────────────────────────────
    fg_primary:   str = '#ecf0f1'
    fg_secondary: str = '#bdc3c7'
    fg_muted:     str = '#95a5a6'

    # ── Accent colours ───────────────────────────────────────────────────
    blue:        str = '#3498db'
    green:       str = '#27ae60'
    orange:      str = '#e67e22'
    red:         str = '#e74c3c'
    teal:        str = '#16a085'
    cyan:        str = '#1abc9c'
    purple:      str = '#9b59b6'
    dark_orange: str = '#d35400'
    dark_red:    str = '#c0392b'

    # ── Fonts ─────────────────────────────────────────────────────────────
    font_title:   tuple = field(default=('Arial', 28, 'bold'))
    font_heading: tuple = field(default=('Arial', 14, 'bold'))
    font_subhead: tuple = field(default=('Arial', 11, 'bold'))
    font_label:   tuple = field(default=('Arial', 10, 'bold'))
    font_body:    tuple = field(default=('Arial', 11))
    font_input:   tuple = field(default=('Arial', 12))
    font_small:   tuple = field(default=('Arial', 9))
    font_mono:    tuple = field(default=('Courier', 11))
    font_tree:    tuple = field(default=('Arial', 10))
    font_tree_hd: tuple = field(default=('Arial', 11, 'bold'))


THEME = Theme()

# ===========================================================================
# Application constants
# ===========================================================================

# Defined once; referenced in _show_entry_dialog and PasswordGeneratorDialog.
CATEGORIES: Tuple[str, ...] = (
    "General", "Social Media", "Banking",
    "Email", "Shopping", "Work", "Other",
)


# ===========================================================================
# Data model
# ===========================================================================

@dataclass
class PasswordEntry:
    website:  str
    username: str
    password: str
    notes:    str = ""
    created:  str = ""
    modified: str = ""
    category: str = "General"

    def __post_init__(self) -> None:
        now = datetime.now().isoformat()
        if not self.created:
            self.created = now
        if not self.modified:
            self.modified = now


# ===========================================================================
# Crypto utilities
# ===========================================================================

class CryptoManager:
    """Handles all encryption/decryption operations."""

    # ── Internal helper ───────────────────────────────────────────────────

    @staticmethod
    def _make_kdf(salt: bytes, iterations: int = 100_000) -> "PBKDF2HMAC":
        """Return a fresh PBKDF2HMAC instance.

        All five previous copies of this setup are replaced by this single
        factory.  Callers must create a new instance per operation because
        PBKDF2HMAC is single-use (calling .derive() or .verify() twice on
        the same object raises AlreadyFinalized).
        """
        return PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=iterations,
        )

    # ── Public API ────────────────────────────────────────────────────────

    @staticmethod
    def derive_key(password: str, salt: bytes) -> bytes:
        """Derive a Fernet-compatible encryption key from a master password."""
        if not CRYPTO_AVAILABLE:
            raise RuntimeError("Cryptography library not available")
        key = CryptoManager._make_kdf(salt).derive(password.encode())
        return base64.urlsafe_b64encode(key)

    @staticmethod
    def encrypt_data(data: dict, key: bytes) -> bytes:
        """Encrypt a dictionary to bytes using a Fernet key."""
        if not CRYPTO_AVAILABLE:
            raise RuntimeError("Cryptography library not available")
        return Fernet(key).encrypt(json.dumps(data).encode())

    @staticmethod
    def decrypt_data(encrypted_data: bytes, key: bytes) -> dict:
        """Decrypt bytes back to a dictionary."""
        if not CRYPTO_AVAILABLE:
            raise RuntimeError("Cryptography library not available")
        return json.loads(Fernet(key).decrypt(encrypted_data).decode())

    @staticmethod
    def hash_password(password: str) -> str:
        """Create a slow PBKDF2-based password verifier string.

        Stored format:  pbkdf2$<iterations>$<salt_b64>$<verifier_b64>
        """
        if not CRYPTO_AVAILABLE:
            raise RuntimeError("Cryptography library not available")
        iterations = 200_000
        salt       = os.urandom(16)
        verifier   = CryptoManager._make_kdf(salt, iterations).derive(password.encode())
        salt_b64   = base64.b64encode(salt).decode()
        ver_b64    = base64.b64encode(verifier).decode()
        return f"pbkdf2${iterations}${salt_b64}${ver_b64}"

    @staticmethod
    def verify_password(password: str, stored: str) -> bool:
        """Verify a candidate password against a stored verifier.

        Supports the PBKDF2 format and falls back to the legacy SHA-256
        hex hash for compatibility with existing vaults.
        """
        if not stored:
            return False

        if stored.startswith("pbkdf2$"):
            try:
                _prefix, iter_s, salt_b64, verifier_b64 = stored.split("$")
                iterations = int(iter_s)
                salt       = base64.b64decode(salt_b64)
                expected   = base64.b64decode(verifier_b64)
                CryptoManager._make_kdf(salt, iterations).verify(
                    password.encode(), expected
                )
                return True
            except Exception:
                return False

        # Legacy fast SHA-256 hex digest
        try:
            return hmac.compare_digest(
                hashlib.sha256(password.encode()).hexdigest(), stored
            )
        except Exception:
            return False

    @staticmethod
    def encrypt_export(data: dict, password: str) -> bytes:
        """Encrypt export data with a password.

        Wire format:  encrypted$<salt_b64>$<ciphertext_b64>
        """
        if not CRYPTO_AVAILABLE:
            raise RuntimeError("Cryptography library not available")
        salt      = os.urandom(16)
        key       = base64.urlsafe_b64encode(
            CryptoManager._make_kdf(salt).derive(password.encode())
        )
        encrypted = Fernet(key).encrypt(json.dumps(data).encode())
        return (
            f"encrypted${base64.b64encode(salt).decode()}"
            f"${base64.b64encode(encrypted).decode()}"
        ).encode()

    @staticmethod
    def decrypt_export(data: bytes, password: str) -> dict:
        """Decrypt password-protected export data."""
        if not CRYPTO_AVAILABLE:
            raise RuntimeError("Cryptography library not available")
        try:
            data_str = data.decode()
            if not data_str.startswith("encrypted$"):
                raise ValueError("Invalid encrypted export format")
            parts = data_str.split("$", 2)
            if len(parts) != 3:
                raise ValueError("Invalid encrypted export format")
            _, salt_b64, ciphertext_b64 = parts
            salt      = base64.b64decode(salt_b64)
            key       = base64.urlsafe_b64encode(
                CryptoManager._make_kdf(salt).derive(password.encode())
            )
            decrypted = Fernet(key).decrypt(base64.b64decode(ciphertext_b64))
            return json.loads(decrypted.decode())
        except Exception as exc:
            raise ValueError(f"Failed to decrypt export: {exc}") from exc


# ===========================================================================
# Password generator
# ===========================================================================

class PasswordGenerator:
    """Generate cryptographically secure random passwords."""

    @staticmethod
    def generate(
        length:      int  = 16,
        use_upper:   bool = True,
        use_lower:   bool = True,
        use_digits:  bool = True,
        use_symbols: bool = True,
    ) -> str:
        chars = ""
        if use_upper:   chars += string.ascii_uppercase
        if use_lower:   chars += string.ascii_lowercase
        if use_digits:  chars += string.digits
        if use_symbols: chars += "!@#$%^&*()_+-=[]{}|;:,.<>?"
        if not chars:   chars  = string.ascii_letters + string.digits
        return "".join(secrets.choice(chars) for _ in range(length))


# ===========================================================================
# Vault model
# ===========================================================================

class VaultModel:
    """Manages password storage and encryption.

    Args:
        data_dir: Directory for vault files.  Defaults to ~/.password_manager.
                  Pass a temporary directory in tests to avoid touching the
                  real filesystem.
    """

    def __init__(self, data_dir: Optional[Path] = None) -> None:
        self.passwords: Dict[str, PasswordEntry] = {}
        self.key:       Optional[bytes]           = None
        self.data_dir   = data_dir or (Path.home() / ".password_manager")
        self.data_dir.mkdir(exist_ok=True)
        self.data_file  = self.data_dir / "vault.enc"
        self.salt_file  = self.data_dir / "vault.salt"
        self.hash_file  = self.data_dir / "vault.hash"

    # ── Vault lifecycle ───────────────────────────────────────────────────

    def vault_exists(self) -> bool:
        return self.hash_file.exists()

    def create_vault(self, master_password: str) -> bool:
        if len(master_password) < 8:
            raise ValueError("Master password must be at least 8 characters")
        salt     = os.urandom(16)
        self.key = CryptoManager.derive_key(master_password, salt)
        self.salt_file.write_bytes(salt)
        self.hash_file.write_text(CryptoManager.hash_password(master_password))
        self.passwords = {}
        self._save_vault()
        return True

    def authenticate(self, master_password: str) -> bool:
        if not self.vault_exists():
            return False

        stored_hash = self.hash_file.read_text().strip()
        if not CryptoManager.verify_password(master_password, stored_hash):
            return False

        # Silently upgrade legacy fast-SHA256 hashes to PBKDF2 on next login
        if not stored_hash.startswith("pbkdf2$"):
            try:
                self.hash_file.write_text(
                    CryptoManager.hash_password(master_password)
                )
            except Exception:
                pass  # Non-fatal; proceed even if the upgrade failed

        self.key = CryptoManager.derive_key(
            master_password, self.salt_file.read_bytes()
        )
        if self.data_file.exists():
            encrypted = self.data_file.read_bytes()
            if encrypted:
                raw = CryptoManager.decrypt_data(encrypted, self.key)
                self.passwords = {k: PasswordEntry(**v) for k, v in raw.items()}
        return True

    def change_master_password(self, old_password: str, new_password: str) -> bool:
        stored_hash = self.hash_file.read_text().strip()
        if not CryptoManager.verify_password(old_password, stored_hash):
            return False
        new_salt = os.urandom(16)
        self.key  = CryptoManager.derive_key(new_password, new_salt)
        self._save_vault()
        self.salt_file.write_bytes(new_salt)
        self.hash_file.write_text(CryptoManager.hash_password(new_password))
        return True

    # ── CRUD ──────────────────────────────────────────────────────────────

    def add_password(self, entry: PasswordEntry) -> str:
        entry_id = str(uuid.uuid4())
        self.passwords[entry_id] = entry
        self._save_vault()
        return entry_id

    def update_password(self, entry_id: str, entry: PasswordEntry) -> bool:
        if entry_id not in self.passwords:
            return False
        entry.modified = datetime.now().isoformat()
        self.passwords[entry_id] = entry
        self._save_vault()
        return True

    def delete_password(self, entry_id: str) -> bool:
        if entry_id not in self.passwords:
            return False
        del self.passwords[entry_id]
        self._save_vault()
        return True

    def get_password(self, entry_id: str) -> Optional[PasswordEntry]:
        return self.passwords.get(entry_id)

    def get_all_passwords(self) -> Dict[str, PasswordEntry]:
        return self.passwords

    def search_passwords(self, query: str) -> Dict[str, PasswordEntry]:
        q = query.lower()
        return {
            k: v for k, v in self.passwords.items()
            if q in v.website.lower() or q in v.username.lower()
        }

    # ── Import / export ───────────────────────────────────────────────────

    def export_vault(self, filepath: str, password: str = "") -> bool:
        """Export vault to file.  Encrypted when *password* is supplied."""
        try:
            export_data = {k: asdict(v) for k, v in self.passwords.items()}
            if password:
                Path(filepath).write_bytes(
                    CryptoManager.encrypt_export(export_data, password)
                )
            else:
                with open(filepath, "w") as fh:
                    json.dump(export_data, fh, indent=2)
            return True
        except Exception:
            return False

    def import_vault(self, filepath: str, password: str = "") -> bool:
        """Import passwords from an exported vault file."""
        try:
            data = Path(filepath).read_bytes()
            try:
                data_str = data.decode()
                if data_str.startswith("encrypted$"):
                    if not password:
                        raise ValueError("Password required for encrypted export")
                    imported = CryptoManager.decrypt_export(data, password)
                else:
                    imported = json.loads(data_str)
            except UnicodeDecodeError:
                if not password:
                    raise ValueError("Password required for encrypted export")
                imported = CryptoManager.decrypt_export(data, password)

            for entry_id, entry_dict in imported.items():
                self.passwords[entry_id] = PasswordEntry(**entry_dict)
            return True
        except Exception:
            return False

    # ── Internal ──────────────────────────────────────────────────────────

    def _save_vault(self) -> None:
        if self.key is None:
            raise RuntimeError("Vault not authenticated")
        payload = CryptoManager.encrypt_data(
            {k: asdict(v) for k, v in self.passwords.items()}, self.key
        )
        self.data_file.write_bytes(payload)


# ===========================================================================
# Password generator dialog
# ===========================================================================

class PasswordGeneratorDialog:
    """Modal dialog for generating and picking a password."""

    def __init__(self, parent: tk.Widget, tracker=None) -> None:
        self.result: Optional[str] = None

        self.dialog = tk.Toplevel(parent)
        self.dialog.title("Password Generator")
        self.dialog.geometry("400x350")
        self.dialog.configure(bg=THEME.bg_medium)
        self.dialog.transient(parent)
        self.dialog.grab_set()

        if tracker:
            tracker(self.dialog)

        self._build_ui()

    def _build_ui(self) -> None:
        tk.Label(self.dialog, text="Password Length:",
                 bg=THEME.bg_medium, fg=THEME.fg_primary,
                 font=THEME.font_label).pack(pady=10)

        self.length_var = tk.IntVar(value=16)
        len_row = tk.Frame(self.dialog, bg=THEME.bg_medium)
        len_row.pack(pady=5)
        tk.Scale(len_row, from_=8, to=32, orient=tk.HORIZONTAL,
                 variable=self.length_var,
                 bg=THEME.bg_medium, fg=THEME.fg_primary,
                 highlightthickness=0).pack(side=tk.LEFT)
        tk.Label(len_row, textvariable=self.length_var,
                 bg=THEME.bg_medium, fg=THEME.fg_primary,
                 width=3).pack(side=tk.LEFT, padx=5)

        self.use_upper   = tk.BooleanVar(value=True)
        self.use_lower   = tk.BooleanVar(value=True)
        self.use_digits  = tk.BooleanVar(value=True)
        self.use_symbols = tk.BooleanVar(value=True)

        opts = tk.Frame(self.dialog, bg=THEME.bg_medium)
        opts.pack(pady=10)
        for text, var in [
            ("Uppercase (A-Z)", self.use_upper),
            ("Lowercase (a-z)", self.use_lower),
            ("Digits (0-9)",    self.use_digits),
            ("Symbols (!@#$...)", self.use_symbols),
        ]:
            tk.Checkbutton(opts, text=text, variable=var,
                           bg=THEME.bg_medium, fg=THEME.fg_primary,
                           selectcolor=THEME.bg_dark,
                           font=THEME.font_small).pack(anchor="w", pady=2)

        tk.Label(self.dialog, text="Generated Password:",
                 bg=THEME.bg_medium, fg=THEME.fg_primary,
                 font=THEME.font_label).pack(pady=10)

        self.password_entry = tk.Entry(self.dialog, width=30, font=THEME.font_mono)
        self.password_entry.pack(pady=5)

        btns = tk.Frame(self.dialog, bg=THEME.bg_medium)
        btns.pack(pady=20)
        for text, cmd, color in [
            ("Generate",  self._generate,        THEME.blue),
            ("Use This",  self._use_password,     THEME.green),
            ("Cancel",    self.dialog.destroy,    THEME.red),
        ]:
            tk.Button(btns, text=text, command=cmd,
                      bg=color, fg="white", padx=20,
                      font=THEME.font_label).pack(side=tk.LEFT, padx=5)

        self._generate()

    def _generate(self) -> None:
        pw = PasswordGenerator.generate(
            length=self.length_var.get(),
            use_upper=self.use_upper.get(),
            use_lower=self.use_lower.get(),
            use_digits=self.use_digits.get(),
            use_symbols=self.use_symbols.get(),
        )
        self.password_entry.delete(0, tk.END)
        self.password_entry.insert(0, pw)

    def _use_password(self) -> None:
        self.result = self.password_entry.get()
        self.dialog.destroy()


# ===========================================================================
# Main application
# ===========================================================================

class PasswordManager:
    """Main password manager application."""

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

        self.model:           VaultModel     = VaultModel()
        self.current_filter:  str            = ""
        self.inactivity_timer: Optional[str] = None
        self.vault_unlocked:  bool           = False
        self.open_dialogs:    List[tk.Toplevel] = []

        self._setup_styles()
        self._show_login_screen()

    def run(self) -> None:
        self.root.mainloop()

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

    # ── Dialog tracking ───────────────────────────────────────────────────

    def _track_dialog(self, dialog: tk.Toplevel) -> tk.Toplevel:
        """Register *dialog* for automatic cleanup when the vault locks."""
        if dialog not in self.open_dialogs:
            self.open_dialogs.append(dialog)

        def _on_destroy(event=None) -> None:
            if dialog in self.open_dialogs:
                self.open_dialogs.remove(dialog)

        dialog.bind("<Destroy>", _on_destroy)
        return dialog

    # ── Inactivity timer ──────────────────────────────────────────────────

    def _reset_inactivity_timer(self, event=None) -> None:
        if not self.vault_unlocked:
            return
        if self.inactivity_timer is not None:
            self.root.after_cancel(self.inactivity_timer)
        self.inactivity_timer = self.root.after(
            self.INACTIVITY_TIMEOUT * 1000, self._handle_inactivity_timeout
        )

    def _handle_inactivity_timeout(self) -> None:
        if self.vault_unlocked:
            self._logout()

    # ── Logout ────────────────────────────────────────────────────────────

    def _logout(self) -> None:
        """Lock the vault and return to the login screen."""
        self.model.key      = None
        self.vault_unlocked = False

        if self.inactivity_timer is not None:
            try:
                self.root.after_cancel(self.inactivity_timer)
            except Exception:
                pass
            self.inactivity_timer = None

        # Close all tracked dialogs
        for dialog in self.open_dialogs[:]:
            try:
                if dialog.winfo_exists():
                    dialog.destroy()
            except Exception:
                pass
        self.open_dialogs.clear()

        # Unbind activity listeners
        for event in ("<KeyPress>", "<Motion>", "<Button-1>", "<Button-3>"):
            try:
                self.root.unbind(event)
            except Exception:
                pass

        # Remove main-window widgets
        for widget in self.root.winfo_children():
            try:
                widget.destroy()
            except Exception:
                pass

        self._show_login_screen()

    # ── Clipboard helpers ─────────────────────────────────────────────────

    def _copy_to_clipboard(
        self, text: str, btn: Optional[tk.Button] = None
    ) -> None:
        """Copy *text* to the clipboard and briefly flash *btn* on success."""

        def _flash() -> None:
            if btn is not None:
                btn.config(text="[OK] Copied!", bg=self.theme.teal)
                self.root.after(
                    2000,
                    lambda: btn.config(text="[C] Copy", bg=self.theme.green),
                )

        if CLIPBOARD_AVAILABLE:
            try:
                pyperclip.copy(text)
                _flash()
                return
            except Exception:
                pass

        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            self.root.update()
            _flash()
        except Exception as exc:
            messagebox.showerror(
                "Clipboard Error",
                f"Could not copy to clipboard.\n\nThe text is: {text}\n\n"
                f"Please copy it manually.\n\nError: {exc}",
            )

    def _paste_from_clipboard(self, widget: tk.Widget) -> None:
        """Paste clipboard text into *widget*."""
        if CLIPBOARD_AVAILABLE:
            try:
                widget.insert(tk.INSERT, pyperclip.paste())
                return
            except Exception:
                pass
        try:
            widget.insert(tk.INSERT, self.root.clipboard_get())
        except Exception as exc:
            messagebox.showerror(
                "Clipboard Error",
                f"Could not paste from clipboard.\n\nError: {exc}",
            )

    # ── UI micro-helpers ──────────────────────────────────────────────────

    def _setup_context_menu(self, widget: tk.Widget) -> None:
        """Attach a right-click Paste context menu to *widget*."""
        menu = tk.Menu(widget, tearoff=False,
                       bg=self.theme.bg_medium, fg=self.theme.fg_primary)
        menu.add_command(label="Paste",
                         command=lambda: self._paste_from_clipboard(widget))

        def _show(event) -> None:
            try:
                menu.tk_popup(event.x_root, event.y_root)
            finally:
                menu.grab_release()

        widget.bind("<Button-3>", _show)

    def _make_labeled_entry(
        self,
        parent:     tk.Widget,
        label_text: str,
        show:       str = "",
        width:      int = 40,
    ) -> tk.Entry:
        """Pack a bold label then a right-click-enabled Entry; return the Entry."""
        tk.Label(parent, text=label_text,
                 bg=self.theme.bg_medium, fg=self.theme.fg_primary,
                 font=self.theme.font_label).pack(pady=5, anchor="w", padx=20)
        entry = tk.Entry(parent, width=width, font=self.theme.font_body, show=show)
        entry.pack(pady=5, padx=20)
        self._setup_context_menu(entry)
        return entry

    def _make_copy_button(
        self, parent: tk.Widget, text_to_copy: str
    ) -> tk.Button:
        """Create and pack a '[C] Copy' button that copies *text_to_copy*."""
        btn = tk.Button(parent, text="[C] Copy",
                        bg=self.theme.green, fg="white",
                        font=self.theme.font_small)
        btn.configure(command=lambda: self._copy_to_clipboard(text_to_copy, btn))
        btn.pack(side=tk.LEFT, padx=2)
        return btn

    def _get_selected_entry_id(self, warn_label: str = "an entry") -> Optional[str]:
        """Return the entry_id of the selected tree row, or None with a warning."""
        selection = self.tree.selection()
        if not selection:
            messagebox.showwarning("Warning", f"Please select {warn_label} first")
            return None
        return self.tree.item(selection[0])["tags"][0]

    # ── Login screen ──────────────────────────────────────────────────────

    def _show_login_screen(self) -> None:
        self.login_frame = tk.Frame(self.root, bg=self.theme.bg_dark)
        self.login_frame.pack(fill=tk.BOTH, expand=True, padx=50, pady=50)

        tk.Label(self.login_frame, text="[*] Secure Password Manager",
                 font=self.theme.font_title,
                 bg=self.theme.bg_dark, fg=self.theme.fg_primary).pack(pady=30)

        box = tk.Frame(self.login_frame, bg=self.theme.bg_medium,
                       relief=tk.RAISED, bd=2)
        box.pack(pady=20, padx=100)

        vault_exists = self.model.vault_exists()
        title = "Enter Master Password" if vault_exists else "Create Master Password"
        tk.Label(box, text=title, font=self.theme.font_heading,
                 bg=self.theme.bg_medium, fg=self.theme.fg_primary).pack(pady=20)

        tk.Label(box, text="Master Password:", font=self.theme.font_body,
                 bg=self.theme.bg_medium, fg=self.theme.fg_primary).pack(pady=5)
        self.master_pw_entry = tk.Entry(box, show="●",
                                        font=self.theme.font_input, width=30)
        self.master_pw_entry.pack(pady=10, padx=20)
        self.master_pw_entry.bind("<Return>", lambda _: self._handle_login())
        self._setup_context_menu(self.master_pw_entry)

        if not vault_exists:
            tk.Label(box, text="Confirm Password:", font=self.theme.font_body,
                     bg=self.theme.bg_medium, fg=self.theme.fg_primary).pack(pady=5)
            self.confirm_pw_entry = tk.Entry(box, show="●",
                                             font=self.theme.font_input, width=30)
            self.confirm_pw_entry.pack(pady=10, padx=20)
            self.confirm_pw_entry.bind(
                "<Return>", lambda _: self._handle_create_vault()
            )
            self._setup_context_menu(self.confirm_pw_entry)

        btn_frame = tk.Frame(box, bg=self.theme.bg_medium)
        btn_frame.pack(pady=20)
        if vault_exists:
            tk.Button(btn_frame, text="Login", command=self._handle_login,
                      bg=self.theme.blue, fg="white",
                      font=self.theme.font_subhead,
                      padx=30, pady=5).pack(pady=10)
        else:
            tk.Button(btn_frame, text="Create Vault",
                      command=self._handle_create_vault,
                      bg=self.theme.green, fg="white",
                      font=self.theme.font_subhead,
                      padx=30, pady=5).pack(pady=10)

        tk.Label(self.login_frame,
                 text=f"Vault location: {self.model.data_dir}",
                 font=self.theme.font_small,
                 bg=self.theme.bg_dark, fg=self.theme.fg_muted).pack(
            side=tk.BOTTOM, pady=10
        )
        self.master_pw_entry.focus()

    def _handle_login(self) -> None:
        password = self.master_pw_entry.get()
        if not password:
            messagebox.showerror("Error", "Please enter your master password")
            return
        try:
            if self.model.authenticate(password):
                self.login_frame.destroy()
                self.vault_unlocked = True
                self._show_main_app()
                self._reset_inactivity_timer()
            else:
                messagebox.showerror("Error", "Incorrect master password")
                self.master_pw_entry.delete(0, tk.END)
        except Exception as exc:
            messagebox.showerror("Error", f"Authentication failed: {exc}")

    def _handle_create_vault(self) -> None:
        password = self.master_pw_entry.get()
        confirm  = self.confirm_pw_entry.get()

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
            self.login_frame.destroy()
            self.vault_unlocked = True
            self._show_main_app()
            self._reset_inactivity_timer()
        except Exception as exc:
            messagebox.showerror("Error", f"Failed to create vault: {exc}")

    # ── Main app screen ───────────────────────────────────────────────────

    def _show_main_app(self) -> None:
        """Build the main vault UI from focused sub-builders."""
        self._build_toolbar()
        self._build_password_list()
        self._build_action_buttons()
        self._build_status_bar()
        self._refresh_password_list()
        for event in ("<KeyPress>", "<Motion>", "<Button-1>", "<Button-3>"):
            self.root.bind(event, self._reset_inactivity_timer)

    def _build_toolbar(self) -> None:
        toolbar = tk.Frame(self.root, bg=self.theme.bg_medium, height=60)
        toolbar.pack(fill=tk.X, padx=10, pady=10)

        tk.Label(toolbar, text="[*] Password Vault",
                 font=("Arial", 16, "bold"),
                 bg=self.theme.bg_medium,
                 fg=self.theme.fg_primary).pack(side=tk.LEFT, padx=10)

        search_frame = tk.Frame(toolbar, bg=self.theme.bg_medium)
        search_frame.pack(side=tk.RIGHT, padx=10)
        tk.Label(search_frame, text="[?]", font=("Arial", 14),
                 bg=self.theme.bg_medium,
                 fg=self.theme.fg_primary).pack(side=tk.LEFT, padx=5)

        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *args: self._filter_passwords())
        tk.Entry(search_frame, textvariable=self.search_var,
                 font=self.theme.font_body, width=25).pack(side=tk.LEFT, padx=5)

    def _build_password_list(self) -> None:
        list_frame = tk.Frame(self.root, bg=self.theme.bg_dark)
        list_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        columns = ("Website", "Username", "Category", "Modified")
        self.tree = ttk.Treeview(list_frame, columns=columns,
                                 show="headings", height=15)
        col_widths = {"Website": 300, "Username": 250, "Category": 150, "Modified": 200}
        col_labels = {"Website": "Website", "Username": "Username",
                      "Category": "Category", "Modified": "Last Modified"}
        for col in columns:
            self.tree.heading(col, text=col_labels[col])
            self.tree.column(col, width=col_widths[col])

        scrollbar = ttk.Scrollbar(list_frame, orient=tk.VERTICAL,
                                  command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.bind("<Double-1>", lambda _: self._view_password())

    def _build_action_buttons(self) -> None:
        btn_frame = tk.Frame(self.root, bg=self.theme.bg_dark)
        btn_frame.pack(fill=tk.X, padx=10, pady=10)

        buttons = [
            ("➕ Add Password",   self._add_password,           self.theme.green),
            ("View",              self._view_password,           self.theme.blue),
            ("✏ Edit",            self._edit_password,           self.theme.orange),
            ("Delete",            self._delete_password,         self.theme.red),
            ("Auto-Fill",         self._auto_fill,               self.theme.purple),
            ("Export",            self._export_vault,            self.theme.teal),
            ("Import",            self._import_vault,            self.theme.cyan),
            ("Change Master PW",  self._change_master_password,  self.theme.dark_orange),
            ("🔓 Logout",         self._logout,                  self.theme.dark_red),
        ]
        for text, command, color in buttons:
            tk.Button(btn_frame, text=text, command=command,
                      bg=color, fg="white", font=self.theme.font_label,
                      padx=15, pady=5).pack(side=tk.LEFT, padx=5)

    def _build_status_bar(self) -> None:
        self.status_label = tk.Label(
            self.root,
            text="Session timeout in 5 minutes of inactivity",
            bg=self.theme.bg_medium,
            fg=self.theme.fg_secondary,
            font=self.theme.font_small,
        )
        self.status_label.pack(fill=tk.X, side=tk.BOTTOM)

    # ── Password list ─────────────────────────────────────────────────────

    def _refresh_password_list(self) -> None:
        self.tree.delete(*self.tree.get_children())
        passwords = (
            self.model.search_passwords(self.current_filter)
            if self.current_filter
            else self.model.get_all_passwords()
        )
        for entry_id, entry in passwords.items():
            try:
                modified = datetime.fromisoformat(entry.modified).strftime(
                    "%Y-%m-%d %H:%M"
                )
            except Exception:
                modified = "Unknown"
            self.tree.insert(
                "", "end",
                values=(entry.website, entry.username, entry.category, modified),
                tags=(entry_id,),
            )
        self.status_label.config(text=f"Total passwords: {len(passwords)}")

    def _filter_passwords(self) -> None:
        self.current_filter = self.search_var.get()
        self._refresh_password_list()

    # ── Add / Edit (merged) ───────────────────────────────────────────────

    def _add_password(self) -> None:
        self._show_entry_dialog()

    def _edit_password(self) -> None:
        entry_id = self._get_selected_entry_id("a password to edit")
        if entry_id:
            self._show_entry_dialog(entry_id)

    def _show_entry_dialog(self, entry_id: Optional[str] = None) -> None:
        """Single Add/Edit form.  Passing *entry_id* switches to edit mode.

        Previously _add_password and _edit_password were two ~60-line methods
        that shared ~85% of their code.  They are now thin wrappers around
        this single implementation.
        """
        existing = self.model.get_password(entry_id) if entry_id else None
        is_edit  = existing is not None

        dialog = tk.Toplevel(self.root)
        self._track_dialog(dialog)
        dialog.title("Edit Password" if is_edit else "Add Password")
        dialog.geometry("500x580")
        dialog.configure(bg=self.theme.bg_medium)
        dialog.transient(self.root)
        dialog.grab_set()

        website_entry  = self._make_labeled_entry(dialog, "Website/Service:")
        username_entry = self._make_labeled_entry(dialog, "Username/Email:")

        # Password row — label + entry + Generate button on same line
        tk.Label(dialog, text="Password:",
                 bg=self.theme.bg_medium, fg=self.theme.fg_primary,
                 font=self.theme.font_label).pack(pady=5, anchor="w", padx=20)
        pw_row = tk.Frame(dialog, bg=self.theme.bg_medium)
        pw_row.pack(pady=5, padx=20, fill=tk.X)
        password_entry = tk.Entry(pw_row, width=30,
                                  font=self.theme.font_body, show="●")
        password_entry.pack(side=tk.LEFT, padx=(0, 5))
        self._setup_context_menu(password_entry)
        tk.Button(pw_row, text="Generate",
                  command=lambda: self._open_generator_dialog(password_entry),
                  bg=self.theme.blue, fg="white",
                  font=self.theme.font_small).pack(side=tk.LEFT)

        # Category drop-down
        tk.Label(dialog, text="Category:",
                 bg=self.theme.bg_medium, fg=self.theme.fg_primary,
                 font=self.theme.font_label).pack(pady=5, anchor="w", padx=20)
        category_combo = ttk.Combobox(dialog, values=list(CATEGORIES),
                                      width=37, font=self.theme.font_body)
        category_combo.pack(pady=5, padx=20)

        # Notes
        tk.Label(dialog, text="Notes:",
                 bg=self.theme.bg_medium, fg=self.theme.fg_primary,
                 font=self.theme.font_label).pack(pady=5, anchor="w", padx=20)
        notes_text = tk.Text(dialog, width=40, height=4, font=self.theme.font_body)
        notes_text.pack(pady=5, padx=20)
        self._setup_context_menu(notes_text)

        # Pre-fill when editing
        if existing:
            website_entry.insert(0, existing.website)
            username_entry.insert(0, existing.username)
            password_entry.insert(0, existing.password)
            category_combo.set(existing.category)
            notes_text.insert("1.0", existing.notes or "")
        else:
            category_combo.set("General")

        def save() -> None:
            website  = website_entry.get().strip()
            username = username_entry.get().strip()
            password = password_entry.get()
            category = category_combo.get()
            notes    = notes_text.get("1.0", tk.END).strip()

            if not website or not username or not password:
                messagebox.showerror(
                    "Error", "Website, username, and password are required"
                )
                return

            updated = PasswordEntry(
                website=website, username=username, password=password,
                category=category, notes=notes,
                created=existing.created if existing else "",
            )
            try:
                if is_edit:
                    self.model.update_password(entry_id, updated)
                    messagebox.showinfo("Success", "Password updated successfully!")
                else:
                    self.model.add_password(updated)
                    messagebox.showinfo("Success", "Password added successfully!")
                self._refresh_password_list()
                dialog.destroy()
            except Exception as exc:
                messagebox.showerror("Error", f"Failed to save password: {exc}")

        btn_text  = "💾 Save Changes" if is_edit else "[+] Save Password"
        btn_color = self.theme.orange if is_edit else self.theme.green
        tk.Button(dialog, text=btn_text, command=save,
                  bg=btn_color, fg="white",
                  font=self.theme.font_subhead,
                  padx=20, pady=8).pack(pady=20)

    # ── View ──────────────────────────────────────────────────────────────

    def _view_password(self) -> None:
        entry_id = self._get_selected_entry_id("a password to view")
        if not entry_id:
            return
        entry = self.model.get_password(entry_id)
        if not entry:
            return

        dialog = tk.Toplevel(self.root)
        self._track_dialog(dialog)
        dialog.title("Password Details")
        dialog.geometry("800x750")
        dialog.configure(bg=self.theme.bg_medium)
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(True, True)

        fields = [
            ("[W] Website",  entry.website),
            ("[U] Username", entry.username),
            ("[P] Password", entry.password),
            ("[C] Category", entry.category),
            ("[N] Notes",    entry.notes or "None"),
            ("[+] Created",  datetime.fromisoformat(entry.created).strftime("%Y-%m-%d %H:%M")),
            ("[M] Modified", datetime.fromisoformat(entry.modified).strftime("%Y-%m-%d %H:%M")),
        ]

        for label, value in fields:
            tk.Label(dialog, text=label,
                     bg=self.theme.bg_medium, fg=self.theme.fg_primary,
                     font=self.theme.font_subhead).pack(
                anchor="w", padx=30, pady=(10, 2)
            )

            if label == "[P] Password":
                pw_row = tk.Frame(dialog, bg=self.theme.bg_medium)
                pw_row.pack(anchor="w", padx=50, pady=5)

                pw_display = tk.Entry(pw_row, width=35,
                                      font=self.theme.font_mono, show="●")
                pw_display.insert(0, value)
                pw_display.config(state="readonly")
                pw_display.pack(side=tk.LEFT, padx=(0, 5))

                toggle_btn = tk.Button(pw_row, text="[*] Show",
                                       bg=self.theme.blue, fg="white",
                                       font=self.theme.font_small)

                def _toggle(btn=toggle_btn, display=pw_display) -> None:
                    hidden = display.cget("show") == "●"
                    display.config(show="" if hidden else "●")
                    btn.config(text="[*] Hide" if hidden else "[*] Show")

                toggle_btn.config(command=_toggle)
                toggle_btn.pack(side=tk.LEFT, padx=2)
                self._make_copy_button(pw_row, value)

            elif label in ("[W] Website", "[U] Username"):
                row = tk.Frame(dialog, bg=self.theme.bg_medium)
                row.pack(anchor="w", padx=50, pady=5)
                disp = tk.Entry(row, width=50, font=self.theme.font_body)
                disp.insert(0, value)
                disp.config(state="readonly")
                disp.pack(side=tk.LEFT, padx=(0, 5))
                self._make_copy_button(row, value)

            elif label == "[N] Notes":
                note = tk.Text(dialog, width=50, height=4, font=self.theme.font_body)
                note.insert("1.0", value)
                note.config(state="disabled",
                             bg=self.theme.bg_dark, fg=self.theme.fg_primary)
                note.pack(anchor="w", padx=50, pady=5)

            else:
                tk.Label(dialog, text=value,
                         bg=self.theme.bg_medium, fg=self.theme.fg_secondary,
                         font=self.theme.font_body).pack(anchor="w", padx=50)

        tk.Button(dialog, text="[X] Close", command=dialog.destroy,
                  bg=self.theme.red, fg="white",
                  font=self.theme.font_label,
                  padx=20, pady=5).pack(pady=20)

    # ── Delete ────────────────────────────────────────────────────────────

    def _delete_password(self) -> None:
        entry_id = self._get_selected_entry_id("a password to delete")
        if not entry_id:
            return
        if not messagebox.askyesno(
            "Confirm Delete",
            "Are you sure you want to delete this password?\n\nThis action cannot be undone.",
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
                "Auto-fill requires pyautogui.\n\nInstall with: pip install pyautogui",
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
            f"This will:\n1. Open {entry.website}\n2. Auto-type username and password\n\n"
            "Make sure your browser window is ready.\n\nContinue?",
        ):
            result = auto_login(entry.website, entry.username, entry.password)
            if result.success:
                messagebox.showinfo("Success", result.message)
            else:
                messagebox.showerror("Error", result.message)

    # ── Password generator (helper) ───────────────────────────────────────

    def _open_generator_dialog(self, target_entry: tk.Entry) -> None:
        """Open the generator dialog and write the result into *target_entry*."""
        gen = PasswordGeneratorDialog(self.root, tracker=self._track_dialog)
        self.root.wait_window(gen.dialog)
        if gen.result:
            target_entry.delete(0, tk.END)
            target_entry.insert(0, gen.result)

    # ── Export ────────────────────────────────────────────────────────────

    def _export_vault(self) -> None:
        filepath = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
            title="Export Vault",
        )
        if not filepath:
            return

        export_dialog = tk.Toplevel(self.root)
        self._track_dialog(export_dialog)
        export_dialog.title("Export Vault - Security Options")
        export_dialog.geometry("600x600")
        export_dialog.configure(bg=self.theme.bg_medium)
        export_dialog.transient(self.root)
        export_dialog.grab_set()

        tk.Label(export_dialog, text="⚠ Export Security Options",
                 font=self.theme.font_heading,
                 bg=self.theme.bg_medium, fg=self.theme.red).pack(pady=15)

        info_text = (
            "You can protect your export with a password.\n\n"
            "• No password: Plain JSON (vulnerable if leaked)\n"
            "• With password: Encrypted export (recommended)\n\n"
            "Leave blank to export as plain JSON (not recommended)."
        )
        tk.Label(export_dialog, text=info_text,
                 font=self.theme.font_small,
                 bg=self.theme.bg_medium, fg=self.theme.fg_secondary,
                 justify=tk.LEFT, wraplength=500).pack(
            pady=10, padx=30, anchor="w"
        )

        export_pw_entry  = self._make_labeled_entry(
            export_dialog, "Export Password (optional):", show="●", width=40
        )
        confirm_pw_entry = self._make_labeled_entry(
            export_dialog, "Confirm Password:", show="●", width=40
        )

        def do_export() -> None:
            password = export_pw_entry.get()
            confirm  = confirm_pw_entry.get()
            if password and password != confirm:
                messagebox.showerror("Error", "Passwords do not match")
                return
            if not password and not messagebox.askyesno(
                "⚠ Warning",
                "You are exporting without password protection.\n\n"
                "This creates a PLAINTEXT file containing all your passwords.\n"
                "Anyone with access to this file can read your credentials.\n\n"
                "Are you sure you want to continue?",
            ):
                return
            try:
                if self.model.export_vault(filepath, password):
                    msg = (
                        f"Vault exported (encrypted) to:\n{filepath}\n\n✓ Keep this file secure!"
                        if password else
                        f"Vault exported (plaintext) to:\n{filepath}\n\n"
                        "⚠ Keep this file VERY secure - it contains unencrypted passwords!"
                    )
                    messagebox.showinfo("Success", msg)
                    export_dialog.destroy()
                else:
                    messagebox.showerror("Error", "Failed to export vault")
            except Exception as exc:
                messagebox.showerror("Error", f"Export failed: {exc}")

        btn_row = tk.Frame(export_dialog, bg=self.theme.bg_medium)
        btn_row.pack(pady=30, fill=tk.X, padx=40)
        tk.Button(btn_row, text="Export", command=do_export,
                  bg=self.theme.green, fg="white",
                  font=self.theme.font_label,
                  padx=15, pady=5).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_row, text="Cancel", command=export_dialog.destroy,
                  bg=self.theme.red, fg="white",
                  font=self.theme.font_label,
                  padx=15, pady=5).pack(side=tk.LEFT, padx=5)

        export_pw_entry.focus()

    # ── Import ────────────────────────────────────────────────────────────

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

            if is_encrypted:
                pwd_dialog = tk.Toplevel(self.root)
                self._track_dialog(pwd_dialog)
                pwd_dialog.title("Import Encrypted Vault")
                pwd_dialog.geometry("400x200")
                pwd_dialog.configure(bg=self.theme.bg_medium)
                pwd_dialog.transient(self.root)
                pwd_dialog.grab_set()

                tk.Label(pwd_dialog, text="This export is encrypted.",
                         font=self.theme.font_heading,
                         bg=self.theme.bg_medium,
                         fg=self.theme.fg_primary).pack(pady=20)

                pwd_entry = self._make_labeled_entry(
                    pwd_dialog, "Enter password:", show="●", width=30
                )

                def do_import() -> None:
                    import_pw = pwd_entry.get()
                    pwd_dialog.destroy()
                    self._perform_import(filepath, import_pw)

                tk.Button(pwd_dialog, text="Import", command=do_import,
                          bg=self.theme.green, fg="white",
                          font=self.theme.font_subhead,
                          padx=20, pady=8).pack(pady=10)
                pwd_entry.focus()
            else:
                self._perform_import(filepath, "")

        except Exception as exc:
            messagebox.showerror("Error", f"Failed to read file: {exc}")

    def _perform_import(self, filepath: str, password: str) -> None:
        try:
            if self.model.import_vault(filepath, password):
                self._refresh_password_list()
                messagebox.showinfo(
                    "Success",
                    f"Imported passwords successfully!\n\n"
                    f"Total passwords: {len(self.model.get_all_passwords())}",
                )
            else:
                messagebox.showerror(
                    "Error", "Failed to import vault. Check password and file format."
                )
        except Exception as exc:
            messagebox.showerror("Error", f"Import failed: {exc}")

    # ── Change master password ────────────────────────────────────────────

    def _change_master_password(self) -> None:
        dialog = tk.Toplevel(self.root)
        self._track_dialog(dialog)
        dialog.title("Change Master Password")
        dialog.geometry("450x350")
        dialog.configure(bg=self.theme.bg_medium)
        dialog.transient(self.root)
        dialog.grab_set()

        tk.Label(dialog, text="[!] Change Master Password",
                 font=self.theme.font_heading,
                 bg=self.theme.bg_medium,
                 fg=self.theme.fg_primary).pack(pady=20)

        old_entry     = self._make_labeled_entry(dialog, "Old Password:",         show="●", width=30)
        new_entry     = self._make_labeled_entry(dialog, "New Password:",         show="●", width=30)
        confirm_entry = self._make_labeled_entry(dialog, "Confirm New Password:", show="●", width=30)

        def change() -> None:
            old_pw     = old_entry.get()
            new_pw     = new_entry.get()
            confirm_pw = confirm_entry.get()

            if not old_pw or not new_pw or not confirm_pw:
                messagebox.showerror("Error", "All fields are required")
                return
            if new_pw != confirm_pw:
                messagebox.showerror("Error", "New passwords do not match")
                return
            if len(new_pw) < 8:
                messagebox.showerror("Error", "New password must be at least 8 characters")
                return
            try:
                if self.model.change_master_password(old_pw, new_pw):
                    dialog.destroy()
                    messagebox.showinfo(
                        "Success",
                        "Master password changed successfully!\n\n"
                        "Please remember your new password.",
                    )
                else:
                    messagebox.showerror("Error", "Old password is incorrect")
            except Exception as exc:
                messagebox.showerror("Error", f"Failed to change password: {exc}")

        tk.Button(dialog, text="[K] Change Password", command=change,
                  bg=self.theme.orange, fg="white",
                  font=self.theme.font_subhead,
                  padx=20, pady=8).pack(pady=30)


# ===========================================================================
# Entry point
# ===========================================================================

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


if __name__ == "__main__":
    main()
