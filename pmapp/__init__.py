"""Component-based implementation of the local password manager.

The package is split by responsibility:

    theme.py         colours and fonts
    models.py        PasswordEntry and shared constants/formatting
    dependencies.py  optional third-party imports and availability flags
    crypto.py        encryption, hashing and export cryptography
    generator.py     secure password generation
    vault.py         vault persistence and CRUD
    session.py       inactivity timer, dialog tracking and lock-down
    ui_common.py     reusable Tk helpers and clipboard service
    views.py         login screen and main screen (pure presentation)
    dialogs.py       modal dialogs (pure presentation + validation)
    app.py           controller that wires everything together

The legacy ``password_manager.py`` module re-exports the public names from
here, so existing code such as::

    from password_manager import CryptoManager, PasswordEntry, VaultModel

continues to work unchanged.
"""

from .dependencies import (
    AUTOFILL_AVAILABLE,
    CLIPBOARD_AVAILABLE,
    CRYPTO_AVAILABLE,
)
from .theme import Theme, THEME
from .models import CATEGORIES, PasswordEntry, format_timestamp
from .crypto import CryptoManager
from .generator import PasswordGenerator
from .vault import VaultModel
from .session import SessionManager
from .ui_common import ClipboardService
from .dialogs import (
    ChangeMasterPasswordDialog,
    EntryDialog,
    ExportDialog,
    ImportPasswordDialog,
    PasswordDetailsDialog,
    PasswordGeneratorDialog,
)
from .views import LoginView, MainView
from .app import PasswordManager, main

# Re-exported so callers can use the same one-call auto-fill integration point
# that password_manager.py used to expose directly.
from login_helper import auto_login  # noqa: E402

__all__ = [
    "AUTOFILL_AVAILABLE",
    "CLIPBOARD_AVAILABLE",
    "CRYPTO_AVAILABLE",
    "Theme",
    "THEME",
    "CATEGORIES",
    "PasswordEntry",
    "format_timestamp",
    "CryptoManager",
    "PasswordGenerator",
    "VaultModel",
    "SessionManager",
    "ClipboardService",
    "PasswordGeneratorDialog",
    "EntryDialog",
    "PasswordDetailsDialog",
    "ExportDialog",
    "ImportPasswordDialog",
    "ChangeMasterPasswordDialog",
    "LoginView",
    "MainView",
    "PasswordManager",
    "auto_login",
    "main",
]
