"""Backwards-compatible entry point for the local password manager.

The application used to live entirely in this file.  It is now split into the
``pmapp`` package, where each module has one responsibility (crypto, vault,
sessions, views, dialogs, controller).  This module keeps the original public
names importable so existing code and tests continue to work::

    from password_manager import CryptoManager, PasswordEntry, VaultModel

Running ``python password_manager.py`` still starts the application.
"""

from pmapp import (
    AUTOFILL_AVAILABLE,
    CLIPBOARD_AVAILABLE,
    CRYPTO_AVAILABLE,
    CATEGORIES,
    THEME,
    ChangeMasterPasswordDialog,
    ClipboardService,
    CryptoManager,
    EntryDialog,
    ExportDialog,
    ImportPasswordDialog,
    LoginView,
    MainView,
    PasswordDetailsDialog,
    PasswordEntry,
    PasswordGenerator,
    PasswordGeneratorDialog,
    PasswordManager,
    SessionManager,
    Theme,
    VaultModel,
    auto_login,
    format_timestamp,
    main,
)

__all__ = [
    "AUTOFILL_AVAILABLE",
    "CLIPBOARD_AVAILABLE",
    "CRYPTO_AVAILABLE",
    "CATEGORIES",
    "THEME",
    "Theme",
    "PasswordEntry",
    "format_timestamp",
    "CryptoManager",
    "PasswordGenerator",
    "VaultModel",
    "SessionManager",
    "ClipboardService",
    "LoginView",
    "MainView",
    "PasswordGeneratorDialog",
    "EntryDialog",
    "PasswordDetailsDialog",
    "ExportDialog",
    "ImportPasswordDialog",
    "ChangeMasterPasswordDialog",
    "PasswordManager",
    "auto_login",
    "main",
]


if __name__ == "__main__":
    main()
