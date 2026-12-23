"""Vault persistence: authentication, CRUD and import/export.

This component owns every filesystem and encryption operation.  The UI never
touches vault files directly; it only calls the methods below.
"""

import json
import logging
import os
import uuid
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Dict, Optional

from .crypto import CryptoManager
from .models import PasswordEntry

logger = logging.getLogger(__name__)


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

        # Details of the most recent failed operation, for callers that want
        # to show a useful message instead of a bare "operation failed".
        self.last_error = ""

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

        # Silently upgrade legacy fast-SHA256 hashes to PBKDF2 on next login.
        if not stored_hash.startswith("pbkdf2$"):
            try:
                self.hash_file.write_text(
                    CryptoManager.hash_password(master_password)
                )
            except Exception:
                # Non-fatal: proceed even if the upgrade failed.
                logger.warning(
                    "Could not upgrade the legacy password hash", exc_info=True
                )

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
            if q in v.website.lower()
            or q in v.username.lower()
            or q in v.category.lower()
            or q in v.notes.lower()
        }

    # ── Import / export ───────────────────────────────────────────────────

    def export_vault(self, filepath: str, password: str = "") -> bool:
        """Export vault to file.  Encrypted when *password* is supplied."""
        self.last_error = ""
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
        except Exception as exc:
            self._record_error("Export", exc)
            return False

    def import_vault(self, filepath: str, password: str = "") -> bool:
        """Import passwords from an exported vault file."""
        self.last_error = ""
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
        except Exception as exc:
            self._record_error("Import", exc)
            return False

    # ── Internal ──────────────────────────────────────────────────────────

    def _save_vault(self) -> None:
        if self.key is None:
            raise RuntimeError("Vault not authenticated")
        payload = CryptoManager.encrypt_data(
            {k: asdict(v) for k, v in self.passwords.items()}, self.key
        )
        self.data_file.write_bytes(payload)

    def _record_error(self, operation: str, exc: Exception) -> None:
        """Store a human-readable reason for a failed operation and log it."""
        self.last_error = f"{operation} failed: {exc}"
        # Keep the console quiet for expected failures (e.g. a wrong export
        # password); enable DEBUG logging when diagnosing import/export issues.
        logger.debug("%s: %s", operation, exc, exc_info=True)
