"""Encryption, password verification and encrypted export primitives."""

import base64
import hashlib
import json
import os

from .dependencies import CRYPTO_AVAILABLE, Fernet, PBKDF2HMAC, hashes, hmac


class CryptoManager:
    """Handles all encryption/decryption operations."""

    @staticmethod
    def _make_kdf(salt: bytes, iterations: int = 100_000) -> "PBKDF2HMAC":
        """Return a fresh PBKDF2HMAC instance.

        A new instance is required per operation: PBKDF2HMAC is single-use
        (calling .derive() or .verify() twice raises AlreadyFinalized).
        """
        return PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=iterations,
        )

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

        Supports the PBKDF2 format and falls back to the legacy SHA-256 hex
        hash for compatibility with existing vaults.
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
