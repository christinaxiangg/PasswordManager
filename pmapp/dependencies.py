"""Optional third-party dependencies, imported once for the whole app.

Keeping these imports in a single module means the feature-availability flags
are consistent across the model, the views and the controller.
"""

try:
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes, hmac

    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False
    print(
        "Warning: cryptography library not installed. "
        "Install with: pip install cryptography"
    )
    Fernet = None       # type: ignore[assignment]
    PBKDF2HMAC = None   # type: ignore[assignment]
    hashes = None       # type: ignore[assignment]
    hmac = None         # type: ignore[assignment]

try:
    import pyperclip

    CLIPBOARD_AVAILABLE = True
except ImportError:
    pyperclip = None    # type: ignore[assignment]
    CLIPBOARD_AVAILABLE = False

try:
    import pyautogui

    AUTOFILL_AVAILABLE = True
except ImportError:
    pyautogui = None    # type: ignore[assignment]
    AUTOFILL_AVAILABLE = False
