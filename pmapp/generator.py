"""Secure random password generation."""

import secrets
import string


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
        if not chars:   chars = string.ascii_letters + string.digits
        return "".join(secrets.choice(chars) for _ in range(length))
