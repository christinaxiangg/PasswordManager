"""Data model: one credential entry plus shared constants/helpers."""

from dataclasses import dataclass
from datetime import datetime
from typing import Tuple


# Defined once; referenced by the entry dialog and the password generator dialog.
CATEGORIES: Tuple[str, ...] = (
    "General", "Social Media", "Banking",
    "Email", "Shopping", "Work", "Other",
)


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


def format_timestamp(iso_timestamp: str) -> str:
    """Format an ISO timestamp for display, tolerating missing/corrupt values."""
    try:
        return datetime.fromisoformat(iso_timestamp).strftime("%Y-%m-%d %H:%M")
    except (TypeError, ValueError):
        return "Unknown"
