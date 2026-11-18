"""Session lifecycle: inactivity timeout, dialog tracking and lock-down.

Extracting this from the controller keeps every timer/binding detail in one
place and makes the logout sequence easy to reason about (and to test).
"""

import tkinter as tk
from typing import Callable, List, Optional


class SessionManager:
    """Track open dialogs and lock the vault after a period of inactivity."""

    ACTIVITY_EVENTS = ("<KeyPress>", "<Motion>", "<Button-1>", "<Button-3>")

    def __init__(
        self,
        root: tk.Tk,
        timeout_seconds: int,
        on_timeout: Callable[[], None],
    ) -> None:
        self.root = root
        self.timeout_seconds = timeout_seconds
        self.on_timeout = on_timeout
        self.timer_id: Optional[str] = None
        self.dialogs: List[tk.Toplevel] = []
        self._active = False
        self._events_bound = False

    # ── Dialog tracking ───────────────────────────────────────────────────

    def track_dialog(self, dialog: tk.Toplevel) -> tk.Toplevel:
        """Register *dialog* for automatic cleanup when the vault locks."""
        if dialog not in self.dialogs:
            self.dialogs.append(dialog)

        def on_destroy(event=None) -> None:
            if dialog in self.dialogs:
                self.dialogs.remove(dialog)

        dialog.bind("<Destroy>", on_destroy)
        return dialog

    def close_dialogs(self) -> None:
        """Destroy all tracked dialogs that still exist."""
        for dialog in self.dialogs[:]:
            try:
                if dialog.winfo_exists():
                    dialog.destroy()
            except Exception:
                pass
        self.dialogs.clear()

    # ── Inactivity timer ──────────────────────────────────────────────────

    def activate(self) -> None:
        """Start listening for activity (called once the vault is unlocked)."""
        self._active = True
        if not self._events_bound:
            for event in self.ACTIVITY_EVENTS:
                self.root.bind(event, self.reset_timer)
            self._events_bound = True
        self.reset_timer()

    def deactivate(self) -> None:
        """Cancel the timer, unbind listeners and close tracked dialogs."""
        self._active = False
        if self.timer_id is not None:
            try:
                self.root.after_cancel(self.timer_id)
            except Exception:
                pass
            self.timer_id = None

        if self._events_bound:
            for event in self.ACTIVITY_EVENTS:
                try:
                    self.root.unbind(event)
                except Exception:
                    pass
            self._events_bound = False

        self.close_dialogs()

    def reset_timer(self, event=None) -> None:
        """Restart the countdown after user activity."""
        if not self._active:
            return
        if self.timer_id is not None:
            self.root.after_cancel(self.timer_id)
        self.timer_id = self.root.after(
            self.timeout_seconds * 1000, self._fire_timeout
        )

    def _fire_timeout(self) -> None:
        self.timer_id = None
        if self._active:
            self.on_timeout()
