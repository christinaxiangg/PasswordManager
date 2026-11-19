"""Reusable Tk building blocks and the clipboard service.

Dialogs and views use these helpers instead of repeating widget styling,
right-click menus and copy-button wiring in every screen.
"""

import tkinter as tk
from tkinter import messagebox
from typing import Callable, Optional

from .dependencies import CLIPBOARD_AVAILABLE, pyperclip


class ClipboardService:
    """Copy/paste with a pyperclip fast path and a Tkinter fallback.

    A successful copy schedules an automatic clipboard clear.  The clipboard
    is wiped only if it still holds the value we copied, so the user can safely
    copy something else in the meantime.  Pass ``clear_delay_ms=0`` to disable.
    """

    DEFAULT_CLEAR_DELAY_MS = 30_000

    def __init__(
        self,
        root: tk.Tk,
        theme,
        clear_delay_ms: int = DEFAULT_CLEAR_DELAY_MS,
    ) -> None:
        self.root = root
        self.theme = theme
        self.clear_delay_ms = clear_delay_ms
        self._clear_job: Optional[str] = None

    def copy(self, text: str, button: Optional[tk.Button] = None) -> None:
        """Copy *text*, briefly flash *button* and schedule an auto-clear."""
        def flash() -> None:
            if button is not None:
                button.config(text="[OK] Copied!", bg=self.theme.teal)
                self.root.after(
                    2000,
                    lambda: button.config(text="[C] Copy", bg=self.theme.green),
                )

        if CLIPBOARD_AVAILABLE:
            try:
                pyperclip.copy(text)
                flash()
                self._schedule_clear(text)
                return
            except Exception:
                pass

        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            self.root.update()
            flash()
            self._schedule_clear(text)
        except Exception as exc:
            messagebox.showerror(
                "Clipboard Error",
                f"Could not copy to clipboard.\n\nThe text is: {text}\n\n"
                f"Please copy it manually.\n\nError: {exc}",
            )

    def paste(self, widget: tk.Widget) -> None:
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
                "Clipboard Error", f"Could not paste from clipboard.\n\nError: {exc}"
            )

    # ── Automatic clipboard clearing ──────────────────────────────────────

    def _schedule_clear(self, text: str) -> None:
        """Replace any pending clear with one for the newly copied *text*."""
        if self.clear_delay_ms <= 0:
            return
        self.cancel_pending_clear()
        self._clear_job = self.root.after(
            self.clear_delay_ms, lambda: self._clear_if_unchanged(text)
        )

    def cancel_pending_clear(self) -> None:
        """Cancel a scheduled clear (e.g. when shutting down)."""
        if self._clear_job is not None:
            try:
                self.root.after_cancel(self._clear_job)
            except Exception:
                pass
            self._clear_job = None

    def _clear_if_unchanged(self, text: str) -> None:
        self._clear_job = None
        if self._read_clipboard() != text:
            return  # the user copied something else; leave their value alone
        try:
            if CLIPBOARD_AVAILABLE:
                try:
                    pyperclip.copy("")
                    return
                except Exception:
                    pass
            self.root.clipboard_clear()
        except Exception:
            pass

    def _read_clipboard(self) -> Optional[str]:
        if CLIPBOARD_AVAILABLE:
            try:
                return pyperclip.paste()
            except Exception:
                pass
        try:
            return self.root.clipboard_get()
        except Exception:
            return None

    def attach_context_menu(self, widget: tk.Widget) -> None:
        """Attach a right-click Paste menu to *widget*."""
        menu = tk.Menu(widget, tearoff=False,
                       bg=self.theme.bg_medium, fg=self.theme.fg_primary)
        menu.add_command(label="Paste", command=lambda: self.paste(widget))

        def show(event) -> None:
            try:
                menu.tk_popup(event.x_root, event.y_root)
            finally:
                menu.grab_release()

        widget.bind("<Button-3>", show)


class Dialog:
    """Base class for modal dialogs: common window setup and lifecycle.

    Subclasses call ``super().__init__(...)`` and then build their widgets.
    ``show()`` waits for the window to close and returns ``self.result``.
    """

    def __init__(
        self,
        parent: tk.Widget,
        theme,
        *,
        title: str,
        geometry: str,
        tracker: Optional[Callable[[tk.Toplevel], object]] = None,
        resizable: bool = True,
    ) -> None:
        self.parent = parent
        self.theme = theme
        self.result = None

        self.window = tk.Toplevel(parent)
        self.window.title(title)
        self.window.geometry(geometry)
        self.window.configure(bg=theme.bg_medium)
        self.window.transient(parent)
        self.window.grab_set()
        self.window.resizable(resizable, resizable)

        if tracker:
            tracker(self.window)

    def show(self):
        self.parent.wait_window(self.window)
        return self.result


# ── Small widget factories ────────────────────────────────────────────────

def add_label(
    parent: tk.Widget,
    theme,
    text: str,
    *,
    font=None,
    fg=None,
    bg=None,
    **pack_options,
) -> tk.Label:
    """Create, pack and return a themed label."""
    label = tk.Label(
        parent,
        text=text,
        bg=bg or theme.bg_medium,
        fg=fg or theme.fg_primary,
        font=font or theme.font_body,
    )
    label.pack(**pack_options)
    return label


def add_button(
    parent: tk.Widget,
    theme,
    text: str,
    command: Callable[[], None],
    color: str,
    *,
    font=None,
    pack_options: Optional[dict] = None,
    **widget_options,
) -> tk.Button:
    """Create, pack and return a themed button."""
    button = tk.Button(
        parent,
        text=text,
        command=command,
        bg=color,
        fg="white",
        font=font or theme.font_label,
        **widget_options,
    )
    button.pack(**(pack_options or {}))
    return button


def add_labeled_entry(
    parent: tk.Widget,
    theme,
    label_text: str,
    *,
    clipboard: Optional[ClipboardService] = None,
    show: str = "",
    width: int = 40,
) -> tk.Entry:
    """Pack a bold label then an Entry; return the Entry."""
    add_label(parent, theme, label_text, font=theme.font_label,
              pady=5, anchor="w", padx=20)
    entry = tk.Entry(parent, width=width, font=theme.font_body, show=show)
    entry.pack(pady=5, padx=20)
    if clipboard:
        clipboard.attach_context_menu(entry)
    return entry


def add_copy_button(
    parent: tk.Widget,
    theme,
    clipboard: ClipboardService,
    text: str,
) -> tk.Button:
    """Create and pack a '[C] Copy' button for *text*."""
    button = tk.Button(parent, text="[C] Copy",
                       bg=theme.green, fg="white",
                       font=theme.font_small)
    button.configure(command=lambda: clipboard.copy(text, button))
    button.pack(side=tk.LEFT, padx=2)
    return button
