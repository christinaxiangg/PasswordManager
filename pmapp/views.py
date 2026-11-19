"""Screens: widgets only, no model or filesystem access.

Views receive callbacks from the controller and expose a small API for reading
user input and updating displayed data.
"""

import tkinter as tk
from tkinter import messagebox, ttk
from typing import Callable, Dict, Optional

from .models import PasswordEntry, format_timestamp
from .theme import Theme
from .ui_common import ClipboardService, add_button, add_label


class LoginView:
    """Create/unlock a vault screen."""

    def __init__(
        self,
        parent: tk.Widget,
        theme: Theme,
        clipboard: ClipboardService,
        *,
        vault_path,
        vault_exists: bool,
        on_login: Callable[[str], None],
        on_create: Callable[[str, str], None],
    ) -> None:
        self.theme = theme
        self.frame = tk.Frame(parent, bg=theme.bg_dark)
        self.frame.pack(fill=tk.BOTH, expand=True, padx=50, pady=50)

        add_label(self.frame, theme, "[*] Secure Password Manager",
                  font=theme.font_title, bg=theme.bg_dark, pady=30)

        box = tk.Frame(self.frame, bg=theme.bg_medium, relief=tk.RAISED, bd=2)
        box.pack(pady=20, padx=100)

        title = "Enter Master Password" if vault_exists else "Create Master Password"
        add_label(box, theme, title, font=theme.font_heading, pady=20)

        add_label(box, theme, "Master Password:", font=theme.font_body, pady=5)
        self.master_pw_entry = tk.Entry(box, show="●",
                                        font=theme.font_input, width=30)
        self.master_pw_entry.pack(pady=10, padx=20)
        self.master_pw_entry.bind(
            "<Return>", lambda _: on_login(self.master_pw_entry.get())
        )
        clipboard.attach_context_menu(self.master_pw_entry)

        self.confirm_pw_entry: Optional[tk.Entry] = None
        if not vault_exists:
            add_label(box, theme, "Confirm Password:",
                      font=theme.font_body, pady=5)
            self.confirm_pw_entry = tk.Entry(box, show="●",
                                             font=theme.font_input, width=30)
            self.confirm_pw_entry.pack(pady=10, padx=20)
            self.confirm_pw_entry.bind(
                "<Return>", lambda _: on_create(
                    self.master_pw_entry.get(), self.confirm_pw_entry.get()
                )
            )
            clipboard.attach_context_menu(self.confirm_pw_entry)

        btn_frame = tk.Frame(box, bg=theme.bg_medium)
        btn_frame.pack(pady=20)
        if vault_exists:
            add_button(btn_frame, theme, "Login",
                       lambda: on_login(self.master_pw_entry.get()),
                       theme.blue, font=theme.font_subhead,
                       padx=30, pady=5, pack_options={"pady": 10})
        else:
            add_button(btn_frame, theme, "Create Vault",
                       lambda: on_create(
                           self.master_pw_entry.get(),
                           self.confirm_pw_entry.get(),
                       ),
                       theme.green, font=theme.font_subhead,
                       padx=30, pady=5, pack_options={"pady": 10})

        add_label(self.frame, theme, f"Vault location: {vault_path}",
                  font=theme.font_small, bg=theme.bg_dark, fg=theme.fg_muted,
                  side=tk.BOTTOM, pady=10)
        self.focus()

    # ── View API ──────────────────────────────────────────────────────────

    def focus(self) -> None:
        self.master_pw_entry.focus()

    def clear_password(self) -> None:
        self.master_pw_entry.delete(0, tk.END)

    def destroy(self) -> None:
        self.frame.destroy()


def _sort_key(entry: PasswordEntry, column: str) -> str:
    """Return a case-insensitive sort key for one table column."""
    return str(getattr(entry, column.lower(), "") or "").lower()


def sort_entries(
    entries: Dict[str, PasswordEntry],
    column: str,
    reverse: bool = False,
) -> Dict[str, PasswordEntry]:
    """Order *entries* by *column*; unknown columns keep insertion order."""
    if column not in MainView.COLUMNS:
        return dict(entries)
    return dict(sorted(
        entries.items(),
        key=lambda item: _sort_key(item[1], column),
        reverse=reverse,
    ))


class MainView:
    """Toolbar, credential table, action buttons and status bar."""

    COLUMNS = ("Website", "Username", "Category", "Modified")
    COL_WIDTHS = {"Website": 300, "Username": 250, "Category": 150, "Modified": 200}
    COL_LABELS = {"Website": "Website", "Username": "Username",
                  "Category": "Category", "Modified": "Last Modified"}

    def __init__(
        self,
        parent: tk.Widget,
        theme: Theme,
        commands: Dict[str, Callable[[], None]],
    ) -> None:
        self.parent = parent
        self.theme = theme
        self.search_var = tk.StringVar()
        self._entries: Dict[str, PasswordEntry] = {}
        self._sort_column: Optional[str] = None
        self._sort_reverse = False
        self.search_var.trace_add(
            "write", lambda *_: commands["search_changed"]()
        )
        self._build_toolbar()
        self._build_password_list(commands["view"])
        self._build_action_buttons(commands)
        self._build_status_bar()

    # ── Construction ──────────────────────────────────────────────────────

    def _build_toolbar(self) -> None:
        theme = self.theme
        toolbar = tk.Frame(self.parent, bg=theme.bg_medium, height=60)
        toolbar.pack(fill=tk.X, padx=10, pady=10)

        add_label(toolbar, theme, "[*] Password Vault",
                  font=theme.font_toolbar, padx=10)

        search_frame = tk.Frame(toolbar, bg=theme.bg_medium)
        search_frame.pack(side=tk.RIGHT, padx=10)
        add_label(search_frame, theme, "[?]",
                  font=theme.font_toolbar_icon, padx=5)

        tk.Entry(search_frame, textvariable=self.search_var,
                 font=theme.font_body, width=25).pack(side=tk.LEFT, padx=5)

    def _build_password_list(self, on_view: Callable[[], None]) -> None:
        theme = self.theme
        list_frame = tk.Frame(self.parent, bg=theme.bg_dark)
        list_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        self.tree = ttk.Treeview(list_frame, columns=self.COLUMNS,
                                 show="headings", height=15)
        for col in self.COLUMNS:
            # Default argument captures the column for each heading callback.
            self.tree.heading(
                col,
                text=self.COL_LABELS[col],
                command=lambda column=col: self.sort_by(column),
            )
            self.tree.column(col, width=self.COL_WIDTHS[col])

        scrollbar = ttk.Scrollbar(list_frame, orient=tk.VERTICAL,
                                  command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.bind("<Double-1>", lambda _: on_view())

    def _build_action_buttons(self, commands: Dict[str, Callable[[], None]]) -> None:
        theme = self.theme
        btn_frame = tk.Frame(self.parent, bg=theme.bg_dark)
        btn_frame.pack(fill=tk.X, padx=10, pady=10)

        buttons = [
            ("➕ Add Password",  "add",            theme.green),
            ("View",             "view",           theme.blue),
            ("✏ Edit",           "edit",           theme.orange),
            ("Delete",           "delete",         theme.red),
            ("Auto-Fill",        "auto_fill",      theme.purple),
            ("Export",           "export",         theme.teal),
            ("Import",           "import",         theme.cyan),
            ("Change Master PW", "change_master",  theme.dark_orange),
            ("🔓 Logout",        "logout",         theme.dark_red),
        ]
        for text, key, color in buttons:
            add_button(btn_frame, theme, text, commands[key], color,
                       padx=15, pady=5,
                       pack_options={"side": tk.LEFT, "padx": 5})

    def _build_status_bar(self) -> None:
        self.status_label = tk.Label(
            self.parent,
            text="Session timeout in 5 minutes of inactivity",
            bg=self.theme.bg_medium,
            fg=self.theme.fg_secondary,
            font=self.theme.font_small,
        )
        self.status_label.pack(fill=tk.X, side=tk.BOTTOM)

    # ── View API ──────────────────────────────────────────────────────────

    @property
    def search_text(self) -> str:
        return self.search_var.get()

    def set_entries(self, entries: Dict[str, PasswordEntry]) -> None:
        """Replace the table contents with *entries* and update the status."""
        self._entries = dict(entries)
        self._render_entries()

    def _render_entries(self) -> None:
        """Rebuild the table from the cached entries in the current sort order."""
        self.tree.delete(*self.tree.get_children())
        ordered = sort_entries(
            self._entries, self._sort_column or "", self._sort_reverse
        )
        for entry_id, entry in ordered.items():
            self.tree.insert(
                "", "end",
                values=(
                    entry.website, entry.username, entry.category,
                    format_timestamp(entry.modified),
                ),
                tags=(entry_id,),
            )
        self.set_status(f"Total passwords: {len(self._entries)}")

    def sort_by(self, column: str) -> None:
        """Sort by *column*; clicking the same heading again reverses the order."""
        if column not in self.COLUMNS:
            return
        if self._sort_column == column:
            self._sort_reverse = not self._sort_reverse
        else:
            self._sort_column = column
            self._sort_reverse = False
        self._render_entries()

    def set_status(self, text: str) -> None:
        self.status_label.config(text=text)

    def selected_entry_id(self, warn_label: str = "an entry") -> Optional[str]:
        """Return the selected entry id, or None (with a warning)."""
        selection = self.tree.selection()
        if not selection:
            messagebox.showwarning("Warning", f"Please select {warn_label} first")
            return None
        return self.tree.item(selection[0])["tags"][0]
