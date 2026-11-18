"""Modal dialogs.

Each dialog owns its widgets and its own input validation, but persistence is
delegated to the controller through callbacks.  That keeps the dialogs free of
model/filesystem knowledge and makes them easy to test in isolation.
"""

import tkinter as tk
from tkinter import messagebox, ttk
from typing import Callable, Optional

from .generator import PasswordGenerator
from .models import CATEGORIES, PasswordEntry, format_timestamp
from .theme import THEME, Theme
from .ui_common import (
    ClipboardService,
    Dialog,
    add_button,
    add_copy_button,
    add_label,
    add_labeled_entry,
)


class PasswordGeneratorDialog(Dialog):
    """Modal dialog for generating and picking a password."""

    def __init__(
        self,
        parent: tk.Widget,
        tracker: Optional[Callable[[tk.Toplevel], object]] = None,
        theme: Theme = THEME,
    ) -> None:
        super().__init__(
            parent, theme,
            title="Password Generator",
            geometry="400x350",
            tracker=tracker,
        )
        self._build_ui()

    def _build_ui(self) -> None:
        theme = self.theme
        add_label(self.window, theme, "Password Length:",
                  font=theme.font_label, pady=10)

        self.length_var = tk.IntVar(value=16)
        len_row = tk.Frame(self.window, bg=theme.bg_medium)
        len_row.pack(pady=5)
        tk.Scale(len_row, from_=8, to=32, orient=tk.HORIZONTAL,
                 variable=self.length_var,
                 bg=theme.bg_medium, fg=theme.fg_primary,
                 highlightthickness=0).pack(side=tk.LEFT)
        tk.Label(len_row, textvariable=self.length_var,
                 bg=theme.bg_medium, fg=theme.fg_primary,
                 width=3).pack(side=tk.LEFT, padx=5)

        self.use_upper   = tk.BooleanVar(value=True)
        self.use_lower   = tk.BooleanVar(value=True)
        self.use_digits  = tk.BooleanVar(value=True)
        self.use_symbols = tk.BooleanVar(value=True)

        opts = tk.Frame(self.window, bg=theme.bg_medium)
        opts.pack(pady=10)
        for text, var in [
            ("Uppercase (A-Z)", self.use_upper),
            ("Lowercase (a-z)", self.use_lower),
            ("Digits (0-9)",    self.use_digits),
            ("Symbols (!@#$...)", self.use_symbols),
        ]:
            tk.Checkbutton(opts, text=text, variable=var,
                           bg=theme.bg_medium, fg=theme.fg_primary,
                           selectcolor=theme.bg_dark,
                           font=theme.font_small).pack(anchor="w", pady=2)

        add_label(self.window, theme, "Generated Password:",
                  font=theme.font_label, pady=10)

        self.password_entry = tk.Entry(self.window, width=30, font=theme.font_mono)
        self.password_entry.pack(pady=5)

        btns = tk.Frame(self.window, bg=theme.bg_medium)
        btns.pack(pady=20)
        for text, command, color in [
            ("Generate", self._generate,      theme.blue),
            ("Use This", self._use_password,  theme.green),
            ("Cancel",   self.window.destroy, theme.red),
        ]:
            add_button(btns, theme, text, command, color,
                       padx=20, pack_options={"side": tk.LEFT, "padx": 5})

        self._generate()

    def _generate(self) -> None:
        password = PasswordGenerator.generate(
            length=self.length_var.get(),
            use_upper=self.use_upper.get(),
            use_lower=self.use_lower.get(),
            use_digits=self.use_digits.get(),
            use_symbols=self.use_symbols.get(),
        )
        self.password_entry.delete(0, tk.END)
        self.password_entry.insert(0, password)

    def _use_password(self) -> None:
        self.result = self.password_entry.get()
        self.window.destroy()


class EntryDialog(Dialog):
    """One form for both adding and editing a credential.

    ``on_save(entry, entry_id)`` is called with the validated data; the
    dialog closes when the callback reports success.
    """

    def __init__(
        self,
        parent: tk.Widget,
        theme: Theme,
        clipboard: ClipboardService,
        *,
        on_save: Callable[[PasswordEntry, Optional[str]], bool],
        open_generator: Callable[[tk.Entry], None],
        entry: Optional[PasswordEntry] = None,
        entry_id: Optional[str] = None,
        tracker: Optional[Callable[[tk.Toplevel], object]] = None,
    ) -> None:
        self.entry = entry
        self.entry_id = entry_id
        self.on_save = on_save
        self.open_generator = open_generator

        super().__init__(
            parent, theme,
            title="Edit Password" if entry else "Add Password",
            geometry="500x580",
            tracker=tracker,
        )
        self._build_ui(clipboard)

    def _build_ui(self, clipboard: ClipboardService) -> None:
        theme = self.theme
        website_entry  = add_labeled_entry(self.window, theme, "Website/Service:",
                                          clipboard=clipboard)
        username_entry = add_labeled_entry(self.window, theme, "Username/Email:",
                                          clipboard=clipboard)

        # Password row: label, masked entry and Generate button on one line.
        add_label(self.window, theme, "Password:",
                  font=theme.font_label, pady=5, anchor="w", padx=20)
        pw_row = tk.Frame(self.window, bg=theme.bg_medium)
        pw_row.pack(pady=5, padx=20, fill=tk.X)
        password_entry = tk.Entry(pw_row, width=30,
                                  font=theme.font_body, show="●")
        password_entry.pack(side=tk.LEFT, padx=(0, 5))
        clipboard.attach_context_menu(password_entry)
        add_button(pw_row, theme, "Generate",
                   lambda: self.open_generator(password_entry),
                   theme.blue, font=theme.font_small, pack_options={"side": tk.LEFT})

        # Category drop-down.
        add_label(self.window, theme, "Category:",
                  font=theme.font_label, pady=5, anchor="w", padx=20)
        self.category_combo = ttk.Combobox(
            self.window, values=list(CATEGORIES),
            width=37, font=theme.font_body,
        )
        self.category_combo.pack(pady=5, padx=20)

        # Notes.
        add_label(self.window, theme, "Notes:",
                  font=theme.font_label, pady=5, anchor="w", padx=20)
        notes_text = tk.Text(self.window, width=40, height=4, font=theme.font_body)
        notes_text.pack(pady=5, padx=20)
        clipboard.attach_context_menu(notes_text)

        # Pre-fill when editing.
        if self.entry:
            website_entry.insert(0, self.entry.website)
            username_entry.insert(0, self.entry.username)
            password_entry.insert(0, self.entry.password)
            self.category_combo.set(self.entry.category)
            notes_text.insert("1.0", self.entry.notes or "")
        else:
            self.category_combo.set("General")

        def save() -> None:
            website  = website_entry.get().strip()
            username = username_entry.get().strip()
            password = password_entry.get()
            category = self.category_combo.get()
            notes    = notes_text.get("1.0", tk.END).strip()

            if not website or not username or not password:
                messagebox.showerror(
                    "Error", "Website, username, and password are required"
                )
                return

            updated = PasswordEntry(
                website=website, username=username, password=password,
                category=category, notes=notes,
                created=self.entry.created if self.entry else "",
            )
            if self.on_save(updated, self.entry_id):
                self.window.destroy()

        is_edit = self.entry is not None
        add_button(
            self.window, theme,
            "💾 Save Changes" if is_edit else "[+] Save Password",
            save,
            theme.orange if is_edit else theme.green,
            font=theme.font_subhead, padx=20, pady=8,
            pack_options={"pady": 20},
        )


class PasswordDetailsDialog(Dialog):
    """Read-only view of one credential, with copy/show controls."""

    def __init__(
        self,
        parent: tk.Widget,
        theme: Theme,
        clipboard: ClipboardService,
        entry: PasswordEntry,
        tracker: Optional[Callable[[tk.Toplevel], object]] = None,
    ) -> None:
        super().__init__(
            parent, theme,
            title="Password Details",
            geometry="800x750",
            tracker=tracker,
        )
        self._build_ui(clipboard, entry)

    def _build_ui(self, clipboard: ClipboardService, entry: PasswordEntry) -> None:
        theme = self.theme
        fields = [
            ("[W] Website",  entry.website),
            ("[U] Username", entry.username),
            ("[P] Password", entry.password),
            ("[C] Category", entry.category),
            ("[N] Notes",    entry.notes or "None"),
            ("[+] Created",  format_timestamp(entry.created)),
            ("[M] Modified", format_timestamp(entry.modified)),
        ]

        for label, value in fields:
            add_label(self.window, theme, label, font=theme.font_subhead,
                      anchor="w", padx=30, pady=(10, 2))

            if label == "[P] Password":
                pw_row = tk.Frame(self.window, bg=theme.bg_medium)
                pw_row.pack(anchor="w", padx=50, pady=5)

                pw_display = tk.Entry(pw_row, width=35,
                                      font=theme.font_mono, show="●")
                pw_display.insert(0, value)
                pw_display.config(state="readonly")
                pw_display.pack(side=tk.LEFT, padx=(0, 5))

                toggle_btn = tk.Button(pw_row, text="[*] Show",
                                       bg=theme.blue, fg="white",
                                       font=theme.font_small)

                def toggle(btn=toggle_btn, display=pw_display) -> None:
                    hidden = display.cget("show") == "●"
                    display.config(show="" if hidden else "●")
                    btn.config(text="[*] Hide" if hidden else "[*] Show")

                toggle_btn.config(command=toggle)
                toggle_btn.pack(side=tk.LEFT, padx=2)
                add_copy_button(pw_row, theme, clipboard, value)

            elif label in ("[W] Website", "[U] Username"):
                row = tk.Frame(self.window, bg=theme.bg_medium)
                row.pack(anchor="w", padx=50, pady=5)
                disp = tk.Entry(row, width=50, font=theme.font_body)
                disp.insert(0, value)
                disp.config(state="readonly")
                disp.pack(side=tk.LEFT, padx=(0, 5))
                add_copy_button(row, theme, clipboard, value)

            elif label == "[N] Notes":
                note = tk.Text(self.window, width=50, height=4,
                               font=theme.font_body)
                note.insert("1.0", value)
                note.config(state="disabled",
                            bg=theme.bg_dark, fg=theme.fg_primary)
                note.pack(anchor="w", padx=50, pady=5)

            else:
                add_label(self.window, theme, value, fg=theme.fg_secondary,
                          anchor="w", padx=50)

        add_button(self.window, theme, "[X] Close", self.window.destroy,
                   theme.red, padx=20, pady=5, pack_options={"pady": 20})


class ExportDialog(Dialog):
    """Ask for optional export encryption before writing the file."""

    def __init__(
        self,
        parent: tk.Widget,
        theme: Theme,
        clipboard: ClipboardService,
        filepath: str,
        *,
        on_export: Callable[[str], bool],
        tracker: Optional[Callable[[tk.Toplevel], object]] = None,
    ) -> None:
        self.filepath = filepath
        self.on_export = on_export
        super().__init__(
            parent, theme,
            title="Export Vault - Security Options",
            geometry="600x600",
            tracker=tracker,
        )
        self._build_ui(clipboard)

    def _build_ui(self, clipboard: ClipboardService) -> None:
        theme = self.theme
        add_label(self.window, theme, "⚠ Export Security Options",
                  font=theme.font_heading, fg=theme.red, pady=15)

        info_text = (
            "You can protect your export with a password.\n\n"
            "• No password: Plain JSON (vulnerable if leaked)\n"
            "• With password: Encrypted export (recommended)\n\n"
            "Leave blank to export as plain JSON (not recommended)."
        )
        tk.Label(self.window, text=info_text,
                 font=theme.font_small,
                 bg=theme.bg_medium, fg=theme.fg_secondary,
                 justify=tk.LEFT, wraplength=500).pack(
            pady=10, padx=30, anchor="w"
        )

        export_pw_entry = add_labeled_entry(
            self.window, theme, "Export Password (optional):",
            clipboard=clipboard, show="●", width=40,
        )
        confirm_pw_entry = add_labeled_entry(
            self.window, theme, "Confirm Password:",
            clipboard=clipboard, show="●", width=40,
        )

        def do_export() -> None:
            password = export_pw_entry.get()
            confirm  = confirm_pw_entry.get()
            if password and password != confirm:
                messagebox.showerror("Error", "Passwords do not match")
                return
            if not password and not messagebox.askyesno(
                "⚠ Warning",
                "You are exporting without password protection.\n\n"
                "This creates a PLAINTEXT file containing all your passwords.\n"
                "Anyone with access to this file can read your credentials.\n\n"
                "Are you sure you want to continue?",
            ):
                return
            if self.on_export(password):
                self.window.destroy()

        btn_row = tk.Frame(self.window, bg=theme.bg_medium)
        btn_row.pack(pady=30, fill=tk.X, padx=40)
        add_button(btn_row, theme, "Export", do_export, theme.green,
                   pack_options={"side": tk.LEFT, "padx": 5})
        add_button(btn_row, theme, "Cancel", self.window.destroy, theme.red,
                   pack_options={"side": tk.LEFT, "padx": 5})

        export_pw_entry.focus()


class ImportPasswordDialog(Dialog):
    """Prompt for the password protecting an encrypted export."""

    def __init__(
        self,
        parent: tk.Widget,
        theme: Theme,
        clipboard: ClipboardService,
        *,
        on_submit: Callable[[str], None],
        tracker: Optional[Callable[[tk.Toplevel], object]] = None,
    ) -> None:
        self.on_submit = on_submit
        super().__init__(
            parent, theme,
            title="Import Encrypted Vault",
            geometry="400x200",
            tracker=tracker,
        )
        self._build_ui(clipboard)

    def _build_ui(self, clipboard: ClipboardService) -> None:
        theme = self.theme
        add_label(self.window, theme, "This export is encrypted.",
                  font=theme.font_heading, pady=20)
        pwd_entry = add_labeled_entry(self.window, theme, "Enter password:",
                                     clipboard=clipboard, show="●", width=30)

        def submit() -> None:
            password = pwd_entry.get()
            self.window.destroy()
            self.on_submit(password)

        add_button(self.window, theme, "Import", submit, theme.green,
                   font=theme.font_subhead, padx=20, pady=8,
                   pack_options={"pady": 10})
        pwd_entry.focus()


class ChangeMasterPasswordDialog(Dialog):
    """Collect old/new master passwords and delegate the change to a callback."""

    def __init__(
        self,
        parent: tk.Widget,
        theme: Theme,
        clipboard: ClipboardService,
        *,
        on_change: Callable[[str, str], bool],
        tracker: Optional[Callable[[tk.Toplevel], object]] = None,
    ) -> None:
        self.on_change = on_change
        super().__init__(
            parent, theme,
            title="Change Master Password",
            geometry="450x350",
            tracker=tracker,
        )
        self._build_ui(clipboard)

    def _build_ui(self, clipboard: ClipboardService) -> None:
        theme = self.theme
        add_label(self.window, theme, "[!] Change Master Password",
                  font=theme.font_heading, pady=20)

        old_entry = add_labeled_entry(self.window, theme, "Old Password:",
                                      clipboard=clipboard, show="●", width=30)
        new_entry = add_labeled_entry(self.window, theme, "New Password:",
                                      clipboard=clipboard, show="●", width=30)
        confirm_entry = add_labeled_entry(
            self.window, theme, "Confirm New Password:",
            clipboard=clipboard, show="●", width=30,
        )

        def change() -> None:
            old_pw     = old_entry.get()
            new_pw     = new_entry.get()
            confirm_pw = confirm_entry.get()

            if not old_pw or not new_pw or not confirm_pw:
                messagebox.showerror("Error", "All fields are required")
                return
            if new_pw != confirm_pw:
                messagebox.showerror("Error", "New passwords do not match")
                return
            if len(new_pw) < 8:
                messagebox.showerror(
                    "Error", "New password must be at least 8 characters"
                )
                return
            if self.on_change(old_pw, new_pw):
                self.window.destroy()

        add_button(self.window, theme, "[K] Change Password", change,
                   theme.orange, font=theme.font_subhead, padx=20, pady=8,
                   pack_options={"pady": 30})
