"""Visual theme: every colour and font lives in one place.

To add a light theme, subclass :class:`Theme`, override the fields and pass the
new instance to :class:`~pmapp.app.PasswordManager`.  No other code changes.
"""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Theme:
    # ── Backgrounds ──────────────────────────────────────────────────────
    bg_dark:   str = '#2c3e50'
    bg_medium: str = '#34495e'

    # ── Text ─────────────────────────────────────────────────────────────
    fg_primary:   str = '#ecf0f1'
    fg_secondary: str = '#bdc3c7'
    fg_muted:     str = '#95a5a6'

    # ── Accent colours ───────────────────────────────────────────────────
    blue:        str = '#3498db'
    green:       str = '#27ae60'
    orange:      str = '#e67e22'
    red:         str = '#e74c3c'
    teal:        str = '#16a085'
    cyan:        str = '#1abc9c'
    purple:      str = '#9b59b6'
    dark_orange: str = '#d35400'
    dark_red:    str = '#c0392b'

    # ── Fonts ─────────────────────────────────────────────────────────────
    font_title:         tuple = field(default=('Arial', 28, 'bold'))
    font_toolbar:       tuple = field(default=('Arial', 16, 'bold'))
    font_toolbar_icon:  tuple = field(default=('Arial', 14))
    font_heading:       tuple = field(default=('Arial', 14, 'bold'))
    font_subhead: tuple = field(default=('Arial', 11, 'bold'))
    font_label:   tuple = field(default=('Arial', 10, 'bold'))
    font_body:    tuple = field(default=('Arial', 11))
    font_input:   tuple = field(default=('Arial', 12))
    font_small:   tuple = field(default=('Arial', 9))
    font_mono:    tuple = field(default=('Courier', 11))
    font_tree:    tuple = field(default=('Arial', 10))
    font_tree_hd: tuple = field(default=('Arial', 11, 'bold'))


THEME = Theme()
