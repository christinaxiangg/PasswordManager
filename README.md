# Secure Password Manager

A local, encrypted password manager built with Tkinter and the `cryptography`
library.

## Running

```bash
pip install -r requirements.txt
python password_manager.py
```

`password_manager.py` is a thin, backwards-compatible entry point. The
implementation lives in the `pmapp` package.

## Features

- Encrypted local vault with master-password authentication and password change
- Add, edit, view, delete and search credentials; sort by clicking any column
  heading (click again to reverse the order)
- Secure password generator with configurable length and character sets
- Auto-fill for supported sites, and copy/show controls for credentials
- Clipboard auto-clear 30 seconds after a copy, only if the clipboard still
  holds the copied value (set `ClipboardService(clear_delay_ms=0)` to disable)
- Encrypted or plaintext export/import, inactivity lock and tracked-dialog
  clean-up on logout

## Project structure

| Module | Responsibility |
| --- | --- |
| `password_manager.py` | Compatibility facade + `python password_manager.py` entry point |
| `pmapp/theme.py` | All colours and fonts (`Theme`, `THEME`) |
| `pmapp/models.py` | `PasswordEntry`, category list, timestamp formatting |
| `pmapp/dependencies.py` | Optional third-party imports and availability flags |
| `pmapp/crypto.py` | Key derivation, encryption, hashing, encrypted export |
| `pmapp/generator.py` | Secure random password generation |
| `pmapp/vault.py` | Vault file I/O, authentication and CRUD |
| `pmapp/session.py` | Inactivity timer, dialog tracking, logout clean-up |
| `pmapp/ui_common.py` | Shared Tk helpers and the clipboard service |
| `pmapp/views.py` | Login screen and main screen (presentation only) |
| `pmapp/dialogs.py` | Modal dialogs (presentation + input validation) |
| `pmapp/app.py` | Controller that wires the components together |
| `login_helper.py` | Site-specific auto-fill flows and executor/registry |

### Dependency direction

```
app.py  ──> views.py / dialogs.py ──> ui_common.py ──> theme.py
   │             │
   │             └──> models.py
   └──> session.py
   └──> vault.py ──> crypto.py ──> dependencies.py
```

Views and dialogs never touch the filesystem. They receive callbacks from the
controller, which is the only component that coordinates UI actions with the
vault. This keeps screens easy to restyle and the model easy to test.

### Adding a theme

Subclass `Theme`, override the colour/font fields and pass the instance to
`PasswordManager(theme=MyTheme())`. No view or dialog needs to change.

## Tests

```bash
python -m unittest test_components -v   # component unit tests
python test_export_import.py            # export/import security checks
python test_inactivity_timeout.py       # timeout logic (simulated)
python test_session_timeout.py          # logout/dialog logic (simulated)
```

## Vault files

Stored in `~/.password_manager/`:

- `vault.enc` — encrypted credential database
- `vault.salt` — key-derivation salt
- `vault.hash` — PBKDF2 master-password verifier (legacy SHA-256 hashes are
  upgraded automatically on next login)
