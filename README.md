# Secure Vault GUI - Password Manager

A Python password manager project with a graphical interface.

![Secure Vault main window (dark theme)](docs/screenshot-dark.png)

<table>
  <tr>
    <td><img src="docs/screenshot-login.png" alt="Unlock screen"></td>
    <td><img src="docs/screenshot-light.png" alt="Light theme with password generator"></td>
  </tr>
  <tr>
    <td align="center">Unlock screen</td>
    <td align="center">Light theme and password generator</td>
  </tr>
</table>

*Screenshots use demo data only.*

## Features
- Modern interface built with CustomTkinter, with dark and light themes
- Master password setup and login, plus a Lock Vault button
- AES-256-GCM encryption for stored passwords
- PBKDF2-HMAC-SHA256 key derivation
- SQLite encrypted local database
- Add, view, search, copy, update, and delete vault entries
- Vault health summary (counts weak and reused passwords)
- Password generator with a live strength meter
- Copied passwords are cleared from the clipboard after 30 seconds
- Breach check using the Have I Been Pwned k-anonymity API (only the first 5 characters of the password's SHA-1 hash are sent; requires internet)

## How to Run in VS Code

1. Open this folder in VS Code.
2. Open Terminal in VS Code.
3. Create virtual environment:

```bash
python -m venv .venv
```

4. Activate it:

Windows PowerShell:
```bash
.venv\Scripts\Activate.ps1
```

If PowerShell blocks it, use:
```bash
.venv\Scripts\activate.bat
```

5. Install requirements:

```bash
pip install -r requirements.txt
```

6. Run the GUI:

```bash
python main.py
```

## Project Structure

```text
secure_vault_gui_project/
├── main.py
├── requirements.txt
├── README.md
├── LICENSE
├── docs/                  # README screenshots
└── secure_vault/
    ├── __init__.py
    ├── crypto_utils.py
    ├── db.py
    ├── vault.py
    └── gui.py
```

## Notes
- The database file `vault.db` is created automatically after running the app.
- Do not forget your master password. It cannot be recovered.
- This is for academic demonstration and local use.

## License

This project is licensed under the [MIT License](LICENSE).
