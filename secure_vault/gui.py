"""Modern CustomTkinter graphical interface for Secure Vault."""
from __future__ import annotations

import queue
import threading
from pathlib import Path
from tkinter import messagebox

import customtkinter as ctk

from .db import VaultEntry
from .vault import SecureVault, WrongMasterPasswordError

APP_TITLE = "Secure Vault - Password Manager"
DB_PATH = Path(__file__).resolve().parent.parent / "vault.db"
CLIPBOARD_CLEAR_MS = 30_000
STATUS_TIMEOUT_MS = 6_000

# Colors given as (light mode, dark mode) pairs.
BG = ("#eef2f7", "#0b1120")
SIDEBAR = ("#ffffff", "#0f172a")
SURFACE = ("#ffffff", "#111827")
SURFACE_ALT = ("#e8eef6", "#1e293b")
ROW_SELECTED = ("#dbeafe", "#1e3a5f")
BORDER = ("#d8e0ea", "#253247")
TEXT = ("#0f172a", "#f1f5f9")
MUTED = ("#64748b", "#94a3b8")
ACCENT = "#3b82f6"
ACCENT_HOVER = "#2563eb"
DANGER = "#ef4444"
DANGER_SOFT = ("#fee2e2", "#3b1219")
SUCCESS = "#22c55e"
WARNING = "#f59e0b"
AVATAR_COLORS = ["#3b82f6", "#8b5cf6", "#ec4899", "#f97316", "#14b8a6", "#22c55e", "#eab308", "#06b6d4"]
STRENGTH_COLORS = {"Weak": DANGER, "Medium": WARNING, "Strong": SUCCESS}
STATUS_COLORS = {"info": MUTED, "success": SUCCESS, "warning": WARNING, "error": DANGER}
FONT_FAMILY = "Segoe UI"

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


def font(size: int = 13, weight: str = "normal") -> ctk.CTkFont:
    return ctk.CTkFont(family=FONT_FAMILY, size=size, weight=weight)


def entry_style() -> dict:
    return dict(height=40, corner_radius=10, border_width=1, border_color=BORDER,
                fg_color=SURFACE_ALT, text_color=TEXT, font=font(13))


def primary_button(parent, text: str, command, height: int = 42) -> ctk.CTkButton:
    return ctk.CTkButton(parent, text=text, command=command, height=height, corner_radius=10,
                         font=font(14, "bold"), fg_color=ACCENT, hover_color=ACCENT_HOVER)


def secondary_button(parent, text: str, command, **kwargs) -> ctk.CTkButton:
    options = dict(height=38, corner_radius=10, font=font(13), fg_color=SURFACE_ALT,
                   hover_color=BORDER, text_color=TEXT, text_color_disabled=MUTED)
    options.update(kwargs)
    return ctk.CTkButton(parent, text=text, command=command, **options)


def set_text(entry: ctk.CTkEntry, text: str) -> None:
    entry.delete(0, "end")
    if text:
        entry.insert(0, text)
        return
    # CustomTkinter doesn't bring the placeholder back after clearing an unfocused entry.
    try:
        focused = entry.focus_get() is entry._entry
    except (KeyError, AttributeError):
        focused = False
    if not focused and hasattr(entry, "_activate_placeholder"):
        entry._activate_placeholder()


def circle(parent, size: int, color, text: str, text_font, text_color="white", **kwargs):
    """A true circle with centered text (CTkLabel stretches into a pill)."""
    frame = ctk.CTkFrame(parent, width=size, height=size, corner_radius=size // 2, fg_color=color, **kwargs)
    frame.grid_propagate(False)
    frame.pack_propagate(False)
    label = ctk.CTkLabel(frame, text=text, font=text_font, text_color=text_color, fg_color="transparent",
                         width=int(size * 0.6), height=int(size * 0.6), **kwargs)
    label.place(relx=0.5, rely=0.5, anchor="center")
    return frame, label


def shorten(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


# --------------------------------------------------------------------------- login


class LoginFrame(ctk.CTkFrame):
    def __init__(self, master: ctk.CTk, vault: SecureVault, on_unlock):
        super().__init__(master, fg_color=BG, corner_radius=0)
        self.vault = vault
        self.on_unlock = on_unlock
        self.creating = not vault.is_initialized()
        self.pack(fill="both", expand=True)
        self._build()

    def _build(self) -> None:
        card = ctk.CTkFrame(self, fg_color=SURFACE, corner_radius=18, border_width=1, border_color=BORDER)
        card.place(relx=0.5, rely=0.5, anchor="center")
        inner = ctk.CTkFrame(card, fg_color="transparent")
        inner.pack(padx=44, pady=40)

        badge, _ = circle(inner, 80, SURFACE_ALT, "🔐", ctk.CTkFont(size=32), text_color=TEXT)
        badge.pack(pady=(0, 16))

        title = "Create your vault" if self.creating else "Welcome back"
        subtitle = ("Choose a master password to encrypt your vault." if self.creating
                    else "Enter your master password to unlock your vault.")
        ctk.CTkLabel(inner, text=title, font=font(26, "bold"), text_color=TEXT).pack()
        ctk.CTkLabel(inner, text=subtitle, font=font(13), text_color=MUTED).pack(pady=(2, 24))

        self.entries: list[ctk.CTkEntry] = []
        self.password_entry = self._password_field(inner, "Master password")
        self.confirm_entry = self._password_field(inner, "Confirm master password") if self.creating else None

        self.show_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(inner, text="Show password", variable=self.show_var, command=self._toggle_show,
                        font=font(12), text_color=MUTED, checkbox_width=18, checkbox_height=18,
                        corner_radius=5, border_width=2).pack(anchor="w")

        self.error_label = ctk.CTkLabel(inner, text="", font=font(12), text_color=DANGER, height=24)
        self.error_label.pack(pady=(8, 0))

        self.submit_button = primary_button(inner, "Create Vault" if self.creating else "Unlock",
                                            self.submit, height=46)
        self.submit_button.pack(fill="x", pady=(4, 0))

        footer = ("⚠  The master password cannot be recovered if you forget it." if self.creating
                  else "AES-256-GCM  ·  PBKDF2-SHA256  ·  stored only on this computer")
        ctk.CTkLabel(inner, text=footer, font=font(11), text_color=MUTED).pack(pady=(16, 0))

        self.after(150, self.password_entry.focus_set)

    def _password_field(self, parent, placeholder: str) -> ctk.CTkEntry:
        style = entry_style()
        style.update(height=46, font=font(14))
        entry = ctk.CTkEntry(parent, placeholder_text=placeholder, show="•", width=360, **style)
        entry.pack(pady=(0, 12))
        entry.bind("<Return>", lambda _e: self.submit())
        self.entries.append(entry)
        return entry

    def _toggle_show(self) -> None:
        for entry in self.entries:
            entry.configure(show="" if self.show_var.get() else "•")

    def _error(self, message: str) -> None:
        self.error_label.configure(text=message)

    def submit(self) -> None:
        password = self.password_entry.get()
        if len(password) < 8:
            self._error("Master password must be at least 8 characters.")
            return
        if self.creating and self.confirm_entry is not None and password != self.confirm_entry.get():
            self._error("Passwords do not match.")
            return

        self._error("")
        self.submit_button.configure(state="disabled", text="Creating vault…" if self.creating else "Unlocking…")
        self.update_idletasks()
        try:
            if self.creating:
                self.vault.initialize(password)
            else:
                self.vault.unlock(password)
        except WrongMasterPasswordError:
            self._reset_button()
            self._error("Wrong master password. Please try again.")
            self.password_entry.delete(0, "end")
            return
        except Exception as exc:
            self._reset_button()
            self._error(str(exc))
            return
        self.destroy()
        self.on_unlock()

    def _reset_button(self) -> None:
        self.submit_button.configure(state="normal", text="Create Vault" if self.creating else "Unlock")


# --------------------------------------------------------------------------- vault


class VaultFrame(ctk.CTkFrame):
    def __init__(self, master: ctk.CTk, vault: SecureVault, on_lock):
        super().__init__(master, fg_color=BG, corner_radius=0)
        self.vault = vault
        self.on_lock = on_lock
        self.selected_id: int | None = None
        self.rows: dict[int, ctk.CTkFrame] = {}
        self.password_visible = False
        self._status_job: str | None = None
        self.pack(fill="both", expand=True)
        self._build()
        self.clear_form()
        self.refresh_entries()
        self._update_stats()

    # ---------------------------------------------------------------- layout

    def _build(self) -> None:
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self._build_sidebar()
        self._build_list()
        self._build_details()

    def _build_sidebar(self) -> None:
        sidebar = ctk.CTkFrame(self, width=240, corner_radius=0, fg_color=SIDEBAR)
        sidebar.grid(row=0, column=0, sticky="ns")
        sidebar.pack_propagate(False)

        brand = ctk.CTkFrame(sidebar, fg_color="transparent")
        brand.pack(fill="x", padx=20, pady=(26, 28))
        ctk.CTkLabel(brand, text="🔐", font=ctk.CTkFont(size=22), width=44, height=44,
                     corner_radius=12, fg_color=ACCENT).pack(side="left")
        names = ctk.CTkFrame(brand, fg_color="transparent")
        names.pack(side="left", padx=(12, 0))
        ctk.CTkLabel(names, text="Secure Vault", font=font(17, "bold"), text_color=TEXT, height=22).pack(anchor="w")
        ctk.CTkLabel(names, text="Password Manager", font=font(11), text_color=MUTED, height=16).pack(anchor="w")

        primary_button(sidebar, "＋   New Entry", self.new_entry).pack(fill="x", padx=20)

        stats = ctk.CTkFrame(sidebar, fg_color=SURFACE_ALT, corner_radius=14)
        stats.pack(fill="x", padx=20, pady=(22, 0))
        ctk.CTkLabel(stats, text="TOTAL PASSWORDS", font=font(11, "bold"), text_color=MUTED,
                     height=16).pack(anchor="w", padx=16, pady=(16, 0))
        self.total_label = ctk.CTkLabel(stats, text="0", font=font(36, "bold"), text_color=TEXT, height=48)
        self.total_label.pack(anchor="w", padx=16)
        self.health_label = ctk.CTkLabel(stats, text="", font=font(12), text_color=MUTED,
                                         height=18, justify="left", wraplength=180)
        self.health_label.pack(anchor="w", padx=16, pady=(0, 16))

        tips = ctk.CTkFrame(sidebar, fg_color="transparent")
        tips.pack(fill="x", padx=20, pady=(22, 0))
        ctk.CTkLabel(tips, text="TIPS", font=font(11, "bold"), text_color=MUTED, height=16).pack(anchor="w")
        for tip in ("Click an entry to edit it", "Double-click to reveal", "Copies auto-clear in 30s"):
            ctk.CTkLabel(tips, text=f"•  {tip}", font=font(12), text_color=MUTED, justify="left",
                         anchor="w").pack(anchor="w", pady=(4, 0))

        bottom = ctk.CTkFrame(sidebar, fg_color="transparent")
        bottom.pack(side="bottom", fill="x", padx=20, pady=22)
        self.theme_switch = ctk.CTkSwitch(bottom, text="Dark mode", command=self.toggle_theme,
                                          font=font(13), text_color=TEXT, progress_color=ACCENT)
        if ctk.get_appearance_mode() == "Dark":
            self.theme_switch.select()
        self.theme_switch.pack(anchor="w", pady=(0, 14))
        secondary_button(bottom, "🔒   Lock Vault", self.lock).pack(fill="x")

    def _build_list(self) -> None:
        main = ctk.CTkFrame(self, fg_color="transparent")
        main.grid(row=0, column=1, sticky="nsew", padx=26, pady=26)
        main.grid_columnconfigure(0, weight=1)
        main.grid_rowconfigure(2, weight=1)

        header = ctk.CTkFrame(main, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew")
        ctk.CTkLabel(header, text="Your Passwords", font=font(26, "bold"), text_color=TEXT,
                     height=34).pack(anchor="w")
        self.count_label = ctk.CTkLabel(header, text="", font=font(13), text_color=MUTED, height=20)
        self.count_label.pack(anchor="w")

        style = entry_style()
        style.update(height=44, fg_color=SURFACE)
        self.search_entry = ctk.CTkEntry(main, placeholder_text="🔍   Search by site, username or notes…", **style)
        self.search_entry.grid(row=1, column=0, sticky="ew", pady=(18, 14))
        self.search_entry.bind("<KeyRelease>", lambda _e: self.refresh_entries())
        self.search_entry.bind("<Escape>", lambda _e: self.clear_search())

        self.list_frame = ctk.CTkScrollableFrame(main, fg_color=SURFACE, corner_radius=14, border_width=1,
                                                 border_color=BORDER, scrollbar_button_color=SURFACE_ALT,
                                                 scrollbar_button_hover_color=BORDER)
        self.list_frame.grid(row=2, column=0, sticky="nsew")
        self.list_frame.grid_columnconfigure(0, weight=1)

        self.status_label = ctk.CTkLabel(main, text="", font=font(12), text_color=MUTED, anchor="w", height=22)
        self.status_label.grid(row=3, column=0, sticky="ew", pady=(10, 0))

    def _build_details(self) -> None:
        panel = ctk.CTkFrame(self, width=370, corner_radius=0, fg_color=SURFACE)
        panel.grid(row=0, column=2, sticky="ns")
        panel.pack_propagate(False)
        body = ctk.CTkFrame(panel, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=26, pady=26)

        self.form_title = ctk.CTkLabel(body, text="", font=font(21, "bold"), text_color=TEXT, anchor="w", height=30)
        self.form_title.pack(fill="x")
        self.form_subtitle = ctk.CTkLabel(body, text="", font=font(12), text_color=MUTED, anchor="w",
                                          height=18, justify="left")
        self.form_subtitle.pack(fill="x", pady=(0, 6))

        self.site_entry = self._field(body, "SITE / APP", "e.g. github.com")
        self.username_entry = self._field(body, "USERNAME / EMAIL", "e.g. you@example.com")

        self._label(body, "PASSWORD")
        pw_row = ctk.CTkFrame(body, fg_color="transparent")
        pw_row.pack(fill="x")
        pw_row.grid_columnconfigure(0, weight=1)
        self.password_entry = ctk.CTkEntry(pw_row, placeholder_text="Type or generate a password",
                                           show="•", **entry_style())
        self.password_entry.grid(row=0, column=0, sticky="ew")
        self.password_entry.bind("<KeyRelease>", lambda _e: self.update_strength_meter())
        self.show_button = secondary_button(pw_row, "Show", self.toggle_password, width=62, height=40)
        self.show_button.grid(row=0, column=1, padx=(8, 0))

        self.strength = ctk.CTkProgressBar(body, height=6, corner_radius=3, fg_color=SURFACE_ALT,
                                           progress_color=MUTED)
        self.strength.pack(fill="x", pady=(10, 4))
        self.strength_label = ctk.CTkLabel(body, text="", font=font(12), text_color=MUTED, anchor="w", height=18)
        self.strength_label.pack(fill="x")

        secondary_button(body, "⚡  Generate Strong Password", self.generate_password, height=34,
                         font=font(12)).pack(fill="x", pady=(8, 0))

        self.notes_entry = self._field(body, "NOTES", "Optional")

        self.save_button = primary_button(body, "Save Entry", self.save_entry)
        self.save_button.pack(fill="x", pady=(22, 10))

        actions = ctk.CTkFrame(body, fg_color="transparent")
        actions.pack(fill="x")
        actions.grid_columnconfigure((0, 1), weight=1)
        self.reveal_button = secondary_button(actions, "Reveal", self.reveal_password)
        self.reveal_button.grid(row=0, column=0, sticky="ew", padx=(0, 5), pady=(0, 10))
        self.copy_button = secondary_button(actions, "Copy", self.copy_password)
        self.copy_button.grid(row=0, column=1, sticky="ew", padx=(5, 0), pady=(0, 10))
        self.breach_button = secondary_button(actions, "Check for Breaches", self.check_breach)
        self.breach_button.grid(row=1, column=0, columnspan=2, sticky="ew")

        self.delete_button = ctk.CTkButton(body, text="Delete Entry", command=self.delete_entry, height=38,
                                           corner_radius=10, font=font(13), fg_color="transparent",
                                           border_width=1, border_color=DANGER, text_color=DANGER,
                                           text_color_disabled=MUTED, hover_color=DANGER_SOFT)
        self.delete_button.pack(fill="x", pady=(10, 0))

    def _label(self, parent, text: str) -> None:
        ctk.CTkLabel(parent, text=text, font=font(11, "bold"), text_color=MUTED, anchor="w",
                     height=16).pack(fill="x", pady=(14, 5))

    def _field(self, parent, label: str, placeholder: str) -> ctk.CTkEntry:
        self._label(parent, label)
        entry = ctk.CTkEntry(parent, placeholder_text=placeholder, **entry_style())
        entry.pack(fill="x")
        entry.bind("<Return>", lambda _e: self.save_entry())
        return entry

    # ---------------------------------------------------------------- list

    def refresh_entries(self) -> None:
        for child in self.list_frame.winfo_children():
            child.destroy()
        self.rows.clear()

        query = self.search_entry.get().strip()
        entries = self.vault.list_entries(query)
        for index, entry in enumerate(entries):
            self._make_row(entry, index)

        if not entries:
            message = (f"No matches for “{shorten(query, 30)}”." if query
                       else "Your vault is empty.\nClick “＋ New Entry” to save your first password.")
            ctk.CTkLabel(self.list_frame, text=message, font=font(14), text_color=MUTED,
                         justify="center").grid(row=0, column=0, pady=80)

        total = len(self.vault.list_entries()) if query else len(entries)
        if query:
            self.count_label.configure(text=f"{len(entries)} of {total} entries match your search")
        else:
            self.count_label.configure(text=f"{total} saved entr{'y' if total == 1 else 'ies'}")
        self._highlight_selection()

    def _make_row(self, entry: VaultEntry, index: int) -> None:
        row = ctk.CTkFrame(self.list_frame, fg_color="transparent", corner_radius=10, cursor="hand2")
        row.grid(row=index, column=0, sticky="ew", padx=6, pady=3)
        row.grid_columnconfigure(1, weight=1)

        color = AVATAR_COLORS[sum(map(ord, entry.site.lower())) % len(AVATAR_COLORS)]
        avatar, letter = circle(row, 42, color, (entry.site[:1] or "?").upper(), font(17, "bold"), cursor="hand2")
        avatar.grid(row=0, column=0, rowspan=2, padx=12, pady=10)

        site = ctk.CTkLabel(row, text=shorten(entry.site, 40), font=font(14, "bold"), text_color=TEXT,
                            anchor="w", height=20, cursor="hand2")
        site.grid(row=0, column=1, sticky="sw", pady=(12, 0))
        subtitle = entry.username + (f"   ·   {entry.notes}" if entry.notes else "")
        user = ctk.CTkLabel(row, text=shorten(subtitle, 60), font=font(12), text_color=MUTED,
                            anchor="w", height=18, cursor="hand2")
        user.grid(row=1, column=1, sticky="nw", pady=(0, 12))

        secondary_button(row, "Copy", lambda i=entry.id: self.copy_password(i), width=64, height=30,
                         font=font(12)).grid(row=0, column=2, rowspan=2, padx=12)

        for widget in (row, avatar, letter, site, user):
            widget.bind("<Button-1>", lambda _e, i=entry.id: self.select_entry(i))
            widget.bind("<Double-Button-1>", lambda _e, i=entry.id: self.reveal_password(i))
        self.rows[entry.id] = row

    def _highlight_selection(self) -> None:
        for entry_id, row in self.rows.items():
            row.configure(fg_color=ROW_SELECTED if entry_id == self.selected_id else "transparent")

    def clear_search(self) -> None:
        set_text(self.search_entry, "")
        self.refresh_entries()

    def _update_stats(self) -> None:
        entries = self.vault.list_entries()
        self.total_label.configure(text=str(len(entries)))
        if not entries:
            self.health_label.configure(text="Add your first password", text_color=MUTED)
            return
        weak = 0
        seen: dict[str, int] = {}
        for entry in entries:
            try:
                password = self.vault.reveal_password(entry.id)
            except Exception:
                continue
            if SecureVault.password_strength(password)[0] == "Weak":
                weak += 1
            seen[password] = seen.get(password, 0) + 1
        reused = sum(count for count in seen.values() if count > 1)
        if weak or reused:
            self.health_label.configure(text=f"⚠  {weak} weak  ·  {reused} reused", text_color=WARNING)
        else:
            self.health_label.configure(text="✓  All passwords look healthy", text_color=SUCCESS)

    # ---------------------------------------------------------------- form

    def new_entry(self) -> None:
        self.clear_form()
        self.site_entry.focus_set()

    def select_entry(self, entry_id: int) -> None:
        entry = self.vault.get_entry(entry_id)
        if entry is None:
            return
        self.selected_id = entry_id
        self._highlight_selection()
        set_text(self.site_entry, entry.site)
        set_text(self.username_entry, entry.username)
        set_text(self.notes_entry, entry.notes)
        set_text(self.password_entry, "")
        self._set_password_visible(False)
        self.update_strength_meter()
        self.form_title.configure(text="Edit Entry")
        self.form_subtitle.configure(text="Leave the password empty to keep the current one.")
        self.save_button.configure(text="Save Changes")
        self._set_entry_actions(True)

    def clear_form(self) -> None:
        self.selected_id = None
        for entry in (self.site_entry, self.username_entry, self.password_entry, self.notes_entry):
            set_text(entry, "")
        self._set_password_visible(False)
        self.update_strength_meter()
        self.form_title.configure(text="New Entry")
        self.form_subtitle.configure(text="Fill in the details and click Save.")
        self.save_button.configure(text="Save Entry")
        self._set_entry_actions(False)
        self._highlight_selection()

    def _set_entry_actions(self, enabled: bool) -> None:
        state = "normal" if enabled else "disabled"
        for button in (self.reveal_button, self.delete_button):
            button.configure(state=state)
        self.delete_button.configure(border_color=DANGER if enabled else BORDER)

    def _validate_form(self, require_password: bool = True) -> bool:
        if not self.site_entry.get().strip() or not self.username_entry.get().strip():
            self.set_status("Site and username are required.", "error")
            return False
        if require_password and not self.password_entry.get():
            self.set_status("A password is required for a new entry.", "error")
            return False
        return True

    def save_entry(self) -> None:
        if self.selected_id is None:
            self.add_entry()
        else:
            self.update_entry()

    def add_entry(self) -> None:
        if not self._validate_form():
            return
        site = self.site_entry.get().strip()
        new_id = self.vault.add_entry(site, self.username_entry.get(), self.password_entry.get(),
                                      self.notes_entry.get())
        self.refresh_entries()
        self._update_stats()
        self.select_entry(new_id)
        self.set_status(f"“{site}” saved.", "success")

    def update_entry(self) -> None:
        if self.selected_id is None:
            self.set_status("Select an entry first.", "error")
            return
        if not self._validate_form(require_password=False):
            return
        entry_id = self.selected_id
        # Empty password field means "keep the existing password".
        password = self.password_entry.get() or self.vault.reveal_password(entry_id)
        site = self.site_entry.get().strip()
        self.vault.update_entry(entry_id, site, self.username_entry.get(), password, self.notes_entry.get())
        self.refresh_entries()
        self._update_stats()
        self.select_entry(entry_id)
        self.set_status(f"“{site}” updated.", "success")

    def delete_entry(self) -> None:
        if self.selected_id is None:
            self.set_status("Select an entry first.", "error")
            return
        entry = self.vault.get_entry(self.selected_id)
        name = entry.site if entry else "this entry"
        if not messagebox.askyesno("Delete Entry", f"Delete “{name}”?\nThis cannot be undone.", icon="warning"):
            return
        self.vault.delete_entry(self.selected_id)
        self.clear_form()
        self.refresh_entries()
        self._update_stats()
        self.set_status(f"“{name}” deleted.", "info")

    def reveal_password(self, entry_id: int | None = None) -> None:
        if entry_id is not None and entry_id != self.selected_id:
            self.select_entry(entry_id)
        if self.selected_id is None:
            self.set_status("Select an entry first.", "error")
            return
        set_text(self.password_entry, self.vault.reveal_password(self.selected_id))
        self._set_password_visible(True)
        self.update_strength_meter()
        self.set_status("Password revealed.", "info")

    def copy_password(self, entry_id: int | None = None) -> None:
        if entry_id is None:
            entry_id = self.selected_id
        if entry_id is not None:
            password = self.vault.reveal_password(entry_id)
        else:
            password = self.password_entry.get()
        if not password:
            self.set_status("Nothing to copy. Select an entry or type a password.", "error")
            return
        self._copy_to_clipboard(password)
        self.set_status("Password copied. The clipboard clears after 30 seconds.", "success")

    def _copy_to_clipboard(self, text: str) -> None:
        root = self.winfo_toplevel()
        root.clipboard_clear()
        root.clipboard_append(text)

        def clear_if_unchanged() -> None:
            try:
                if root.clipboard_get() == text:
                    root.clipboard_clear()
            except Exception:
                pass

        root.after(CLIPBOARD_CLEAR_MS, clear_if_unchanged)

    def generate_password(self) -> None:
        set_text(self.password_entry, SecureVault.generate_password(20, True))
        self._set_password_visible(True)
        self.update_strength_meter()
        self.set_status("Generated a strong random password.", "success")

    def toggle_password(self) -> None:
        self._set_password_visible(not self.password_visible)

    def _set_password_visible(self, visible: bool) -> None:
        self.password_visible = visible
        self.password_entry.configure(show="" if visible else "•")
        self.show_button.configure(text="Hide" if visible else "Show")

    def update_strength_meter(self) -> None:
        password = self.password_entry.get()
        if not password:
            self.strength.set(0)
            self.strength.configure(progress_color=MUTED)
            hint = "Keeping current password" if self.selected_id is not None else "Strength: —"
            self.strength_label.configure(text=hint, text_color=MUTED)
            return
        level, score, feedback = SecureVault.password_strength(password)
        color = STRENGTH_COLORS[level]
        self.strength.set(max(score, 0.3) / 6)
        self.strength.configure(progress_color=color)
        tip = f"  ·  {feedback[0]}" if level != "Strong" and feedback else ""
        self.strength_label.configure(text=f"{level}{tip}", text_color=color)

    # ---------------------------------------------------------------- breach check

    def check_breach(self) -> None:
        password = self.password_entry.get()
        if not password and self.selected_id is not None:
            password = self.vault.reveal_password(self.selected_id)
        if not password:
            self.set_status("Type a password or select an entry first.", "error")
            return

        self.breach_button.configure(state="disabled", text="Checking…")
        self.set_status("Checking password against known breaches…", "info")
        results: queue.Queue = queue.Queue()

        def worker() -> None:
            # Runs in a background thread so the window doesn't freeze; it must not touch Tkinter.
            try:
                results.put(SecureVault.breach_count(password))
            except Exception as exc:  # network errors, timeouts, etc.
                results.put(exc)

        def poll() -> None:
            # Runs on the Tkinter main thread.
            try:
                result = results.get_nowait()
            except queue.Empty:
                self.after(100, poll)
                return
            self._show_breach_result(result)

        threading.Thread(target=worker, daemon=True).start()
        self.after(100, poll)

    def _show_breach_result(self, result: int | Exception) -> None:
        if not self.winfo_exists():
            return
        self.breach_button.configure(state="normal", text="Check for Breaches")
        if isinstance(result, Exception):
            self.set_status("Breach check failed. Check your internet connection.", "error")
            messagebox.showerror("Breach Check Failed",
                                 f"Could not reach the breach database. Check your internet connection.\n\n{result}")
        elif result > 0:
            self.set_status(f"This password appeared {result:,} times in data breaches.", "error")
            messagebox.showwarning("Password Breached",
                                   f"This password has appeared {result:,} times in known data breaches.\n"
                                   "You should not use it.")
        else:
            self.set_status("Good news: this password was not found in any known breach.", "success")

    # ---------------------------------------------------------------- misc

    def set_status(self, text: str, kind: str = "info") -> None:
        self.status_label.configure(text=text, text_color=STATUS_COLORS.get(kind, MUTED))
        if self._status_job is not None:
            self.after_cancel(self._status_job)
        self._status_job = self.after(STATUS_TIMEOUT_MS, lambda: self.status_label.configure(text=""))

    def toggle_theme(self) -> None:
        ctk.set_appearance_mode("dark" if self.theme_switch.get() else "light")

    def lock(self) -> None:
        if self._status_job is not None:
            self.after_cancel(self._status_job)
        self.vault.lock()
        self.destroy()
        self.on_lock()


# --------------------------------------------------------------------------- app


class SecureVaultApp(ctk.CTk):
    def __init__(self):
        super().__init__(fg_color=BG)
        self.title(APP_TITLE)
        self.geometry("1260x800")
        self.minsize(1100, 720)
        self.vault = SecureVault(DB_PATH)
        self.show_login()
        self.protocol("WM_DELETE_WINDOW", self.on_close)

    def show_login(self) -> None:
        LoginFrame(self, self.vault, self.show_vault)

    def show_vault(self) -> None:
        VaultFrame(self, self.vault, self.show_login)

    def on_close(self) -> None:
        self.vault.close()
        self.destroy()


def run_app() -> None:
    app = SecureVaultApp()
    app.mainloop()
