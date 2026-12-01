"""High-level vault service."""
from __future__ import annotations

import base64
import secrets
import string
import urllib.request
from pathlib import Path

from .crypto_utils import (
    DEFAULT_ITERATIONS,
    SALT_SIZE,
    EncryptedValue,
    create_master_verifier,
    decrypt_text,
    derive_key,
    encrypt_text,
    random_bytes,
    sha1_hex,
    verify_master_key,
)
from .db import VaultDatabase, VaultEntry


class VaultNotInitializedError(Exception):
    pass


class WrongMasterPasswordError(Exception):
    pass


class SecureVault:
    def __init__(self, db_path: str | Path):
        self.db = VaultDatabase(db_path)
        self.key: bytes | None = None

    def close(self) -> None:
        self.db.close()

    def is_initialized(self) -> bool:
        return self.db.is_initialized()

    def initialize(self, master_password: str) -> None:
        if self.db.is_initialized():
            raise ValueError("Vault is already initialized.")
        salt = random_bytes(SALT_SIZE)
        key = derive_key(master_password, salt, DEFAULT_ITERATIONS)
        verifier = create_master_verifier(key)
        self.db.set_metadata("salt", base64.b64encode(salt).decode("ascii"))
        self.db.set_metadata("iterations", str(DEFAULT_ITERATIONS))
        self.db.set_metadata("verifier", verifier)
        self.key = key

    def unlock(self, master_password: str) -> None:
        if not self.db.is_initialized():
            raise VaultNotInitializedError("Vault is not initialized.")
        salt_b64 = self.db.get_metadata("salt")
        verifier = self.db.get_metadata("verifier")
        iterations = int(self.db.get_metadata("iterations") or DEFAULT_ITERATIONS)
        if salt_b64 is None or verifier is None:
            raise VaultNotInitializedError("Vault metadata is missing.")
        salt = base64.b64decode(salt_b64.encode("ascii"))
        key = derive_key(master_password, salt, iterations)
        if not verify_master_key(key, verifier):
            raise WrongMasterPasswordError("Wrong master password.")
        self.key = key

    def lock(self) -> None:
        """Forget the encryption key; the master password is needed again."""
        self.key = None

    def get_entry(self, entry_id: int) -> VaultEntry | None:
        self._require_key()
        return self.db.get_entry(entry_id)

    def _require_key(self) -> bytes:
        if self.key is None:
            raise WrongMasterPasswordError("Vault is locked.")
        return self.key

    def add_entry(self, site: str, username: str, password: str, notes: str = "") -> int:
        key = self._require_key()
        encrypted = encrypt_text(password, key)
        return self.db.add_entry(site.strip(), username.strip(), encrypted.nonce, encrypted.ciphertext, notes.strip())

    def update_entry(self, entry_id: int, site: str, username: str, password: str, notes: str = "") -> None:
        key = self._require_key()
        encrypted = encrypt_text(password, key)
        self.db.update_entry(entry_id, site.strip(), username.strip(), encrypted.nonce, encrypted.ciphertext, notes.strip())

    def delete_entry(self, entry_id: int) -> None:
        self.db.delete_entry(entry_id)

    def list_entries(self, search: str = "") -> list[VaultEntry]:
        self._require_key()
        return self.db.list_entries(search.strip())

    def reveal_password(self, entry_id: int) -> str:
        key = self._require_key()
        entry = self.db.get_entry(entry_id)
        if entry is None:
            raise ValueError("Entry not found.")
        return decrypt_text(EncryptedValue(entry.nonce, entry.encrypted_password), key)

    @staticmethod
    def generate_password(length: int = 16, use_symbols: bool = True) -> str:
        if length < 8:
            length = 8
        alphabet = string.ascii_letters + string.digits
        if use_symbols:
            alphabet += "!@#$%^&*()-_=+[]{};:,.?/"
        return "".join(secrets.choice(alphabet) for _ in range(length))

    @staticmethod
    def password_strength(password: str) -> tuple[str, int, list[str]]:
        score = 0
        feedback: list[str] = []
        if len(password) >= 12:
            score += 2
        elif len(password) >= 8:
            score += 1
        else:
            feedback.append("Use at least 8 characters; 12+ is better.")
        if any(c.islower() for c in password):
            score += 1
        else:
            feedback.append("Add lowercase letters.")
        if any(c.isupper() for c in password):
            score += 1
        else:
            feedback.append("Add uppercase letters.")
        if any(c.isdigit() for c in password):
            score += 1
        else:
            feedback.append("Add numbers.")
        if any(c in string.punctuation for c in password):
            score += 1
        else:
            feedback.append("Add symbols.")
        common = {"password", "123456", "qwerty", "admin", "password123", "111111"}
        if password.lower() in common:
            score = 0
            feedback.append("This is a very common password.")
        if score >= 5:
            return "Strong", score, feedback or ["Good password structure."]
        if score >= 3:
            return "Medium", score, feedback
        return "Weak", score, feedback

    @staticmethod
    def breach_prefix(password: str) -> tuple[str, str]:
        digest = sha1_hex(password)
        return digest[:5], digest[5:]

    @staticmethod
    def breach_count(password: str, timeout: float = 10.0) -> int:
        """Return how many times the password appears in known data breaches.

        Uses the Have I Been Pwned k-anonymity API: only the first 5 characters
        of the password's SHA-1 hash are sent, never the password itself.
        """
        prefix, suffix = SecureVault.breach_prefix(password)
        request = urllib.request.Request(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={"User-Agent": "SecureVault-Password-Manager", "Add-Padding": "true"},
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8")
        for line in body.splitlines():
            hash_suffix, _, count = line.partition(":")
            if hash_suffix.strip().upper() == suffix:
                return int(count.strip())
        return 0
