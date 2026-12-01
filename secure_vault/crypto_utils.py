"""Cryptographic helper functions for Secure Vault."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

AES_GCM_NONCE_SIZE = 12
SALT_SIZE = 16
KEY_SIZE = 32
DEFAULT_ITERATIONS = 390_000


@dataclass(frozen=True)
class EncryptedValue:
    nonce: bytes
    ciphertext: bytes


def random_bytes(size: int) -> bytes:
    return secrets.token_bytes(size)


def derive_key(password: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> bytes:
    if not password:
        raise ValueError("Password must not be empty.")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def create_master_verifier(key: bytes) -> str:
    verifier = hmac.new(key, b"secure-vault-master-check", hashlib.sha256).digest()
    return base64.b64encode(verifier).decode("ascii")


def verify_master_key(key: bytes, verifier_b64: str) -> bool:
    expected = base64.b64decode(verifier_b64.encode("ascii"))
    actual = hmac.new(key, b"secure-vault-master-check", hashlib.sha256).digest()
    return hmac.compare_digest(expected, actual)


def encrypt_text(plaintext: str, key: bytes) -> EncryptedValue:
    nonce = random_bytes(AES_GCM_NONCE_SIZE)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    return EncryptedValue(nonce=nonce, ciphertext=ciphertext)


def decrypt_text(value: EncryptedValue, key: bytes) -> str:
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(value.nonce, value.ciphertext, None)
    return plaintext.decode("utf-8")


def sha1_hex(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8")).hexdigest().upper()
