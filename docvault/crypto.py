"""Thin wrappers around the only two primitives the vault uses.

KDF:  cryptography.hazmat.primitives.kdf.scrypt.Scrypt (RFC 7914), 32-byte output.
AEAD: cryptography.hazmat.primitives.ciphers.aead.AESGCM, 256-bit key,
      fresh 12-byte nonce from os.urandom for every encryption, 16-byte tag.

This module writes no cipher, mode, padding, KDF, MAC, or random generator.
"""
import os
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

NONCE_LEN = 12
TAG_LEN = 16
KEY_LEN = 32
SALT_LEN = 16


def normalize_passphrase(passphrase: str) -> bytes:
    """Return the UTF-8 bytes of the NFKC form, so NFC and NFD input give one key."""
    return unicodedata.normalize("NFKC", passphrase).encode("utf-8")


def derive_kek(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    """Derive the key-encryption key with Scrypt."""
    kdf = Scrypt(salt=salt, length=KEY_LEN, n=n, r=r, p=p)
    return kdf.derive(normalize_passphrase(passphrase))


def new_data_key() -> bytes:
    """Make a random 256-bit AES-GCM data key."""
    return AESGCM.generate_key(bit_length=256)


def seal(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Encrypt with AES-256-GCM. Output is nonce12 + ciphertext + tag16."""
    nonce = os.urandom(NONCE_LEN)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def unseal(key: bytes, blob: bytes, aad: bytes) -> bytes:
    """Decrypt nonce12 + ciphertext + tag16. Raises InvalidTag on any change."""
    if len(blob) < NONCE_LEN + TAG_LEN:
        raise InvalidTag()
    return AESGCM(key).decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], aad)
