"""Authenticated encryption.

Encryption alone provides confidentiality but not integrity. CBC is
malleable: flipping one bit of a ciphertext block flips the same bit of the
next plaintext block, in a position the attacker chooses. Reporting a
padding error to the user after decryption is worse still, because it lets
an attacker recover plaintext without the key by submitting modified
ciphertexts and watching which ones produce the error.

This module authenticates the ciphertext and checks the tag before any
decryption happens, which closes both problems.
"""

from __future__ import annotations

import os

from .cipher import Sandi, BLOCK_SIZE
from .modes import pad, unpad, encrypt_cbc, decrypt_cbc
from .kdf import derive_subkeys

__all__ = ["seal", "unseal", "cbc_mac", "AuthenticationError", "TAG_SIZE"]

TAG_SIZE = BLOCK_SIZE


class AuthenticationError(Exception):
    """Raised when a message fails its integrity check."""


def cbc_mac(data: bytes, key: bytes) -> bytes:
    """Compute a length-prefixed CBC-MAC over whole blocks.

    The length prefix is what makes this safe for variable-length messages.
    Without it an attacker who knows the tags of two short messages can forge
    the tag of a longer one built from them.
    """
    if len(data) % BLOCK_SIZE:
        raise ValueError("input must be a multiple of 16 bytes")
    cipher = Sandi(key)
    tag = cipher.encrypt_block(len(data).to_bytes(BLOCK_SIZE, "big"))
    for i in range(0, len(data), BLOCK_SIZE):
        tag = cipher.encrypt_block(
            bytes(a ^ b for a, b in zip(tag, data[i:i + BLOCK_SIZE])))
    return tag


def _mac_input(associated_data: bytes, body: bytes) -> bytes:
    """What the tag is computed over.

    With no associated data this is the body alone, which is the
    construction the design document specifies and its test vector fixes.
    Associated data is padded to a whole number of blocks and prefixed, so
    the boundary between it and the body is unambiguous: padding is
    injective, and cbc_mac already prefixes the total length.

    Both seal and unseal call this, so the two cannot disagree about what
    the tag covers.
    """
    if not associated_data:
        return body
    return pad(associated_data) + body


def constant_time_equal(a: bytes, b: bytes) -> bool:
    """Compare two byte strings without revealing where they first differ.

    A comparison that returns as soon as it finds a mismatch leaks, through
    its running time, how many leading bytes were correct. That is enough to
    forge a tag one byte at a time.
    """
    if len(a) != len(b):
        return False
    difference = 0
    for x, y in zip(a, b):
        difference |= x ^ y
    return difference == 0


def seal(message: str, key: bytes, iv: bytes | None = None,
         associated_data: bytes = b"") -> bytes:
    """Encrypt and authenticate a message.

    The message is encrypted first and the tag is computed over the result,
    so a forged message is rejected before the decryption routine ever sees
    attacker-controlled data.

    Args:
        message: text to protect, encoded as UTF-8.
        key:     16 or 32 bytes; the encryption and MAC subkeys are derived
                 from it, so the same key is never used for both roles.
        iv:      16 bytes. Omit it in normal use so a fresh random IV is
                 generated; supply one only to reproduce a known result.
        associated_data: bytes that travel with the message in the clear but
                 must not be alterable. The tag covers them, so any edit
                 fails verification, but they are not encrypted and are not
                 part of the output. The container header goes here: it
                 chooses the mode and the key derivation settings, which is
                 enough influence over the reader to be worth protecting.
                 unseal must be given the same bytes.

    Returns:
        IV || ciphertext || tag
    """
    key_enc, key_mac = derive_subkeys(key)
    if iv is None:
        iv = os.urandom(BLOCK_SIZE)
    elif len(iv) != BLOCK_SIZE:
        raise ValueError(f"IV must be {BLOCK_SIZE} bytes, got {len(iv)}")
    body = iv + encrypt_cbc(pad(message.encode("utf-8")), key_enc, iv)
    return body + cbc_mac(_mac_input(associated_data, body), key_mac)


def unseal(blob: bytes, key: bytes, associated_data: bytes = b"") -> str:
    """Verify a message and then decrypt it.

    Args:
        blob: output of seal().
        key:  the same key used to seal.
        associated_data: the same bytes given to seal. Supplying different
            ones fails verification, which is the point: it is how a
            rewritten header is caught.

    Returns:
        The original message.

    Raises:
        AuthenticationError: if the message is malformed or has been altered
            anywhere in the IV, the ciphertext, the tag or the associated
            data. The reason is not distinguished, so a caller cannot use
            the error to learn anything about the ciphertext.
    """
    key_enc, key_mac = derive_subkeys(key)
    if len(blob) < 3 * BLOCK_SIZE or len(blob) % BLOCK_SIZE:
        raise AuthenticationError("authentication failed")
    body, tag = blob[:-TAG_SIZE], blob[-TAG_SIZE:]
    if not constant_time_equal(
            cbc_mac(_mac_input(associated_data, body), key_mac), tag):
        raise AuthenticationError("authentication failed")
    iv, ciphertext = body[:BLOCK_SIZE], body[BLOCK_SIZE:]
    try:
        plaintext = unpad(decrypt_cbc(ciphertext, key_enc, iv))
        return plaintext.decode("utf-8")
    except (ValueError, UnicodeDecodeError) as exc:
        # Unreachable for messages produced by seal(); a valid tag guarantees
        # the ciphertext is genuine. Mapped to the same error regardless.
        raise AuthenticationError("authentication failed") from exc
