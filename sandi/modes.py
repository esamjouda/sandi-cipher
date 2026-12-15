"""Padding and modes of operation for messages longer than one block."""

from __future__ import annotations

from .cipher import Sandi, BLOCK_SIZE

__all__ = ["pad", "unpad", "encrypt_cbc", "decrypt_cbc",
           "encrypt_ecb", "decrypt_ecb"]


def pad(data: bytes) -> bytes:
    """Apply PKCS#7 padding to a multiple of the block size.

    Always adds between 1 and 16 bytes, each holding the number of bytes
    added. A full block is appended when the input is already aligned, so
    removal is never ambiguous.
    """
    n = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([n]) * n


def unpad(data: bytes) -> bytes:
    """Remove PKCS#7 padding.

    Raises:
        ValueError: if the length is wrong or the padding bytes are malformed.
    """
    if not data or len(data) % BLOCK_SIZE:
        raise ValueError("padded data must be a non-empty multiple of 16 bytes")
    n = data[-1]
    if not 1 <= n <= BLOCK_SIZE or data[-n:] != bytes([n]) * n:
        raise ValueError("invalid padding")
    return data[:-n]


def encrypt_cbc(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    """Encrypt padded plaintext in CBC mode. Returns ciphertext without the IV.

    Each block is XORed with the previous ciphertext block before encryption,
    so identical plaintext blocks do not produce identical ciphertext and the
    output depends on the whole preceding message.
    """
    if len(plaintext) % BLOCK_SIZE:
        raise ValueError("plaintext must be padded to a multiple of 16 bytes")
    if len(iv) != BLOCK_SIZE:
        raise ValueError(f"IV must be {BLOCK_SIZE} bytes")
    cipher = Sandi(key)
    out = bytearray()
    previous = iv
    for i in range(0, len(plaintext), BLOCK_SIZE):
        block = bytes(a ^ b for a, b in zip(plaintext[i:i + BLOCK_SIZE], previous))
        previous = cipher.encrypt_block(block)
        out += previous
    return bytes(out)


def decrypt_cbc(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """Decrypt in CBC mode. Returns plaintext that is still padded."""
    if len(ciphertext) % BLOCK_SIZE:
        raise ValueError("ciphertext must be a multiple of 16 bytes")
    if len(iv) != BLOCK_SIZE:
        raise ValueError(f"IV must be {BLOCK_SIZE} bytes")
    cipher = Sandi(key)
    out = bytearray()
    previous = iv
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[i:i + BLOCK_SIZE]
        out += bytes(a ^ b for a, b in zip(cipher.decrypt_block(block), previous))
        previous = block
    return bytes(out)


def encrypt_ecb(plaintext: bytes, key: bytes) -> bytes:
    """Encrypt each block independently.

    ECB leaks plaintext structure: identical plaintext blocks always produce
    identical ciphertext blocks. Provided so that this weakness can be
    demonstrated experimentally, not as a recommended mode.
    """
    if len(plaintext) % BLOCK_SIZE:
        raise ValueError("plaintext must be padded to a multiple of 16 bytes")
    cipher = Sandi(key)
    return b"".join(cipher.encrypt_block(plaintext[i:i + BLOCK_SIZE])
                    for i in range(0, len(plaintext), BLOCK_SIZE))


def decrypt_ecb(ciphertext: bytes, key: bytes) -> bytes:
    """Decrypt each block independently. See encrypt_ecb for the caveat."""
    if len(ciphertext) % BLOCK_SIZE:
        raise ValueError("ciphertext must be a multiple of 16 bytes")
    cipher = Sandi(key)
    return b"".join(cipher.decrypt_block(ciphertext[i:i + BLOCK_SIZE])
                    for i in range(0, len(ciphertext), BLOCK_SIZE))
