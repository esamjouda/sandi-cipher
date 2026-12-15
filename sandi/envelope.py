"""A self-describing container for encrypted messages.

A sealed message is only useful if the receiver can reproduce the conditions
under which it was made: the key size, the mode of operation, and, when the
key came from a passphrase, the salt and the iteration count. None of that is
secret and all of it is required, so it travels with the ciphertext.

Storing it also means a reader never has to be asked. Given a message, the
key size and mode can be read off rather than guessed, which removes the
commonest way to fail at decryption.

Layout, all integers big-endian:

    offset  size  field
    ------  ----  ---------------------------------------------
         0     6  magic, b"SANDI1"
         6     1  key size in bytes, 16 or 32
         7     1  flags: bit 0 set when the key came from a passphrase,
                  bits 1-2 hold the mode (0 authenticated, 1 CBC, 2 ECB)

    present only when bit 0 of the flags is set:

         8     4  key derivation iterations
        12    16  salt

    then, at offset 8 or 28:

         -     -  the message body

The derivation fields are omitted rather than zero-filled when the key was
supplied directly, which keeps twenty bytes of nothing out of every message.

The header carries nothing secret, but it is not inert: it tells the reader
which mode to use, how large the key is, and — for a passphrase — the salt
and iteration count to derive it with. An attacker who can rewrite those
fields can change what the reader does. Rewriting the mode to an
unauthenticated one asks the reader to skip its own integrity check;
rewriting the iteration count to 1 asks it to derive the key cheaply.

For that reason the header is passed to seal() as associated data, so the
authentication tag covers it. Any edit to a header then fails verification
along with any edit to the ciphertext. Build it with header() when sealing
and pass the same bytes to unseal(); pack() is header() plus a body.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum

from .cipher import BLOCK_SIZE

__all__ = ["pack", "unpack", "header", "Envelope", "Mode", "MAGIC",
           "HEADER_SIZE", "HEADER_SIZE_WITH_SALT"]

MAGIC = b"SANDI1"
HEADER_SIZE = 8                  # key supplied directly
HEADER_SIZE_WITH_SALT = 28       # key derived from a passphrase

_PASSPHRASE_BIT = 0x01
_MODE_SHIFT = 1
_MODE_MASK = 0x06


class Mode(IntEnum):
    """How the body of a message was produced."""

    AUTHENTICATED = 0
    CBC = 1
    ECB = 2

    @property
    def label(self) -> str:
        return {
            Mode.AUTHENTICATED: "authenticated",
            Mode.CBC: "CBC",
            Mode.ECB: "ECB",
        }[self]

    @property
    def verifies_integrity(self) -> bool:
        return self is Mode.AUTHENTICATED


@dataclass(frozen=True)
class Envelope:
    """The parsed contents of a container.

    `header` is the raw header bytes exactly as they arrived. Keep them:
    they are what unseal() must be given as associated data, and rebuilding
    them from the parsed fields would defeat the purpose by silently
    repairing anything an attacker had changed.
    """

    key_size: int
    mode: Mode
    from_passphrase: bool
    iterations: int
    salt: bytes
    body: bytes
    header: bytes = b""

    def describe(self) -> str:
        """A one-line summary for display."""
        parts = [f"{self.key_size * 8}-bit key", self.mode.label]
        if self.from_passphrase:
            parts.append(f"passphrase, {self.iterations:,} iterations")
        else:
            parts.append("key supplied directly")
        return ", ".join(parts)


def header(key_size: int, *, mode: Mode = Mode.AUTHENTICATED,
           salt: bytes | None = None, iterations: int = 0) -> bytes:
    """Build the container header on its own, without a body.

    Separated from pack() so that the header can be authenticated. The
    fields it carries decide how the reader derives the key and which mode
    it decrypts with, so an attacker who can rewrite them can change the
    outcome. Passing this to seal() as associated data binds it to the tag,
    after which any edit to it fails verification. See seal().

    Args:
        key_size:   16 or 32.
        mode:       how the body was produced.
        salt:       the salt used for key derivation, or None for a key that
                    was supplied directly.
        iterations: the derivation iteration count, or 0 for a direct key.
    """
    if key_size not in (16, 32):
        raise ValueError("key_size must be 16 or 32")
    mode = Mode(mode)
    flags = (int(mode) << _MODE_SHIFT) & _MODE_MASK
    if salt is None:
        return MAGIC + bytes([key_size, flags])
    if len(salt) != BLOCK_SIZE:
        raise ValueError(f"salt must be {BLOCK_SIZE} bytes")
    if iterations < 1:
        raise ValueError("iterations must be at least 1 when a salt is given")
    if iterations >= 1 << 32:
        raise ValueError("iterations does not fit in four bytes")
    return (MAGIC
            + bytes([key_size, flags | _PASSPHRASE_BIT])
            + iterations.to_bytes(4, "big")
            + salt)


def pack(body: bytes, key_size: int, *, mode: Mode = Mode.AUTHENTICATED,
         salt: bytes | None = None, iterations: int = 0) -> bytes:
    """Wrap a message body in a container.

    Args:
        body:       the encrypted message.
        key_size:   16 or 32.
        mode:       how the body was produced.
        salt:       the salt used for key derivation, or None for a key that
                    was supplied directly.
        iterations: the derivation iteration count, or 0 for a direct key.
    """
    return header(key_size, mode=mode, salt=salt, iterations=iterations) + body


def unpack(blob: bytes) -> Envelope:
    """Parse a container.

    Raises:
        ValueError: if the data is too short, does not start with the magic
            bytes, or declares an impossible key size or mode.
    """
    if len(blob) < HEADER_SIZE:
        raise ValueError("this is too short to be a SANDI message")
    if blob[:6] != MAGIC:
        raise ValueError("this is not a SANDI message")
    key_size = blob[6]
    if key_size not in (16, 32):
        raise ValueError(f"the declared key size {key_size} is not 16 or 32")
    flags = blob[7]
    try:
        mode = Mode((flags & _MODE_MASK) >> _MODE_SHIFT)
    except ValueError:
        raise ValueError("the message declares an unknown mode") from None
    if not flags & _PASSPHRASE_BIT:
        return Envelope(key_size=key_size, mode=mode, from_passphrase=False,
                        iterations=0, salt=b"", body=blob[HEADER_SIZE:],
                        header=blob[:HEADER_SIZE])
    if len(blob) < HEADER_SIZE_WITH_SALT:
        raise ValueError("the message claims a derived key but carries no salt")
    return Envelope(
        key_size=key_size,
        mode=mode,
        from_passphrase=True,
        iterations=int.from_bytes(blob[8:12], "big"),
        salt=blob[12:HEADER_SIZE_WITH_SALT],
        body=blob[HEADER_SIZE_WITH_SALT:],
        header=blob[:HEADER_SIZE_WITH_SALT],
    )
