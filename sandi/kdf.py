"""Key derivation from a human-typed passphrase.

A passphrase is neither the right length for a key nor uniformly random.
This module turns one into a key of the required size, and derives the
domain-separated subkeys used by authenticated encryption.
"""

from __future__ import annotations

import os

from .cipher import Sandi, BLOCK_SIZE
from .modes import pad

__all__ = ["derive_key", "derive_subkeys", "random_salt", "measure_rate",
           "calibrate", "estimate_seconds",
           "DEFAULT_ITERATIONS", "RECOMMENDED_ITERATIONS", "MINIMUM_SENSIBLE"]

#: The advice for a work factor is to use as many iterations as the slowest
#: machine that has to run it can tolerate, because the only thing the count
#: buys is cost to an attacker. A hundred thousand takes a few seconds in
#: pure Python, which is an acceptable pause for a person typing a
#: passphrase, and multiplies the cost of a guessing attack by the same
#: factor. Anything below MINIMUM_SENSIBLE adds so little that it is barely
#: worth the delay.
RECOMMENDED_ITERATIONS = 100_000
MINIMUM_SENSIBLE = 10_000
DEFAULT_ITERATIONS = RECOMMENDED_ITERATIONS


def measure_rate(samples: int = 200) -> float:
    """Block encryptions per second on this machine.

    Encryption speed only. This is the figure to quote for how fast messages
    are encrypted; it is *not* the right basis for predicting how long a key
    derivation takes, because an iteration is a block encryption plus a
    feedforward XOR and a 256-bit key derives twice over. Use calibrate()
    and estimate_seconds() for that.
    """
    import time
    cipher = Sandi(bytes(BLOCK_SIZE))
    block = bytes(BLOCK_SIZE)
    start = time.perf_counter()
    for _ in range(samples):
        cipher.encrypt_block(block)
    elapsed = time.perf_counter() - start
    return samples / elapsed if elapsed > 0 else 20_000.0


def calibrate(samples: int = 150, repeats: int = 3) -> tuple[float, float]:
    """Time the real derivation and return (fixed seconds, seconds each).

    Measured on whatever machine is running, every time it is called, so the
    figure describes this computer and not the one the code was written on.

    Timing a bare block encryption and multiplying by the iteration count
    misses the feedforward XOR in each step and the absorb phase before
    them. Running the actual function at two iteration counts and taking the
    slope charges for whatever the function really does, so the estimate
    stays honest if the derivation ever changes.

    Each run is repeated and the quickest reading of each length is kept,
    because timing noise only ever adds time. The two lengths are minimised
    separately rather than the slope between them: a slope is a difference,
    so load landing on the shorter run alone collapses it towards zero, and
    picking the smallest of several slopes then picks exactly that artefact.

    Costs roughly 13 x samples iterations, a few tens of milliseconds.
    """
    import time
    salt = bytes(BLOCK_SIZE)

    def timed(count: int) -> float:
        start = time.perf_counter()
        derive_key("calibration", salt, count)
        return time.perf_counter() - start

    timed(samples // 2)                       # warm the interpreter first
    lows, highs = [], []
    for _ in range(repeats):
        lows.append(timed(samples))
        highs.append(timed(samples * 3))
    low, high = min(lows), min(highs)

    slope = (high - low) / (2 * samples)
    # Dividing the longer run through cannot go negative and overstates only
    # by the small fixed cost it still carries, so it is the safe reading to
    # fall back on when the slope comes out implausibly flat.
    whole = high / (samples * 3)
    per_iteration = slope if slope >= whole / 2 else whole
    fixed = max(low - samples * per_iteration, 0.0)
    return fixed, per_iteration


def estimate_seconds(iterations: int, key_size: int,
                     calibration: tuple[float, float]) -> float:
    """How long deriving a key of this size will take, in seconds.

    A 256-bit key is two independent derivations, one per counter value, so
    it costs twice a 128-bit one. Missing that reported half the true wait.
    """
    fixed, per_iteration = calibration
    passes = max(1, key_size // BLOCK_SIZE)
    return passes * (fixed + iterations * per_iteration)


def random_salt() -> bytes:
    """Return a fresh 16-byte salt from the operating system."""
    return os.urandom(BLOCK_SIZE)


def derive_key(passphrase: str, salt: bytes,
               iterations: int = DEFAULT_ITERATIONS,
               key_size: int = 16) -> bytes:
    """Derive a key of `key_size` bytes from a passphrase.

    The passphrase is absorbed one block at a time using a Davies-Meyer
    construction: the message block is used as the cipher key and the result
    is XORed with the running value. That final XOR is what makes the step
    one-way; without it the whole construction would be a permutation and the
    passphrase could be recovered by running it backwards.

    The stretching loop then multiplies the cost of testing one candidate
    passphrase. Both the salt and the iteration count must be stored with the
    ciphertext, since decryption has to reproduce the same derivation.

    The salt makes two users who choose the same passphrase end up with
    different keys, which defeats precomputed dictionaries.

    This construction raises the cost of guessing but cannot create entropy
    that a weak passphrase does not contain, and it offers no memory-hardness
    against parallel hardware.

    Args:
        passphrase: the text typed by the user.
        salt:       16 bytes, stored in clear alongside the ciphertext.
        iterations: stretching rounds; higher is slower to attack and to use.
        key_size:   16 or 32 bytes.

    Raises:
        ValueError: on a bad salt length, iteration count or key size.
    """
    if len(salt) != BLOCK_SIZE:
        raise ValueError(f"salt must be {BLOCK_SIZE} bytes, got {len(salt)}")
    if iterations < 1:
        raise ValueError("iterations must be at least 1")
    if key_size not in (16, 32):
        raise ValueError("key_size must be 16 or 32 bytes")

    out = bytearray()
    counter = 0
    while len(out) < key_size:
        # The counter separates the derivations, so a 32-byte key is produced
        # by two independent passes rather than by stretching one 16-byte
        # result, which would add cost but no entropy.
        material = pad(passphrase.encode("utf-8") + bytes([counter & 0xFF]))
        h = salt
        for i in range(0, len(material), BLOCK_SIZE):
            block_cipher = Sandi(material[i:i + BLOCK_SIZE])
            h = bytes(a ^ b for a, b in zip(block_cipher.encrypt_block(h), h))
        stretcher = Sandi(salt)
        for _ in range(iterations):
            h = bytes(a ^ b for a, b in zip(stretcher.encrypt_block(h), h))
        out += h
        counter += 1
    return bytes(out[:key_size])


def derive_subkeys(key: bytes) -> tuple[bytes, bytes]:
    """Split one key into separate encryption and authentication subkeys.

    Encrypting two distinct constants under the master key gives two
    unrelated 128-bit values. Using one key for both encryption and
    authentication allows the two constructions to interact, and separating
    them costs one block encryption.

    Returns:
        (encryption_key, authentication_key)
    """
    cipher = Sandi(key)
    return (cipher.encrypt_block(bytes([0x01]) * BLOCK_SIZE),
            cipher.encrypt_block(bytes([0x02]) * BLOCK_SIZE))
