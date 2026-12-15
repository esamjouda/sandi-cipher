"""SANDI — a symmetric block cipher.

    Substitution-Addition Network with Diffusion Interleaving, 128-bit block.

Quick use:

    from sandi import seal, unseal, derive_key, random_salt

    salt = random_salt()
    key  = derive_key("a passphrase", salt)
    blob = seal("hello", key)
    text = unseal(blob, key)

Single blocks:

    from sandi import Sandi

    cipher = Sandi(bytes(16))
    ct = cipher.encrypt_block(b"sixteen bytes!!!")
    pt = cipher.decrypt_block(ct)
"""

from .cipher import (
    Sandi, SBOX, RC, TAPS_STANDARD, TAPS_REJECTED,
    MASK32, BLOCK_SIZE, ROUNDS, rotl32, load_words, store_words,
)
from .modes import (
    pad, unpad, encrypt_cbc, decrypt_cbc, encrypt_ecb, decrypt_ecb,
)
from .kdf import (
    derive_key, derive_subkeys, random_salt, measure_rate,
    calibrate, estimate_seconds, DEFAULT_ITERATIONS, RECOMMENDED_ITERATIONS, MINIMUM_SENSIBLE,
)
from .aead import (
    seal, unseal, cbc_mac, AuthenticationError, TAG_SIZE,
)
from .envelope import (
    pack, unpack, header, Envelope, Mode, MAGIC, HEADER_SIZE,
    HEADER_SIZE_WITH_SALT,
)

__version__ = "1.0"

__all__ = [
    "Sandi", "SBOX", "RC", "TAPS_STANDARD", "TAPS_REJECTED",
    "MASK32", "BLOCK_SIZE", "ROUNDS", "rotl32", "load_words", "store_words",
    "pad", "unpad", "encrypt_cbc", "decrypt_cbc", "encrypt_ecb", "decrypt_ecb",
    "derive_key", "derive_subkeys", "random_salt", "measure_rate",
    "calibrate", "estimate_seconds", "DEFAULT_ITERATIONS", "RECOMMENDED_ITERATIONS", "MINIMUM_SENSIBLE",
    "seal", "unseal", "cbc_mac", "AuthenticationError", "TAG_SIZE",
    "pack", "unpack", "header", "Envelope", "Mode", "MAGIC", "HEADER_SIZE",
    "HEADER_SIZE_WITH_SALT",
]
