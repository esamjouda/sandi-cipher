"""Core block cipher: S-box, round function, key schedule, block operations.

SANDI is a symmetric block cipher with a 128-bit block and a 128- or
256-bit key. Its outer structure is a four-branch generalised Feistel network
closed by an invertible linear mixing layer; its round function is an
SPN-style sequence of modular key addition, byte substitution, rotation-XOR
diffusion and a data-dependent rotation.
"""

from __future__ import annotations

__all__ = [
    "Sandi", "SBOX", "RC", "TAPS_STANDARD", "TAPS_REJECTED",
    "MASK32", "BLOCK_SIZE", "ROUNDS", "rotl32", "load_words", "store_words",
]

MASK32 = 0xFFFFFFFF
BLOCK_SIZE = 16                  # bytes
ROUNDS = 16                      # default round count
DELTA = 0x9E3779B9               # floor(2^32 / phi)
SCHEDULE_ITERATIONS = 48         # 8 warm-up + 40 emissions
WARMUP_ITERATIONS = 8

#: Round constants RC[j] = ((j + 1) * DELTA) mod 2^32.
#: Distinct per iteration, which removes self-similarity between key-schedule
#: steps and prevents an identical register state from producing an identical
#: output at two different iterations.
RC = tuple(((j + 1) * DELTA) & MASK32 for j in range(SCHEDULE_ITERATIONS))

#: Rotation amounts of the linear diffusion layer.
#:
#: The cardinality of this set MUST be odd. The taps define the circulant
#: polynomial g(x) = 1 + x^5 + x^9 + x^17 + x^25 over GF(2) modulo x^32 - 1.
#: Because x^32 - 1 factors as (x + 1)^32 over GF(2), the layer is invertible
#: if and only if (x + 1) does not divide g(x), which holds if and only if
#: g(1) != 0, which holds if and only if the number of taps is odd.
#:
#: The taps 9, 17 and 25 are each congruent to 1 modulo 8, so each carries
#: every input byte into a different output byte; tap 5 mixes within a byte.
#: Every output bit is therefore an XOR of five input bits drawn from all
#: four bytes of the input word.
TAPS_STANDARD = (0, 5, 9, 17, 25)

#: An even-cardinality tap set, retained only so that the analysis code can
#: measure the consequences of violating the rule above.
#:
#: Rotation preserves Hamming weight, so XORing an even number of rotations
#: of one word always yields even parity. With this set the round function
#: has constant output parity for every input, which makes the four state
#: word parities evolve under a fixed key-independent linear map and yields a
#: probability-1 relation between plaintext and ciphertext parities that
#: survives every round.
#:
#: NOT SUITABLE FOR USE. Passing this to Sandi produces a broken cipher.
TAPS_REJECTED = (0, 5, 17, 26)


# ---------------------------------------------------------------------------
# S-box
# ---------------------------------------------------------------------------

FIELD_POLY = 0x11D               # x^8 + x^4 + x^3 + x^2 + 1
AFFINE_TAPS = (0, 1, 3, 5, 7)    # odd cardinality, so the affine map is a bijection
AFFINE_CONST = 0x40


def gf_multiply(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8) modulo FIELD_POLY."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        b >>= 1
        a <<= 1
        if a & 0x100:
            a ^= FIELD_POLY
    return result


def _build_sbox() -> tuple[int, ...]:
    """Return S(x) = Affine(Inverse(x)) for all 256 byte values.

    Multiplicative inverses are found by trial multiplication and stored in
    pairs, so the table is built in one pass. Computed once at import.
    """
    inverse = [0] * 256
    for x in range(1, 256):
        if inverse[x] == 0:
            for y in range(1, 256):
                if gf_multiply(x, y) == 1:
                    inverse[x] = y
                    inverse[y] = x
                    break

    def affine(b: int) -> int:
        out = AFFINE_CONST
        for t in AFFINE_TAPS:
            out ^= ((b << t) | (b >> (8 - t))) & 0xFF
        return out

    return tuple(affine(inverse[x]) for x in range(256))


SBOX = _build_sbox()


# ---------------------------------------------------------------------------
# Word helpers
# ---------------------------------------------------------------------------

def rotl32(x: int, n: int) -> int:
    """Rotate a 32-bit word left by n bit positions."""
    n &= 31
    if n == 0:
        return x & MASK32
    return ((x << n) | (x >> (32 - n))) & MASK32


def load_words(data: bytes) -> list[int]:
    """Convert big-endian bytes into a list of 32-bit words."""
    return [int.from_bytes(data[i:i + 4], "big") for i in range(0, len(data), 4)]


def store_words(words) -> bytes:
    """Convert 32-bit words into big-endian bytes."""
    return b"".join(w.to_bytes(4, "big") for w in words)


# ---------------------------------------------------------------------------
# Cipher
# ---------------------------------------------------------------------------

class Sandi:
    """A cipher instance bound to one key.

    The key schedule runs once in the constructor, so encrypting many blocks
    under the same key costs one schedule rather than one per block.

    Args:
        key:    16 bytes for a 128-bit key, or 32 bytes for a 256-bit key.
        rounds: round count, 1 to 16. Reduced-round instances exist so that
                diffusion can be measured against the round number.
        taps:   linear-layer rotation amounts. Leave at the default; see
                TAPS_REJECTED for why this is a parameter at all.
        final_mix: whether to apply the mixing layer after the last round.
                The cipher omits it, so leave this alone; see the note below.

    Attributes:
        whitening:  the eight whitening words, WK[0..7].
        round_keys: the thirty-two round words, RK[0..31].

    The mixing layer after the final round is omitted. It is a public
    bijection applied after the last nonlinear injection and immediately
    before whitening, so an attacker can undo it without the key and it
    contributes nothing; the ciphertext it would produce differs from the
    one produced without it by a fixed key-independent map. AES omits its
    final MixColumns for exactly this reason. Setting final_mix=True
    restores it, and exists only so that the diffusion experiments can
    measure a uniform round structure at reduced round counts.
    """

    def __init__(self, key: bytes, rounds: int = ROUNDS,
                 taps: tuple[int, ...] = TAPS_STANDARD,
                 *, final_mix: bool = False) -> None:
        if len(key) not in (16, 32):
            raise ValueError(f"key must be 16 or 32 bytes, got {len(key)}")
        if not 1 <= rounds <= ROUNDS:
            raise ValueError(f"rounds must be 1 to {ROUNDS}, got {rounds}")
        self.key_size = len(key) * 8
        self.rounds = rounds
        self.taps = tuple(taps)
        self.final_mix = final_mix
        self.whitening, self.round_keys = self._expand_key(key)

    def __repr__(self) -> str:
        return (f"Sandi(key_size={self.key_size}, rounds={self.rounds}, "
                f"taps={self.taps}, final_mix={self.final_mix})")

    # -- round function -----------------------------------------------------

    def round_function(self, x: int, k: int) -> int:
        """Map a data word and a subkey to a 32-bit output.

        Four stages: modular key addition, byte substitution, rotation-XOR
        diffusion, and a rotation whose distance is taken from the top five
        bits of the key-mixed word.

        The function is never inverted anywhere in the cipher, so it is not
        required to be a permutation.
        """
        u = (x + k) & MASK32
        v = ((SBOX[(u >> 24) & 0xFF] << 24)
             | (SBOX[(u >> 16) & 0xFF] << 16)
             | (SBOX[(u >> 8) & 0xFF] << 8)
             | SBOX[u & 0xFF])
        w = 0
        for t in self.taps:
            w ^= rotl32(v, t)
        return rotl32(w, u >> 27)

    # -- key schedule -------------------------------------------------------

    def _expand_key(self, key: bytes) -> tuple[list[int], list[int]]:
        """Expand the key into eight whitening words and thirty-two round words.

        A shift register with nonlinear feedback, seeded from the key words.
        Each iteration drives two register words through the round function
        under a distinct constant. The first eight iterations emit nothing,
        which guarantees every emitted word depends on the whole key.

        The 128- and 256-bit variants differ only in register width: the
        feedback rule, the constants and the iteration count are identical.
        """
        state = load_words(key)
        last = len(state) - 1
        emitted: list[int] = []
        for j in range(SCHEDULE_ITERATIONS):
            t = self.round_function((state[0] + state[last]) & MASK32, RC[j])
            if j >= WARMUP_ITERATIONS:
                emitted.append(t ^ state[1])
            state = state[1:] + [rotl32(state[0], 9) ^ t]
        return emitted[0:4] + emitted[36:40], emitted[4:36]

    # -- block operations ---------------------------------------------------

    def encrypt_block(self, block: bytes) -> bytes:
        """Encrypt exactly one 16-byte block."""
        if len(block) != BLOCK_SIZE:
            raise ValueError(f"block must be {BLOCK_SIZE} bytes, got {len(block)}")
        wk, rk = self.whitening, self.round_keys
        last = self.rounds - 1
        w0, w1, w2, w3 = load_words(block)
        w0 ^= wk[0]; w1 ^= wk[1]; w2 ^= wk[2]; w3 ^= wk[3]
        for r in range(self.rounds):
            w1 ^= self.round_function(w0, rk[2 * r])
            w3 ^= self.round_function(w2, rk[2 * r + 1])
            if r != last or self.final_mix:
                w0, w1, w2, w3 = w1, w3, w0 ^ w1, w2 ^ w3
        w0 ^= wk[4]; w1 ^= wk[5]; w2 ^= wk[6]; w3 ^= wk[7]
        return store_words((w0, w1, w2, w3))

    def decrypt_block(self, block: bytes) -> bytes:
        """Decrypt exactly one 16-byte block.

        The mixing layer is undone first, which restores the two words that
        were fed to the round function during encryption. Recomputing the
        same outputs and XORing them in a second time cancels them. The last
        round carries no mixing layer, so undoing it is the injection alone.
        """
        if len(block) != BLOCK_SIZE:
            raise ValueError(f"block must be {BLOCK_SIZE} bytes, got {len(block)}")
        wk, rk = self.whitening, self.round_keys
        last = self.rounds - 1
        w0, w1, w2, w3 = load_words(block)
        w0 ^= wk[4]; w1 ^= wk[5]; w2 ^= wk[6]; w3 ^= wk[7]
        for r in range(last, -1, -1):
            if r != last or self.final_mix:
                w0, w1, w2, w3 = w2 ^ w0, w0, w3 ^ w1, w1
            w1 ^= self.round_function(w0, rk[2 * r])
            w3 ^= self.round_function(w2, rk[2 * r + 1])
        w0 ^= wk[0]; w1 ^= wk[1]; w2 ^= wk[2]; w3 ^= wk[3]
        return store_words((w0, w1, w2, w3))
