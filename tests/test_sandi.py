"""Test suite for SANDI.

Checks the published test vectors, the structural properties of the S-box,
and the correctness of every layer built on the block cipher.

Run from the repository root:

    python -m tests.test_sandi
    python -m unittest discover tests
"""

from __future__ import annotations

import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sandi import (  # noqa: E402
    Sandi, SBOX, BLOCK_SIZE, TAPS_REJECTED, load_words, store_words,
    pad, unpad, encrypt_cbc, decrypt_cbc, encrypt_ecb, decrypt_ecb,
    derive_key, derive_subkeys, seal, unseal, cbc_mac, AuthenticationError,
)

PLAINTEXT = b"SANDI Test Block"
KEY_128 = bytes.fromhex("000102030405060708090A0B0C0D0E0F")
KEY_256 = bytes(range(32))
MESSAGE = "Welcome to UCSI University. Cryptography is fascinating!"
IV = bytes.fromhex("0F1E2D3C4B5A69788796A5B4C3D2E1F0")

VECTOR_1 = "D9015EB5A0AB2B73F707C584835797BC"
VECTOR_2 = "F8D7C4370048D6362362B568940875EA"
VECTOR_3_TAG = "204B054C17C7FFD456DADF6280E4F29D"
SUBKEY_ENC = "E7F9008597ED58CE2B69C285221C7A60"
SUBKEY_MAC = "82DF2A3DE0EE438E0A81D2A1EAE5C08B"


class TestSbox(unittest.TestCase):

    def test_bijective(self):
        self.assertEqual(len(set(SBOX)), 256)

    def test_no_fixed_points(self):
        self.assertTrue(all(SBOX[x] != x for x in range(256)))

    def test_no_anti_fixed_points(self):
        self.assertTrue(all(SBOX[x] != x ^ 0xFF for x in range(256)))

    def test_known_entries(self):
        self.assertEqual(SBOX[0x00], 0x40)
        self.assertEqual(SBOX[0x01], 0xEB)
        self.assertEqual(SBOX[0x53], 0x66)


class TestKeySchedule(unittest.TestCase):

    def test_whitening_words_128(self):
        cipher = Sandi(KEY_128)
        self.assertEqual([f"{w:08X}" for w in cipher.whitening[:4]],
                         ["8C0E1946", "B2CA4075", "8F2CA610", "0319E54B"])
        self.assertEqual([f"{w:08X}" for w in cipher.whitening[4:]],
                         ["A7A8E051", "095FBFF5", "967E893D", "768B0A04"])

    def test_round_keys_128(self):
        cipher = Sandi(KEY_128)
        self.assertEqual([f"{w:08X}" for w in cipher.round_keys[:2]],
                         ["8E23A18C", "A01F792E"])

    def test_subkey_counts(self):
        cipher = Sandi(KEY_128)
        self.assertEqual(len(cipher.whitening), 8)
        self.assertEqual(len(cipher.round_keys), 32)

    def test_no_repeated_subkeys(self):
        """A repeated subkey would reduce the effective complexity."""
        rng = random.Random(2026)
        for _ in range(2000):
            key = bytes(rng.randrange(256) for _ in range(16))
            cipher = Sandi(key)
            subkeys = cipher.whitening[:4] + cipher.round_keys + cipher.whitening[4:]
            self.assertEqual(len(set(subkeys)), 40)

    def test_structured_keys_are_not_weak(self):
        for key in (bytes(16), bytes([0xFF] * 16), bytes.fromhex("01" * 16),
                    bytes.fromhex("FE" * 16), bytes.fromhex("12345678" * 4)):
            cipher = Sandi(key)
            subkeys = cipher.whitening[:4] + cipher.round_keys + cipher.whitening[4:]
            self.assertEqual(len(set(subkeys)), 40, f"weak key: {key.hex()}")

    def test_rejects_bad_key_length(self):
        for length in (0, 8, 15, 17, 24, 33):
            with self.assertRaises(ValueError):
                Sandi(bytes(length))


class TestBlockCipher(unittest.TestCase):

    def test_vector_1_encrypt(self):
        ct = Sandi(KEY_128).encrypt_block(PLAINTEXT)
        self.assertEqual(ct.hex().upper(), VECTOR_1)

    def test_vector_1_decrypt(self):
        cipher = Sandi(KEY_128)
        self.assertEqual(cipher.decrypt_block(bytes.fromhex(VECTOR_1)), PLAINTEXT)

    def test_vector_2_encrypt(self):
        ct = Sandi(KEY_256).encrypt_block(PLAINTEXT)
        self.assertEqual(ct.hex().upper(), VECTOR_2)

    def test_vector_2_decrypt(self):
        cipher = Sandi(KEY_256)
        self.assertEqual(cipher.decrypt_block(bytes.fromhex(VECTOR_2)), PLAINTEXT)

    def test_final_round_carries_no_mixing_layer(self):
        """The last mixing layer is omitted, as AES omits its last MixColumns.

        It is a public bijection sitting after the last nonlinear injection,
        so keeping it changes the ciphertext by a key-independent map and
        adds no security. This checks that exact relationship.
        """
        cipher = Sandi(KEY_128)
        uniform = Sandi(KEY_128, final_mix=True)
        wk = cipher.whitening
        w = load_words(cipher.encrypt_block(PLAINTEXT))
        w = [x ^ wk[4 + i] for i, x in enumerate(w)]
        w = [w[1], w[3], w[0] ^ w[1], w[2] ^ w[3]]        # the omitted layer
        w = [x ^ wk[4 + i] for i, x in enumerate(w)]
        self.assertEqual(store_words(w), uniform.encrypt_block(PLAINTEXT))

    def test_uniform_variant_also_round_trips(self):
        rng = random.Random(21)
        for rounds in range(1, 17):
            block = bytes(rng.randrange(256) for _ in range(16))
            cipher = Sandi(KEY_128, rounds=rounds, final_mix=True)
            self.assertEqual(cipher.decrypt_block(cipher.encrypt_block(block)),
                             block, f"failed at {rounds} rounds")

    def test_round_trip_random_128(self):
        rng = random.Random(1)
        for _ in range(500):
            block = bytes(rng.randrange(256) for _ in range(16))
            cipher = Sandi(bytes(rng.randrange(256) for _ in range(16)))
            self.assertEqual(cipher.decrypt_block(cipher.encrypt_block(block)),
                             block)

    def test_round_trip_random_256(self):
        rng = random.Random(2)
        for _ in range(200):
            block = bytes(rng.randrange(256) for _ in range(16))
            cipher = Sandi(bytes(rng.randrange(256) for _ in range(32)))
            self.assertEqual(cipher.decrypt_block(cipher.encrypt_block(block)),
                             block)

    def test_round_trip_every_round_count(self):
        rng = random.Random(3)
        for rounds in range(1, 17):
            block = bytes(rng.randrange(256) for _ in range(16))
            cipher = Sandi(bytes(16), rounds=rounds)
            self.assertEqual(cipher.decrypt_block(cipher.encrypt_block(block)),
                             block, f"failed at {rounds} rounds")

    def test_rejects_bad_block_length(self):
        cipher = Sandi(KEY_128)
        for length in (0, 8, 15, 17, 32):
            with self.assertRaises(ValueError):
                cipher.encrypt_block(bytes(length))

    def test_distinct_keys_give_distinct_ciphertexts(self):
        a = Sandi(bytes(16)).encrypt_block(PLAINTEXT)
        b = Sandi(bytes([1]) + bytes(15)).encrypt_block(PLAINTEXT)
        self.assertNotEqual(a, b)


class TestLinearLayerTaps(unittest.TestCase):
    """The tap count of the linear layer must be odd."""

    def test_standard_taps_are_odd(self):
        self.assertEqual(len(Sandi(bytes(16)).taps) % 2, 1)

    def test_output_parity_is_not_constant(self):
        """An even tap count would force constant output parity."""
        cipher = Sandi(bytes(16))
        rng = random.Random(7)
        parities = {bin(cipher.round_function(rng.randrange(1 << 32),
                                              rng.randrange(1 << 32))).count("1") & 1
                    for _ in range(20000)}
        self.assertEqual(parities, {0, 1})

    def test_rejected_taps_do_show_the_defect(self):
        """Confirms the rejected set behaves as documented."""
        cipher = Sandi(bytes(16), taps=TAPS_REJECTED)
        rng = random.Random(7)
        parities = {bin(cipher.round_function(rng.randrange(1 << 32),
                                              rng.randrange(1 << 32))).count("1") & 1
                    for _ in range(20000)}
        self.assertEqual(parities, {0})


class TestPadding(unittest.TestCase):

    def test_round_trip(self):
        rng = random.Random(4)
        for n in range(49):
            sample = bytes(rng.randrange(256) for _ in range(n))
            self.assertEqual(unpad(pad(sample)), sample)

    def test_always_adds_a_block_when_aligned(self):
        self.assertEqual(len(pad(bytes(16))), 32)

    def test_rejects_bad_padding(self):
        for bad in (b"", b"\x00" * 15 + b"\x11", b"\x00" * 15 + b"\x00",
                    b"\x00" * 14 + b"\x02\x03", b"\x00" * 8):
            with self.assertRaises(ValueError):
                unpad(bad)


class TestModes(unittest.TestCase):

    def test_cbc_round_trip(self):
        data = pad(b"a message spanning several blocks of the cipher")
        ct = encrypt_cbc(data, KEY_128, IV)
        self.assertEqual(decrypt_cbc(ct, KEY_128, IV), data)

    def test_cbc_hides_repetition(self):
        data = b"ATTACK AT DAWN!!" * 3
        ct = encrypt_cbc(data, KEY_128, IV)
        blocks = {ct[i:i + 16] for i in range(0, len(ct), 16)}
        self.assertEqual(len(blocks), 3)

    def test_ecb_leaks_repetition(self):
        data = b"ATTACK AT DAWN!!" * 3
        ct = encrypt_ecb(data, KEY_128)
        blocks = {ct[i:i + 16] for i in range(0, len(ct), 16)}
        self.assertEqual(len(blocks), 1)

    def test_ecb_round_trip(self):
        data = pad(b"three blocks worth of text for the ECB demonstration")
        self.assertEqual(decrypt_ecb(encrypt_ecb(data, KEY_128), KEY_128), data)

    def test_different_iv_gives_different_ciphertext(self):
        data = pad(b"same plaintext")
        a = encrypt_cbc(data, KEY_128, IV)
        b = encrypt_cbc(data, KEY_128, bytes(16))
        self.assertNotEqual(a, b)


class TestKeyDerivation(unittest.TestCase):

    SALT = bytes.fromhex("A1B2C3D4E5F60718293A4B5C6D7E8F90")

    def test_deterministic(self):
        a = derive_key("open sesame", self.SALT, iterations=200)
        b = derive_key("open sesame", self.SALT, iterations=200)
        self.assertEqual(a, b)

    def test_salt_changes_the_key(self):
        a = derive_key("open sesame", self.SALT, iterations=200)
        b = derive_key("open sesame", bytes(16), iterations=200)
        self.assertNotEqual(a, b)

    def test_passphrase_changes_the_key(self):
        a = derive_key("open sesame", self.SALT, iterations=200)
        b = derive_key("open barley", self.SALT, iterations=200)
        self.assertNotEqual(a, b)

    def test_iterations_change_the_key(self):
        a = derive_key("open sesame", self.SALT, iterations=200)
        b = derive_key("open sesame", self.SALT, iterations=201)
        self.assertNotEqual(a, b)

    def test_key_sizes(self):
        for size in (16, 32):
            key = derive_key("passphrase", self.SALT, 100, key_size=size)
            self.assertEqual(len(key), size)

    def test_256_bit_key_is_not_a_repeated_128(self):
        key = derive_key("passphrase", self.SALT, 100, key_size=32)
        self.assertNotEqual(key[:16], key[16:])

    def test_handles_unicode_passphrase(self):
        key = derive_key("passphrase 密码 🔐", self.SALT, 100)
        self.assertEqual(len(key), 16)

    def test_subkeys_are_distinct(self):
        key_enc, key_mac = derive_subkeys(KEY_128)
        self.assertNotEqual(key_enc, key_mac)
        self.assertEqual(key_enc.hex().upper(), SUBKEY_ENC)
        self.assertEqual(key_mac.hex().upper(), SUBKEY_MAC)

    def test_rejects_bad_parameters(self):
        with self.assertRaises(ValueError):
            derive_key("x", bytes(8))
        with self.assertRaises(ValueError):
            derive_key("x", self.SALT, iterations=0)
        with self.assertRaises(ValueError):
            derive_key("x", self.SALT, key_size=24)


class TestAuthenticatedEncryption(unittest.TestCase):

    def test_vector_3(self):
        blob = seal(MESSAGE, KEY_128, IV)
        self.assertEqual(len(blob), 96)
        self.assertEqual(blob[-16:].hex().upper(), VECTOR_3_TAG)

    def test_round_trip(self):
        self.assertEqual(unseal(seal(MESSAGE, KEY_128, IV), KEY_128), MESSAGE)

    def test_round_trip_many_lengths(self):
        rng = random.Random(5)
        for n in range(80):
            text = "".join(chr(rng.randrange(32, 127)) for _ in range(n))
            self.assertEqual(unseal(seal(text, KEY_128), KEY_128), text)

    def test_round_trip_unicode(self):
        text = "Good morning 早安 🌏"
        self.assertEqual(unseal(seal(text, KEY_128), KEY_128), text)

    def test_round_trip_256_bit_key(self):
        self.assertEqual(unseal(seal(MESSAGE, KEY_256), KEY_256), MESSAGE)

    def test_random_iv_each_time(self):
        a = seal(MESSAGE, KEY_128)
        b = seal(MESSAGE, KEY_128)
        self.assertNotEqual(a, b)

    def test_detects_tampering_anywhere(self):
        blob = seal(MESSAGE, KEY_128, IV)
        for index in range(len(blob)):
            broken = bytearray(blob)
            broken[index] ^= 0x01
            with self.assertRaises(AuthenticationError):
                unseal(bytes(broken), KEY_128)

    def test_rejects_wrong_key(self):
        blob = seal(MESSAGE, KEY_128, IV)
        with self.assertRaises(AuthenticationError):
            unseal(blob, bytes(16))

    def test_rejects_truncation(self):
        blob = seal(MESSAGE, KEY_128, IV)
        for cut in (16, 32, 48, 80):
            with self.assertRaises(AuthenticationError):
                unseal(blob[:cut], KEY_128)

    def test_cbc_mac_length_prefix_matters(self):
        """Different-length inputs must not collide trivially."""
        a = cbc_mac(bytes(16), KEY_128)
        b = cbc_mac(bytes(32), KEY_128)
        self.assertNotEqual(a, b)


class TestDiffusion(unittest.TestCase):
    """Statistical properties expected of a sound block cipher."""

    def _avalanche(self, flip_key: bool, trials: int = 300) -> float:
        rng = random.Random(11)
        total = 0
        for _ in range(trials):
            block = bytes(rng.randrange(256) for _ in range(16))
            key = bytes(rng.randrange(256) for _ in range(16))
            bit = rng.randrange(128)
            flipped = bytearray(key if flip_key else block)
            flipped[bit // 8] ^= 1 << (7 - bit % 8)
            if flip_key:
                a = Sandi(key).encrypt_block(block)
                b = Sandi(bytes(flipped)).encrypt_block(block)
            else:
                cipher = Sandi(key)
                a = cipher.encrypt_block(block)
                b = cipher.encrypt_block(bytes(flipped))
            total += sum(bin(x ^ y).count("1") for x, y in zip(a, b))
        return total / trials

    def test_plaintext_avalanche(self):
        self.assertAlmostEqual(self._avalanche(flip_key=False), 64, delta=2.0)

    def test_key_avalanche(self):
        self.assertAlmostEqual(self._avalanche(flip_key=True), 64, delta=2.0)

    def test_no_parity_relation(self):
        """A fixed linear relation between input and output parities would
        be a probability-1 distinguisher, whatever the avalanche shows."""
        def parity_vector(block):
            return tuple(bin(int.from_bytes(block[i:i + 4], "big")).count("1") & 1
                         for i in range(0, 16, 4))

        def mix(p):
            return (p[1], p[3], p[0] ^ p[1], p[2] ^ p[3])

        rng = random.Random(77)
        key = bytes(rng.randrange(256) for _ in range(16))
        cipher = Sandi(key)
        # One mixing layer per round, less the final one the cipher omits.
        layers = cipher.rounds - 1
        known = bytes(rng.randrange(256) for _ in range(16))
        p = parity_vector(known)
        for _ in range(layers):
            p = mix(p)
        offset = tuple(a ^ b for a, b in
                       zip(p, parity_vector(cipher.encrypt_block(known))))

        hits = 0
        trials = 1000
        for _ in range(trials):
            block = bytes(rng.randrange(256) for _ in range(16))
            p = parity_vector(block)
            for _ in range(layers):
                p = mix(p)
            if tuple(a ^ b for a, b in zip(p, offset)) == \
                    parity_vector(cipher.encrypt_block(block)):
                hits += 1
        # A random permutation scores about 1/16 of the trials.
        self.assertLess(hits / trials, 0.15)


if __name__ == "__main__":
    unittest.main(verbosity=2)
