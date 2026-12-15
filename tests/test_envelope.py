"""Tests for the message container format."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sandi import (  # noqa: E402
    pack, unpack, header, Mode, MAGIC, HEADER_SIZE, HEADER_SIZE_WITH_SALT,
    seal, unseal, derive_key, AuthenticationError,
)

BODY = bytes(range(48))
SALT = bytes.fromhex("A1B2C3D4E5F60718293A4B5C6D7E8F90")


class TestRawKeyContainer(unittest.TestCase):

    def test_round_trip(self):
        blob = pack(BODY, 16)
        envelope = unpack(blob)
        self.assertEqual(envelope.key_size, 16)
        self.assertFalse(envelope.from_passphrase)
        self.assertEqual(envelope.iterations, 0)
        self.assertEqual(envelope.salt, b"")
        self.assertEqual(envelope.body, BODY)

    def test_header_is_short(self):
        self.assertEqual(len(pack(BODY, 16)) - len(BODY), HEADER_SIZE)

    def test_both_key_sizes(self):
        for size in (16, 32):
            self.assertEqual(unpack(pack(BODY, size)).key_size, size)


class TestPassphraseContainer(unittest.TestCase):

    def test_round_trip(self):
        blob = pack(BODY, 32, salt=SALT, iterations=1234)
        envelope = unpack(blob)
        self.assertEqual(envelope.key_size, 32)
        self.assertTrue(envelope.from_passphrase)
        self.assertEqual(envelope.iterations, 1234)
        self.assertEqual(envelope.salt, SALT)
        self.assertEqual(envelope.body, BODY)

    def test_header_length(self):
        blob = pack(BODY, 16, salt=SALT, iterations=1)
        self.assertEqual(len(blob) - len(BODY), HEADER_SIZE_WITH_SALT)

    def test_large_iteration_count(self):
        blob = pack(BODY, 16, salt=SALT, iterations=4_294_967_295)
        self.assertEqual(unpack(blob).iterations, 4_294_967_295)


class TestMode(unittest.TestCase):
    """The mode travels with the message so a reader need not be told it."""

    def test_every_mode_survives_a_round_trip(self):
        for mode in Mode:
            for salt, iterations in ((None, 0), (SALT, 500)):
                blob = pack(BODY, 16, mode=mode, salt=salt,
                            iterations=iterations)
                self.assertEqual(unpack(blob).mode, mode)

    def test_default_is_authenticated(self):
        self.assertEqual(unpack(pack(BODY, 16)).mode, Mode.AUTHENTICATED)

    def test_mode_and_passphrase_flag_are_independent(self):
        for mode in Mode:
            direct = unpack(pack(BODY, 16, mode=mode))
            derived = unpack(pack(BODY, 16, mode=mode, salt=SALT, iterations=7))
            self.assertEqual(direct.mode, mode)
            self.assertEqual(derived.mode, mode)
            self.assertFalse(direct.from_passphrase)
            self.assertTrue(derived.from_passphrase)

    def test_only_authenticated_claims_integrity(self):
        self.assertTrue(Mode.AUTHENTICATED.verifies_integrity)
        self.assertFalse(Mode.CBC.verifies_integrity)
        self.assertFalse(Mode.ECB.verifies_integrity)

    def test_description_mentions_the_essentials(self):
        text = unpack(pack(BODY, 32, mode=Mode.CBC, salt=SALT,
                           iterations=1000)).describe()
        self.assertIn("256-bit", text)
        self.assertIn("CBC", text)
        self.assertIn("1,000", text)

    def test_rejects_an_unknown_mode(self):
        blob = bytearray(pack(BODY, 16))
        blob[7] |= 0x06                      # mode 3, which is not defined
        with self.assertRaises(ValueError):
            unpack(bytes(blob))


class TestRejection(unittest.TestCase):

    def test_rejects_short_data(self):
        for length in range(HEADER_SIZE):
            with self.assertRaises(ValueError):
                unpack(bytes(length))

    def test_rejects_wrong_magic(self):
        blob = bytearray(pack(BODY, 16))
        blob[0] ^= 0xFF
        with self.assertRaises(ValueError):
            unpack(bytes(blob))

    def test_rejects_impossible_key_size(self):
        blob = bytearray(pack(BODY, 16))
        blob[6] = 24
        with self.assertRaises(ValueError):
            unpack(bytes(blob))

    def test_rejects_truncated_salt(self):
        blob = pack(BODY, 16, salt=SALT, iterations=10)
        with self.assertRaises(ValueError):
            unpack(blob[:20])

    def test_rejects_bad_pack_arguments(self):
        with self.assertRaises(ValueError):
            pack(BODY, 24)
        with self.assertRaises(ValueError):
            pack(BODY, 16, salt=bytes(8), iterations=10)
        with self.assertRaises(ValueError):
            pack(BODY, 16, salt=SALT, iterations=0)
        with self.assertRaises(ValueError):
            pack(BODY, 16, salt=SALT, iterations=1 << 32)


class TestEndToEnd(unittest.TestCase):
    """The container carrying a real message, as the interface uses it."""

    def test_passphrase_message_survives_the_container(self):
        passphrase = "correct horse battery"
        message = "Good morning. This is an encryption test."
        iterations = 200

        key = derive_key(passphrase, SALT, iterations)
        blob = pack(seal(message, key), 16, salt=SALT, iterations=iterations)

        envelope = unpack(blob)
        same_key = derive_key(passphrase, envelope.salt, envelope.iterations)
        self.assertEqual(unseal(envelope.body, same_key), message)

    def test_wrong_passphrase_is_rejected(self):
        key = derive_key("correct", SALT, 200)
        blob = pack(seal("secret", key), 16, salt=SALT, iterations=200)
        envelope = unpack(blob)
        wrong = derive_key("incorrect", envelope.salt, envelope.iterations)
        with self.assertRaises(AuthenticationError):
            unseal(envelope.body, wrong)

    def test_tampering_with_the_body_is_detected(self):
        key = derive_key("passphrase", SALT, 200)
        blob = bytearray(pack(seal("secret", key), 16, salt=SALT, iterations=200))
        blob[-1] ^= 0x01
        with self.assertRaises(AuthenticationError):
            unseal(unpack(bytes(blob)).body, key)


class TestHeaderIsAuthenticated(unittest.TestCase):
    """The header decides how the reader behaves, so the tag must cover it.

    Its fields choose the mode and the key derivation settings. Left
    unauthenticated, an attacker can ask the reader to skip its integrity
    check, or to derive the key with a single iteration.
    """

    KEY = bytes.fromhex("000102030405060708090A0B0C0D0E0F")
    MESSAGE = "meet me at nine"

    def _sealed(self, **fields):
        head = header(16, **fields)
        return head, head + seal(self.MESSAGE, self.KEY, associated_data=head)

    def test_header_is_separable_and_pack_is_header_plus_body(self):
        self.assertEqual(pack(BODY, 16, salt=SALT, iterations=9),
                         header(16, salt=SALT, iterations=9) + BODY)

    def test_unpack_keeps_the_header_bytes_as_received(self):
        head, blob = self._sealed()
        self.assertEqual(unpack(blob).header, head)

    def test_round_trip_with_the_header_bound_in(self):
        head, blob = self._sealed()
        envelope = unpack(blob)
        self.assertEqual(
            unseal(envelope.body, self.KEY, associated_data=envelope.header),
            self.MESSAGE)

    def test_every_header_byte_is_covered(self):
        head, blob = self._sealed(salt=SALT, iterations=200)
        for index in range(len(head)):
            broken = bytearray(blob)
            broken[index] ^= 0x01
            try:
                envelope = unpack(bytes(broken))
            except ValueError:
                continue                     # rejected before the tag, fine
            with self.assertRaises(AuthenticationError,
                                   msg=f"header byte {index} not covered"):
                unseal(envelope.body, self.KEY,
                       associated_data=envelope.header)

    def test_mode_downgrade_is_rejected(self):
        """Rewriting AUTHENTICATED to CBC asks the reader to skip the check."""
        head, blob = self._sealed()
        broken = bytearray(blob)
        broken[7] = (broken[7] & ~0x06) | (int(Mode.CBC) << 1)
        envelope = unpack(bytes(broken))
        self.assertIs(envelope.mode, Mode.CBC)      # the header does say CBC
        with self.assertRaises(AuthenticationError):
            unseal(envelope.body, self.KEY, associated_data=envelope.header)

    def test_iteration_count_cannot_be_weakened(self):
        head, blob = self._sealed(salt=SALT, iterations=200)
        broken = bytearray(blob)
        broken[8:12] = (1).to_bytes(4, "big")
        envelope = unpack(bytes(broken))
        self.assertEqual(envelope.iterations, 1)
        key = derive_key("passphrase", envelope.salt, envelope.iterations)
        with self.assertRaises(AuthenticationError):
            unseal(envelope.body, key, associated_data=envelope.header)

    def test_omitting_the_associated_data_also_fails(self):
        """A reader that forgets to pass the header does not quietly pass."""
        _, blob = self._sealed()
        with self.assertRaises(AuthenticationError):
            unseal(unpack(blob).body, self.KEY)

    def test_plain_seal_is_unchanged_by_the_addition(self):
        """The design document's Seal and its test vector still hold."""
        self.assertEqual(seal(self.MESSAGE, self.KEY, bytes(16)),
                         seal(self.MESSAGE, self.KEY, bytes(16),
                              associated_data=b""))


if __name__ == "__main__":
    unittest.main(verbosity=2)
