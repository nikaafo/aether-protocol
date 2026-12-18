"""Ed25519 сверяется с официальными тест-векторами RFC 8032 §7.1.

Run: ``python3 sdk/python/tests/test_ed25519.py``

Если эти тесты зелёные — самописная реализация действительно Ed25519, а не
«что-то похожее», и подпись receipt можно проверять офлайн без зависимостей.
"""

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
REPO = HERE.parents[3]
sys.path.insert(0, str(REPO / "sdk" / "python"))

from aether_sdk import ed25519  # noqa: E402

# RFC 8032 §7.1 — TEST 1/2/3: (seed, public, message, signature), всё hex.
RFC8032_VECTORS = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]


class Rfc8032Tests(unittest.TestCase):
    def test_public_key_derivation(self):
        for seed_hex, public_hex, _message, _signature in RFC8032_VECTORS:
            public = ed25519.public_key_from_seed(bytes.fromhex(seed_hex))
            self.assertEqual(public.hex(), public_hex)

    def test_sign_matches_rfc_vectors(self):
        for seed_hex, public_hex, message_hex, signature_hex in RFC8032_VECTORS:
            public, signature = ed25519.sign(
                bytes.fromhex(seed_hex), bytes.fromhex(message_hex)
            )
            self.assertEqual(public.hex(), public_hex)
            self.assertEqual(signature.hex(), signature_hex)

    def test_verify_accepts_rfc_vectors(self):
        for _seed, public_hex, message_hex, signature_hex in RFC8032_VECTORS:
            self.assertTrue(
                ed25519.verify(
                    bytes.fromhex(public_hex),
                    bytes.fromhex(message_hex),
                    bytes.fromhex(signature_hex),
                )
            )

    def test_verify_rejects_tampering(self):
        public_hex, message_hex, signature_hex = RFC8032_VECTORS[2][1:]
        public = bytes.fromhex(public_hex)
        signature = bytes.fromhex(signature_hex)
        message = bytes.fromhex(message_hex)

        self.assertFalse(ed25519.verify(public, message + b"\x00", signature))
        broken = bytearray(signature)
        broken[0] ^= 0x01
        self.assertFalse(ed25519.verify(public, message, bytes(broken)))
        other = bytes.fromhex(RFC8032_VECTORS[0][1])
        self.assertFalse(ed25519.verify(other, message, signature))
        # S >= L — неканоничная подпись, должна отвергаться (malleability).
        s_overflow = signature[:32] + (ed25519.L).to_bytes(32, "little")
        self.assertFalse(ed25519.verify(public, message, s_overflow))
        # Мусорные длины.
        self.assertFalse(ed25519.verify(public, message, signature[:-1]))
        self.assertFalse(ed25519.verify(public[:-1], message, signature))

    def test_public_key_hex_parsing(self):
        public_hex = RFC8032_VECTORS[0][1]
        self.assertEqual(ed25519.public_key_from_hex(public_hex).hex(), public_hex)
        self.assertEqual(ed25519.public_key_from_hex("0x" + public_hex).hex(), public_hex)
        with self.assertRaises(ValueError):
            ed25519.public_key_from_hex("00")


if __name__ == "__main__":
    unittest.main(verbosity=2)
