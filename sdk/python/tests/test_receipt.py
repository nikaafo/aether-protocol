"""Conformance tests for the Python Action Receipt verifier.

Run: ``python3 sdk/python/tests/test_receipt.py``
(Uses only the standard library; no pytest required.)
"""

import copy
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
REPO = HERE.parents[3]
sys.path.insert(0, str(REPO / "sdk" / "python"))

from aether_sdk import receipt  # noqa: E402


class VectorTests(unittest.TestCase):
    def test_all_vectors_pass(self):
        vectors, problems, skipped = receipt.run_vectors()
        self.assertGreaterEqual(len(vectors), 3, "expected at least 3 vectors")
        self.assertEqual(problems, [], "\n".join(problems))
        # Every published action-receipt profile is implemented (0.1, 0.2, 0.3, 1.0),
        # so nothing is skipped: an unknown profile would be a regression, not a
        # documented limitation.
        self.assertEqual(skipped, [], "no vector may be skipped: all profiles are supported")

    def test_known_specs_cover_every_published_profile(self):
        for profile in ("0.1", "0.2", "0.3", "0.4", "1.0"):
            self.assertIn(
                "aether-action-receipt/" + profile,
                receipt.KNOWN_SPECS,
                "the verifier must accept every published profile",
            )

    def test_vector_digests_are_stable(self):
        vectors = {Path(v["_path"]).stem: v for v in receipt.load_vectors()}
        self.assertEqual(
            vectors["v0_1"]["sha256"],
            "51d7f93065673a98f7125eab44ff9fca521473ed74ff8255e83b2304e439b6c0",
        )
        for name in ("v0_1_dispatch", "v0_1_edge_recovery"):
            self.assertEqual(
                receipt.digest(vectors[name]["receipt"]), vectors[name]["sha256"]
            )


class DigestTests(unittest.TestCase):
    def setUp(self):
        self.receipt = receipt.load_vectors()[0]["receipt"]

    def test_key_order_and_whitespace_do_not_matter(self):
        reordered = {key: self.receipt[key] for key in reversed(list(self.receipt))}
        self.assertEqual(receipt.digest(self.receipt), receipt.digest(reordered))

    def test_issued_at_is_excluded(self):
        moved = copy.deepcopy(self.receipt)
        moved["issued_at"] = "2030-01-01T00:00:00Z"
        self.assertEqual(receipt.digest(self.receipt), receipt.digest(moved))

    def test_proof_and_signature_are_excluded(self):
        moved = copy.deepcopy(self.receipt)
        moved["proof"] = {"alg": "sha256", "hash": "0" * 64}
        moved["signature"] = {
            "alg": "ed25519",
            "key_id": "acme-2026",
            "value": "A" * 86 + "==",
        }
        self.assertEqual(receipt.digest(self.receipt), receipt.digest(moved))

    def test_unknown_members_are_outside_the_digest(self):
        extended = copy.deepcopy(self.receipt)
        extended["vendor_note"] = "not part of the v0.1 schema"
        self.assertEqual(receipt.digest(self.receipt), receipt.digest(extended))

    def test_ext_is_inside_the_digest(self):
        extended = copy.deepcopy(self.receipt)
        extended["ext"] = {"branch": "b-1"}
        changed = copy.deepcopy(extended)
        changed["ext"]["branch"] = "b-2"
        self.assertNotEqual(receipt.digest(extended), receipt.digest(changed))
        self.assertNotEqual(receipt.digest(extended), receipt.digest(self.receipt))

    def test_unsealed_receipt_does_not_verify(self):
        problems = receipt.verify_receipt(self.receipt)
        self.assertTrue(any("proof is missing" in p for p in problems))


class VerificationTests(unittest.TestCase):
    def setUp(self):
        self.receipt = receipt.seal(receipt.load_vectors()[2]["receipt"])

    def test_sealed_receipt_verifies(self):
        self.assertEqual(receipt.verify_receipt(self.receipt), [])
        self.assertTrue(receipt.is_valid(self.receipt))

    def test_0x_prefixed_hash_is_accepted(self):
        prefixed = copy.deepcopy(self.receipt)
        prefixed["proof"]["hash"] = "0x" + prefixed["proof"]["hash"]
        self.assertEqual(receipt.verify_receipt(prefixed), [])

    def test_tampering_is_detected(self):
        tampered = copy.deepcopy(self.receipt)
        tampered["policy"]["rule"] = "within auto-approve limit $5,000.00"
        problems = receipt.verify_receipt(tampered)
        self.assertTrue(any("digest mismatch" in p for p in problems))

    def test_unknown_spec_is_reported(self):
        wrong = copy.deepcopy(self.receipt)
        wrong["spec"] = "aether-action-receipt/9.9"
        problems = receipt.verify_receipt(wrong)
        self.assertTrue(any("unsupported spec" in p for p in problems))

    def test_non_terminal_journal_is_rejected(self):
        broken = copy.deepcopy(self.receipt)
        broken["journal"] = broken["journal"][:-1]
        broken["proof"] = {"alg": "sha256", "hash": receipt.digest(broken)}
        problems = receipt.verify_receipt(broken)
        self.assertTrue(any("terminal" in p for p in problems))

    def test_require_signature(self):
        problems = receipt.verify_receipt(self.receipt, require_signature=True)
        self.assertTrue(any("unsigned" in p for p in problems))

    def test_signature_is_not_verified_by_a_hash(self):
        """Раньше «подпись» из base64-нулей считалась валидной. Это была ложь."""
        signed = copy.deepcopy(self.receipt)
        signed["signature"] = {
            "alg": "ed25519",
            "key_id": "northwind-control-2026",
            # base64 of 64 zero bytes: shape-valid, not a real signature
            "value": "A" * 86 + "==",
        }

        # Без ключа проверять нечем — это проблема, а не «ок».
        problems = receipt.verify_receipt(signed, require_signature=True)
        self.assertTrue(
            any("no issuer public key" in p for p in problems), problems
        )

        # С ключом — подпись обязана сходиться.
        problems = receipt.verify_receipt(signed, public_key="00" * 32)
        self.assertTrue(
            any("does not verify" in p for p in problems), problems
        )

    def test_real_ed25519_signature_roundtrip(self):
        seed = bytes(range(32))
        signed, public_hex = receipt.sign_receipt(
            self.receipt, seed, key_id="test-key-1"
        )
        self.assertEqual(signed["signature"]["alg"], "ed25519")
        self.assertEqual(signed["signature"]["key_id"], "test-key-1")
        self.assertEqual(len(public_hex), 64)

        self.assertEqual(
            receipt.verify_receipt(
                signed, require_signature=True, public_key=public_hex
            ),
            [],
        )
        # digest не зависит от подписи
        self.assertEqual(receipt.digest(signed), receipt.digest(self.receipt))

        # issued_at внутри подписи: подмена времени ловится, digest — нет
        moved = copy.deepcopy(signed)
        moved["issued_at"] = "2030-01-01T00:00:00Z"
        self.assertEqual(receipt.digest(moved), receipt.digest(signed))
        problems = receipt.verify_receipt(moved, public_key=public_hex)
        self.assertTrue(any("does not verify" in p for p in problems), problems)

        # подмена суммы ломает и digest, и подпись
        tampered = copy.deepcopy(signed)
        tampered["intent"]["amount_cents"] += 1
        problems = receipt.verify_receipt(tampered, public_key=public_hex)
        self.assertTrue(any("digest mismatch" in p for p in problems), problems)
        self.assertTrue(any("does not verify" in p for p in problems), problems)

        # чужой ключ не проходит
        other_public = receipt.ed25519.public_key_from_seed(bytes([7] * 32)).hex()
        problems = receipt.verify_receipt(signed, public_key=other_public)
        self.assertTrue(any("does not verify" in p for p in problems), problems)

        # битый публичный ключ — явная ошибка, а не «наверное, ок»
        problems = receipt.verify_receipt(signed, public_key="zz")
        self.assertTrue(any("public key is invalid" in p for p in problems), problems)

    def test_signable_scope_matches_spec(self):
        """Подпись покрывает issued_at и proof; digest — нет (spec §3.1, §4)."""
        signed, _ = receipt.sign_receipt(self.receipt, bytes(range(32)), "k")
        signable = json.loads(receipt.signable_bytes(signed).decode("utf-8"))
        self.assertIn("issued_at", signable)
        self.assertIn("proof", signable)
        self.assertNotIn("signature", signable)

        canonical = json.loads(receipt.canonical_bytes(signed).decode("utf-8"))
        self.assertNotIn("issued_at", canonical)
        self.assertNotIn("proof", canonical)

    def test_broken_signature_structure(self):
        signed = copy.deepcopy(self.receipt)
        signed["signature"] = {"alg": "rsa", "key_id": "", "value": "not-base64!"}
        problems = receipt.verify_receipt(signed)
        self.assertTrue(any("signature.alg" in p for p in problems))
        self.assertTrue(any("signature.key_id" in p for p in problems))
        self.assertTrue(any("signature.value" in p for p in problems))


class CliTests(unittest.TestCase):
    def test_vectors_command_is_green(self):
        self.assertEqual(receipt.main(["vectors"]), 0)

    def test_verify_and_canonical_commands(self):
        tmp = REPO / "target" / "tmp" / "receipt-cli"
        tmp.mkdir(parents=True, exist_ok=True)
        vector = receipt.load_vectors()[1]
        path = tmp / "sealed.json"
        path.write_text(json.dumps(receipt.seal(vector["receipt"])), encoding="utf-8")
        self.assertEqual(receipt.main(["verify", str(path)]), 0)
        self.assertEqual(receipt.main(["canonical", str(path)]), 0)

    def test_verify_command_fails_on_tampered_file(self):
        tmp = REPO / "target" / "tmp" / "receipt-cli"
        tmp.mkdir(parents=True, exist_ok=True)
        tampered = receipt.seal(receipt.load_vectors()[0]["receipt"])
        tampered["intent"]["amount_cents"] = 1
        path = tmp / "tampered.json"
        path.write_text(json.dumps(tampered), encoding="utf-8")
        self.assertEqual(receipt.main(["verify", str(path)]), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
