"""The journal state machine, as a matrix (Python side).

Pins the status set, the terminal/in-flight partition, and the one rule a verifier
must enforce: **an in-flight receipt is not evidence** — the last journal entry has
to be terminal.

Run: ``python3 sdk/python/tests/test_state_machine.py``
"""

import copy
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
REPO = HERE.parents[3]
sys.path.insert(0, str(REPO / "sdk" / "python"))

from aether_sdk import receipt  # noqa: E402


class StateMachineTests(unittest.TestCase):
    def test_status_sets_are_pinned(self):
        self.assertEqual(
            list(receipt.JOURNAL_STATUSES),
            ["Sent", "Acknowledged", "Executed", "Failed", "Recovered", "Escalated", "Denied"],
        )
        self.assertEqual(
            list(receipt.TERMINAL_STATUSES),
            ["Executed", "Denied", "Escalated", "Failed", "Recovered"],
        )

    def test_terminal_statuses_partition_the_journal(self):
        journal = set(receipt.JOURNAL_STATUSES)
        terminal = set(receipt.TERMINAL_STATUSES)
        self.assertTrue(terminal.issubset(journal), "a terminal status must be a journal status")
        self.assertEqual(journal - terminal, {"Sent", "Acknowledged"}, "in-flight set drifted")

    def _receipt_with_last_status(self, last_status):
        vector = next(
            v for v in receipt.load_vectors() if Path(v["_path"]).stem == "v0_1"
        )
        doc = copy.deepcopy(vector["receipt"])
        doc["journal"] = doc["journal"][:-1] + [
            {"agent": 2, "attempt": 2, "status": last_status, "reason": "state-machine test"}
        ]
        return doc

    def test_a_non_terminal_last_entry_is_refused(self):
        for status in ("Sent", "Acknowledged"):
            problems = [
                str(p) for p in receipt.verify_coded(self._receipt_with_last_status(status))
            ]
            self.assertTrue(
                any("last journal entry MUST be terminal" in p for p in problems),
                "%s: the terminal rule must fire, got %r" % (status, problems),
            )

    def test_a_terminal_last_entry_satisfies_the_rule(self):
        for status in receipt.TERMINAL_STATUSES:
            problems = [
                str(p)
                for p in receipt.verify_coded(self._receipt_with_last_status(status))
            ]
            self.assertFalse(
                any("last journal entry MUST be terminal" in p for p in problems),
                "%s: the terminal rule must not fire" % status,
            )

    def test_an_unknown_status_is_refused(self):
        problems = receipt.verify_coded(self._receipt_with_last_status("Teleported"))
        self.assertTrue(
            any(p.code == "E_JSON_INVALID" for p in problems),
            "an unknown journal status must be refused with E_JSON_INVALID: %r" % problems,
        )


if __name__ == "__main__":
    unittest.main()
