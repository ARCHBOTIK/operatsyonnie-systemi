from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import unittest

from policy import Invite, PairingDenied, VerifiedContext


class PairingTests(unittest.TestCase):
    def setUp(self):
        self.context = VerifiedContext("verified-recipient", "trusted-server", "one-vault")
        self.invite = Invite(self.context, "trusted-approver", expires_at=100)

    def approve(self):
        self.invite.authorize("trusted-approver", self.context, 3, authenticated_and_trusted=True)

    def test_explicit_trusted_approval_required(self):
        with self.assertRaises(PairingDenied):
            self.invite.claim(self.context, 4, receiver_proof_valid=True)
        for who, verify in (("other", True), ("trusted-approver", False)):
            with self.assertRaises(PairingDenied):
                self.invite.authorize(who, self.context, 3, authenticated_and_trusted=verify)
        self.approve()
        self.assertEqual(self.invite.claim(self.context, 4, receiver_proof_valid=True), "one-vault")

    def test_recipient_binding_and_proof(self):
        self.approve()
        with self.assertRaises(PairingDenied):
            self.invite.claim(replace(self.context, receiver="wrong-recipient"), 4, receiver_proof_valid=True)
        with self.assertRaises(PairingDenied):
            self.invite.claim(self.context, 4, receiver_proof_valid=False)
        self.assertEqual(self.invite.claim(self.context, 4, receiver_proof_valid=True), "one-vault")

    def test_server_and_vault_mismatch(self):
        self.approve()
        for change in (dict(server="unexpected-server"), dict(vault="wrong-vault")):
            with self.assertRaises(PairingDenied):
                self.invite.claim(replace(self.context, **change), 4, receiver_proof_valid=True)
        self.assertFalse(self.invite.consumed)

    def test_expiration_is_inclusive(self):
        self.approve()
        with self.assertRaises(PairingDenied):
            self.invite.claim(self.context, 100, receiver_proof_valid=True)
        self.assertFalse(self.invite.consumed)

    def test_cancellation_prevents_claim(self):
        self.approve()
        self.invite.cancel("trusted-approver", 4, authenticated_and_trusted=True)
        with self.assertRaises(PairingDenied):
            self.invite.claim(self.context, 5, receiver_proof_valid=True)

    def test_parallel_claims_consume_once(self):
        self.approve()
        def claim(_):
            try:
                return self.invite.claim(self.context, 4, receiver_proof_valid=True)
            except PairingDenied:
                return None
        with ThreadPoolExecutor(max_workers=8) as pool:
            result = list(pool.map(claim, range(16)))
        self.assertEqual(result.count("one-vault"), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
