"""SP-008 policy model. Inputs represent prior cryptographic verification.

This is not a pairing protocol implementation, key transfer or server API.
"""
from dataclasses import dataclass, field
from threading import Lock


class PairingDenied(RuntimeError):
    pass


@dataclass(frozen=True)
class VerifiedContext:
    """Synthetic stand-in for verified authentication, proof and transcript."""
    receiver: str
    server: str
    vault: str


@dataclass
class Invite:
    expected: VerifiedContext
    approver: str
    expires_at: int
    approved: bool = False
    consumed: bool = False
    cancelled: bool = False
    _lock: Lock = field(default_factory=Lock, repr=False)

    def _active(self, now):
        if now >= self.expires_at or self.consumed or self.cancelled:
            raise PairingDenied("Pairing unavailable.")

    def authorize(self, who, context, now, *, authenticated_and_trusted):
        with self._lock:
            self._active(now)
            if not authenticated_and_trusted or who != self.approver or context != self.expected:
                raise PairingDenied("Pairing unavailable.")
            self.approved = True

    def cancel(self, who, now, *, authenticated_and_trusted):
        with self._lock:
            self._active(now)
            if not authenticated_and_trusted or who != self.approver:
                raise PairingDenied("Pairing unavailable.")
            self.cancelled = True

    def claim(self, context, now, *, receiver_proof_valid):
        with self._lock:
            self._active(now)
            if not self.approved or not receiver_proof_valid or context != self.expected:
                raise PairingDenied("Pairing unavailable.")
            self.consumed = True
            return self.expected.vault  # never a token/key
