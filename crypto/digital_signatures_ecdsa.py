"""
Task 2.4 — Digital Signatures (Mitigating STRIDE TH-03: Repudiation)
====================================================================
Task 1 Continuity Reference:
  - Critical Flow : DF-03 (`POST /api/v1/payments/authorize`)
  - DFD Data Store: D3 `shipping_payment_ledger` (Data Zone: 10.10.30.10:5432)
  - Threat Mitigated: Freight shipper or broker repudiating a cross-border container
                      shipping & customs duty payment, or ledger tampering.
"""

from __future__ import annotations

import base64
import copy
import json
from dataclasses import dataclass
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


@dataclass(frozen=True)
class SignedShippingPayment:
    """Immutable signed container shipping payment persisted in `shipping_payment_ledger`."""

    payload: Dict[str, Any]
    canonical_json: str
    signature_b64: str
    signer_key_id: str
    algorithm: str = "ECDSA-P256-SHA256"


class ShippingPaymentSigner:
    """
    ECDSA (NIST P-256 / SECP256R1) signing & verification engine providing
    non-repudiation for cross-border shipping payments in `shipping_payment_ledger`.
    """

    def __init__(
        self,
        private_key: Optional[ec.EllipticCurvePrivateKey] = None,
        key_id: str = "ecdsa-p256-logistics-pay-v1",
    ) -> None:
        self._private_key = private_key or ec.generate_private_key(ec.SECP256R1())
        self._public_key = self._private_key.public_key()
        self.key_id = key_id

    @staticmethod
    def canonicalize_payload(payload: Dict[str, Any]) -> str:
        """Produce deterministic canonical JSON so key order/whitespace cannot alter signatures."""
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    def sign_payment(self, payload: Dict[str, Any]) -> SignedShippingPayment:
        """Sign canonicalized shipping payment JSON using ECDSA (P-256) + SHA-256."""
        canonical = self.canonicalize_payload(payload)
        signature = self._private_key.sign(
            canonical.encode("utf-8"),
            ec.ECDSA(hashes.SHA256()),
        )
        return SignedShippingPayment(
            payload=copy.deepcopy(payload),
            canonical_json=canonical,
            signature_b64=base64.b64encode(signature).decode("ascii"),
            signer_key_id=self.key_id,
        )

    def verify_payment(
        self,
        payload: Dict[str, Any],
        signature_b64: str,
        public_key: Optional[ec.EllipticCurvePublicKey] = None,
    ) -> bool:
        """Verify ECDSA P-256 signature against canonical shipping payment payload."""
        key = public_key or self._public_key
        canonical = self.canonicalize_payload(payload).encode("utf-8")
        try:
            sig_bytes = base64.b64decode(signature_b64)
            key.verify(sig_bytes, canonical, ec.ECDSA(hashes.SHA256()))
            return True
        except (InvalidSignature, ValueError):
            return False

    def export_public_key_pem(self) -> str:
        """Export PEM-encoded public key for customs/banking auditor verification."""
        return self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")


if __name__ == "__main__":
    signer = ShippingPaymentSigner()
    payment_payload = {
        "payment_id": "PAY-SHP-2026-99401",
        "shipper_user_id": "usr_pacific",
        "container_id": "MSCU-908412-7",
        "bill_of_lading": "BOL-SHA-2026-88412",
        "carrier_iban": "NL91ABNA0417164300",
        "shipping_amount_usd": 185000.00,
        "currency": "USD",
        "nonce": "f4c9a12b-8e4c-4c8d-91be-7a1c02d9100e",
        "timestamp_utc": "2026-12-10T19:15:00Z",
    }
    signed = signer.sign_payment(payment_payload)
    tampered = dict(payment_payload, shipping_amount_usd=185001.00)

    print("=== Task 2.4: ECDSA P-256 Digital Signature (shipping_payment_ledger) ===")
    print("Canonical Payload :", signed.canonical_json)
    print("Signature (B64)   :", signed.signature_b64[:60] + "...")
    print("Valid Signature   :", signer.verify_payment(payment_payload, signed.signature_b64))
    print("Tampered ($+1)    :", signer.verify_payment(tampered, signed.signature_b64))
