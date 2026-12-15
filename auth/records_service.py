"""
Task 3.3 & 3.4 — RBAC Protected Endpoints, IDOR Prevention & Payment Signing
============================================================================
Task 1 & 2 Continuity Links:
  - `GET /api/record/{id}`: Demonstrates VULNERABLE (IDOR) vs SECURE (shipper ownership check)
    using Task 2's AES-256-GCM decryption (`customs_shipment_records`).
  - `GET /api/v1/admin/audit-logs`: Protected by `@require_role("Admin")`.
  - `GET /api/v1/support/tickets`: Protected by `@require_role("Support", "Admin")`.
  - `POST /api/v1/payments/authorize`: Signed with Task 2 ECDSA P-256 (`shipping_payment_ledger`).
"""

from __future__ import annotations

import datetime
import uuid
from typing import Any, Dict

from auth.auth_service import AuthorizationError, require_role
from auth.database import LogisticsPortalDatabase
from crypto.data_at_rest_aes_gcm import EncryptedRecordEnvelope


class RecordNotFoundError(Exception):
    """Raised when the requested customs/shipment record ID does not exist (HTTP 404)."""


class CustomsAndPaymentService:
    """Application-Zone service handling DF-02 (Customs/Tracking/Audit) and DF-03 (Payments)."""

    def __init__(self, db: LogisticsPortalDatabase) -> None:
        self.db = db

    # ------------------------------------------------------------------
    # Task 3.4 (Part A): DELIBERATELY VULNERABLE CODE (IDOR Demonstration)
    # ------------------------------------------------------------------
    def get_record_vulnerable(self, record_id: int) -> Dict[str, Any]:
        """
        VULNERABLE part of GET /api/record/{id} — NO ownership verification!
        For Educational demonstration only. A rival shipper (e.g. Pacific Horizon)
        can request `record_id=1002` and exfiltrate Nordic Freight's customs invoice,
        EORI tax ID, and container GPS location.
        """
        row = self.db.fetch_raw_record_row(record_id)
        if not row:
            raise RecordNotFoundError(f"Shipment record {record_id} not found.")

        env = EncryptedRecordEnvelope(
            key_id=row["key_id"],
            nonce_b64=row["nonce_b64"],
            ciphertext_b64=row["encrypted_payload_b64"],
        )
        # Bug: trusts the DB row's owner_user_id instead of verifying current_user["sub"]!
        decrypted = self.db.record_vault.decrypt_record(
            record_id=row["record_id"],
            owner_user_id=row["owner_user_id"],
            envelope=env,
        )
        return {
            "warning": "VULNERABLE_IDOR_ENDPOINT_NO_OWNERSHIP_CHECK",
            "record_id": row["record_id"],
            "owner_user_id": row["owner_user_id"],
            "data": decrypted,
        }

    # ------------------------------------------------------------------
    # Task 3.4 (Part B): SECURE CODE (Ownership Enforcement + AES-GCM AAD)
    # ------------------------------------------------------------------
    def get_record_secure(self, record_id: int, current_user: Dict[str, Any]) -> Dict[str, Any]:
        """
        SECURE implementation of GET /api/record/{id} (Mitigates IDOR & TH-04).
        1. Fetches row metadata from `customs_shipment_records`.
        2. Verifies logged-in shipper (`current_user["sub"]`) owns the shipment record.
        3. Decrypts using Task 2 AES-256-GCM bound to `current_user["sub"]` in AAD.
        """
        row = self.db.fetch_raw_record_row(record_id)
        if not row:
            raise RecordNotFoundError(f"Shipment record {record_id} not found.")

        requester_id = current_user["sub"]
        requester_role = current_user.get("role")

        # Strict Object-Level Ownership Check (prevents competitor horizontal IDOR)
        if row["owner_user_id"] != requester_id:
            self.db.log_audit_event(
                actor_user_id=requester_id,
                actor_role=requester_role,
                action="IDOR_BLOCKED",
                target_resource=f"/api/record/{record_id}",
                outcome="DENIED",
                detail=(
                    f"Shipper '{requester_id}' attempted unauthorized access to customs/shipment "
                    f"record owned by '{row['owner_user_id']}'."
                ),
            )
            raise AuthorizationError(
                f"Forbidden (IDOR Prevented): User '{requester_id}' does not own shipment record {record_id}."
            )

        env = EncryptedRecordEnvelope(
            key_id=row["key_id"],
            nonce_b64=row["nonce_b64"],
            ciphertext_b64=row["encrypted_payload_b64"],
        )
        # Cryptographic AAD verification reinforces authorization check
        decrypted = self.db.record_vault.decrypt_record(
            record_id=row["record_id"],
            owner_user_id=requester_id,
            envelope=env,
        )
        self.db.log_audit_event(
            actor_user_id=requester_id,
            actor_role=requester_role,
            action="CUSTOMS_RECORD_READ",
            target_resource=f"/api/record/{record_id}",
            outcome="ALLOWED",
            detail="Ownership verified and AES-256-GCM customs/tracking record decrypted.",
        )
        return {
            "record_id": row["record_id"],
            "owner_user_id": requester_id,
            "encryption": "AES-256-GCM",
            "data": decrypted,
        }

    # ------------------------------------------------------------------
    # Task 3.3: RBAC Protected Endpoints using @require_role(...)
    # ------------------------------------------------------------------
    @require_role("Admin")
    def get_admin_audit_logs(self, current_user: Dict[str, Any], limit: int = 50) -> Dict[str, Any]:
        """Protected endpoint (DF-02 Admin Audit): accessible ONLY to role `Admin`."""
        logs = self.db.get_audit_logs(limit=limit)
        return {
            "accessed_by": current_user["username"],
            "role": current_user["role"],
            "count": len(logs),
            "audit_logs": logs,
        }

    @require_role("Support", "Admin")
    def get_support_ticket_summary(self, current_user: Dict[str, Any]) -> Dict[str, Any]:
        """Least-privilege endpoint: Customs Support sees masked container clearances only."""
        return {
            "accessed_by": current_user["username"],
            "role": current_user["role"],
            "tickets": [
                {"ticket_id": "CTN-401", "container_masked": "MSCU-****12-7", "status": "ROTTERDAM_PRE_CLEARED"},
                {"ticket_id": "CTN-402", "container_masked": "MAEU-****09-3", "status": "HAMBURG_INSPECTION"},
            ],
        }

    # ------------------------------------------------------------------
    # Task 2.4 + Task 3 Integration: Signed Cross-Border Shipping Payment (DF-03)
    # ------------------------------------------------------------------
    @require_role("Customer", "Admin")
    def authorize_shipping_payment(
        self,
        current_user: Dict[str, Any],
        container_id: str,
        bill_of_lading: str,
        carrier_iban: str,
        shipping_amount_usd: float,
    ) -> Dict[str, Any]:
        """DF-03: Authorize container shipping/customs payment and sign with Task 2 ECDSA P-256."""
        if shipping_amount_usd <= 0 or shipping_amount_usd > 5_000_000:
            raise ValueError("Shipping payment amount must be between $0.01 and $5,000,000.00.")
        if not current_user.get("mfa_verified"):
            raise AuthorizationError("MFA-verified session required for shipping payment authorization.")

        payment_id = f"PAY-SHP-{uuid.uuid4().hex[:8].upper()}"
        payload = {
            "payment_id": payment_id,
            "shipper_user_id": current_user["sub"],
            "container_id": container_id,
            "bill_of_lading": bill_of_lading,
            "carrier_iban": carrier_iban,
            "shipping_amount_usd": round(float(shipping_amount_usd), 2),
            "currency": "USD",
            "nonce": str(uuid.uuid4()),
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        signed = self.db.signer.sign_payment(payload)
        self.db.append_shipping_payment(
            payment_id=payment_id,
            shipper_user_id=current_user["sub"],
            canonical_payload=signed.canonical_json,
            signature_b64=signed.signature_b64,
            signer_key_id=signed.signer_key_id,
            algorithm=signed.algorithm,
        )
        self.db.log_audit_event(
            actor_user_id=current_user["sub"],
            actor_role=current_user["role"],
            action="SHIPPING_PAYMENT_AUTHORIZED",
            target_resource=f"/api/v1/payments/authorize/{payment_id}",
            outcome="ALLOWED",
            detail=f"ECDSA-P256 signed shipping payment ${shipping_amount_usd:,.2f} USD for {container_id}.",
        )
        return {
            "payment_id": payment_id,
            "status": "AUTHORIZED_AND_SIGNED",
            "algorithm": signed.algorithm,
            "signer_key_id": signed.signer_key_id,
            "signature_b64": signed.signature_b64,
            "payload": payload,
        }


def get_record_vulnerable(db: LogisticsPortalDatabase, record_id: int) -> Dict[str, Any]:
    """Standalone vulnerable GET /api/record/{id} function (no ownership check)."""
    return CustomsAndPaymentService(db).get_record_vulnerable(record_id)


def get_record_secure(
    db: LogisticsPortalDatabase,
    record_id: int,
    current_user: Dict[str, Any],
) -> Dict[str, Any]:
    """Standalone secure GET /api/record/{id} function (enforces shipper ownership)."""
    return CustomsAndPaymentService(db).get_record_secure(record_id, current_user)
