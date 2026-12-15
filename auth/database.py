"""
CargoVault B2B Logistics Portal — Unified Data Zone Store (`10.10.30.10:5432`)
===============================================================================
Task 1's three DFD data stores backed by SQLite + Task 2 Crypto:
  - D1: `user_credentials` (Argon2id partner hashes + AES-256-GCM encrypted TOTP seeds)
  - D2: `customs_shipment_records` (AES-256-GCM + row-bound AAD encrypted Bills of Lading,
        EORI/Tax IDs, cargo values, and ship/truck container GPS tracking coordinates)
  - D3: `shipping_payment_ledger` (ECDSA P-256 digitally signed shipping & customs payments)
  - `audit_logs` (Security events & RBAC access audit trail guarded by @require_role("Admin"))
"""

from __future__ import annotations

import base64
import datetime
import os
import sqlite3
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import pyotp
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto.auth_hashing_argon2id import CredentialHasher
from crypto.data_at_rest_aes_gcm import EncryptedRecordEnvelope, RecordVaultCrypto
from crypto.digital_signatures_ecdsa import ShippingPaymentSigner


@dataclass(frozen=True)
class SeedUserSecrets:
    pacific_totp_secret: str
    nordic_totp_secret: str
    carol_totp_secret: str
    dave_totp_secret: str


class LogisticsPortalDatabase:
    """Data-Zone persistence layer uniting Tasks 1, 2, and 3."""

    def __init__(
        self,
        db_path: str = ":memory:",
        records_dek: Optional[bytes] = None,
        totp_dek: Optional[bytes] = None,
    ) -> None:
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row

        # Task 2 cryptographic engines
        self.hasher = CredentialHasher()
        self.record_vault = RecordVaultCrypto(key=records_dek or AESGCM.generate_key(bit_length=256))
        self._totp_aesgcm = AESGCM(totp_dek or AESGCM.generate_key(bit_length=256))
        self.signer = ShippingPaymentSigner()

        self._init_schema()

    def _init_schema(self) -> None:
        cur = self.conn.cursor()
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS user_credentials (
                user_id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('Customer', 'Support', 'Admin')),
                password_hash TEXT NOT NULL,
                totp_nonce_b64 TEXT NOT NULL,
                totp_secret_enc_b64 TEXT NOT NULL,
                mfa_enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS customs_shipment_records (
                record_id INTEGER PRIMARY KEY,
                owner_user_id TEXT NOT NULL,
                key_id TEXT NOT NULL,
                nonce_b64 TEXT NOT NULL,
                encrypted_payload_b64 TEXT NOT NULL,
                FOREIGN KEY (owner_user_id) REFERENCES user_credentials(user_id)
            );

            CREATE TABLE IF NOT EXISTS shipping_payment_ledger (
                payment_id TEXT PRIMARY KEY,
                shipper_user_id TEXT NOT NULL,
                canonical_payload TEXT NOT NULL,
                signature_b64 TEXT NOT NULL,
                signer_key_id TEXT NOT NULL,
                algorithm TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (shipper_user_id) REFERENCES user_credentials(user_id)
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_utc TEXT NOT NULL,
                actor_user_id TEXT,
                actor_role TEXT,
                action TEXT NOT NULL,
                target_resource TEXT NOT NULL,
                outcome TEXT NOT NULL,
                detail TEXT NOT NULL
            );
            """
        )
        self.conn.commit()

    def _encrypt_totp_secret(self, user_id: str, totp_secret: str) -> tuple[str, str]:
        nonce = os.urandom(12)
        aad = f"user_credentials:totp:{user_id}".encode("utf-8")
        ct = self._totp_aesgcm.encrypt(nonce, totp_secret.encode("utf-8"), aad)
        return base64.b64encode(nonce).decode("ascii"), base64.b64encode(ct).decode("ascii")

    def decrypt_totp_secret(self, user_id: str, nonce_b64: str, ct_b64: str) -> str:
        nonce = base64.b64decode(nonce_b64)
        ct = base64.b64decode(ct_b64)
        aad = f"user_credentials:totp:{user_id}".encode("utf-8")
        return self._totp_aesgcm.decrypt(nonce, ct, aad).decode("utf-8")

    def create_user(
        self,
        user_id: str,
        username: str,
        password: str,
        role: str,
        totp_secret: Optional[str] = None,
    ) -> str:
        secret = totp_secret or pyotp.random_base32()
        pw_hash = self.hasher.hash_password(password)
        nonce_b64, ct_b64 = self._encrypt_totp_secret(user_id, secret)
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        self.conn.execute(
            """
            INSERT OR REPLACE INTO user_credentials
            (user_id, username, role, password_hash, totp_nonce_b64, totp_secret_enc_b64, mfa_enabled, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (user_id, username, role, pw_hash, nonce_b64, ct_b64, now),
        )
        self.conn.commit()
        return secret

    def get_user_by_username(self, username: str) -> Optional[Dict[str, Any]]:
        row = self.conn.execute(
            "SELECT * FROM user_credentials WHERE username = ?", (username,)
        ).fetchone()
        return dict(row) if row else None

    def insert_shipment_record(
        self,
        record_id: int,
        owner_user_id: str,
        payload: Dict[str, Any],
    ) -> EncryptedRecordEnvelope:
        env = self.record_vault.encrypt_record(record_id, owner_user_id, payload)
        self.conn.execute(
            """
            INSERT OR REPLACE INTO customs_shipment_records
            (record_id, owner_user_id, key_id, nonce_b64, encrypted_payload_b64)
            VALUES (?, ?, ?, ?, ?)
            """,
            (record_id, owner_user_id, env.key_id, env.nonce_b64, env.ciphertext_b64),
        )
        self.conn.commit()
        return env

    def fetch_raw_record_row(self, record_id: int) -> Optional[Dict[str, Any]]:
        row = self.conn.execute(
            "SELECT * FROM customs_shipment_records WHERE record_id = ?", (record_id,)
        ).fetchone()
        return dict(row) if row else None

    def append_shipping_payment(
        self,
        payment_id: str,
        shipper_user_id: str,
        canonical_payload: str,
        signature_b64: str,
        signer_key_id: str,
        algorithm: str,
    ) -> None:
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        self.conn.execute(
            """
            INSERT INTO shipping_payment_ledger
            (payment_id, shipper_user_id, canonical_payload, signature_b64, signer_key_id, algorithm, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (payment_id, shipper_user_id, canonical_payload, signature_b64, signer_key_id, algorithm, now),
        )
        self.conn.commit()

    def log_audit_event(
        self,
        actor_user_id: Optional[str],
        actor_role: Optional[str],
        action: str,
        target_resource: str,
        outcome: str,
        detail: str,
    ) -> None:
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        self.conn.execute(
            """
            INSERT INTO audit_logs
            (timestamp_utc, actor_user_id, actor_role, action, target_resource, outcome, detail)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (now, actor_user_id, actor_role, action, target_resource, outcome, detail),
        )
        self.conn.commit()

    def get_audit_logs(self, limit: int = 50) -> List[Dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM audit_logs ORDER BY log_id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]

    def seed_demo_data(self) -> SeedUserSecrets:
        """Populate logistics roles (`Customer`, `Support`, `Admin`) and AES-256-GCM customs rows."""
        pacific_sec = self.create_user("usr_pacific", "pacific_shipper", "Pacific#Cargo2026!", "Customer")
        nordic_sec = self.create_user("usr_nordic", "nordic_freight", "Nordic#Freight2026!", "Customer")
        carol_sec = self.create_user("usr_carol", "carol_customs", "Carol#Customs2026!", "Support")
        dave_sec = self.create_user("usr_dave", "dave_admin", "Dave#AdminRoot2026!", "Admin")

        self.insert_shipment_record(
            record_id=1001,
            owner_user_id="usr_pacific",
            payload={
                "company_name": "Pacific Horizon Freight Ltd.",
                "container_id": "MSCU-908412-7",
                "vessel_truck_tracking": "MV Ever Horizon (AIS IMO 9811000) | 31.2304N, 121.4737E -> Port of Rotterdam",
                "bill_of_lading": "BOL-SHA-2026-88412",
                "customs_eori_tax_id": "NL854219034B01",
                "hs_tariff_code": "8542.31.00 (Semiconductor Modules)",
                "declared_customs_value_usd": 1480000.00,
                "customs_clearance_status": "PRE_CLEARED_DUTY_ESCROW",
            },
        )
        self.insert_shipment_record(
            record_id=1002,
            owner_user_id="usr_nordic",
            payload={
                "company_name": "Nordic ColdChain Logistics GmbH",
                "container_id": "MAEU-441209-3",
                "vessel_truck_tracking": "Truck Fleet #DE-449 (GPS) -> Port of Hamburg -> Port Newark",
                "bill_of_lading": "BOL-HAM-2026-33910",
                "customs_eori_tax_id": "DE298410557",
                "hs_tariff_code": "3004.90.00 (Biopharma Cold-Chain)",
                "declared_customs_value_usd": 2350000.00,
                "customs_clearance_status": "IN_TRANSIT_CUSTOMS_HOLD",
            },
        )
        self.log_audit_event(
            actor_user_id="system",
            actor_role="Admin",
            action="DATABASE_SEED",
            target_resource="cargovault_core",
            outcome="SUCCESS",
            detail="Seeded Argon2id logistics credentials & AES-256-GCM customs/container records.",
        )
        return SeedUserSecrets(
            pacific_totp_secret=pacific_sec,
            nordic_totp_secret=nordic_sec,
            carol_totp_secret=carol_sec,
            dave_totp_secret=dave_sec,
        )

    def close(self) -> None:
        self.conn.close()
