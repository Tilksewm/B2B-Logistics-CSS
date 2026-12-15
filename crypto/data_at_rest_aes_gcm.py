"""
Task 2.1 — Data at Rest Encryption (Mitigating STRIDE TH-04: Information Disclosure)
===================================================================================
Task 1 Continuity Reference:
  - DFD Data Store: D2 `customs_shipment_records` (Data Zone: 10.10.30.10:5432)
  - Critical Flow : DF-02 (Customs Paperwork & Container Shipment Retrieval)
  - Threat Mitigated: Exposure of Bills of Lading, Importer Tax IDs, Cargo Values,
                      and Container GPS Coordinates via DB dump or row-swapping.
"""

from __future__ import annotations

import base64
import json
import os
import sqlite3
from dataclasses import dataclass
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


@dataclass(frozen=True)
class EncryptedRecordEnvelope:
    """Self-contained encrypted database payload storing nonce, ciphertext+tag, and key ID."""

    key_id: str
    nonce_b64: str
    ciphertext_b64: str

    def to_blob(self) -> bytes:
        return base64.b64decode(self.ciphertext_b64)


class RecordVaultCrypto:
    """
    AES-256-GCM field/record encryption engine protecting `customs_shipment_records`.
    Uses 256-bit DEK keys and unique 96-bit CSPRNG nonces per encryption operation.
    """

    NONCE_SIZE_BYTES = 12  # NIST SP 800-38D recommended 96-bit IV for GCM

    def __init__(self, key: Optional[bytes] = None, key_id: str = "kms-dek-customs-v1") -> None:
        if key is None:
            key = AESGCM.generate_key(bit_length=256)
        if len(key) != 32:
            raise ValueError("AES-256-GCM requires an exact 32-byte (256-bit) key.")
        self._aesgcm = AESGCM(key)
        self.key_id = key_id

    @staticmethod
    def build_aad(record_id: int, owner_user_id: str) -> bytes:
        """Bind ciphertext cryptographically to its exact table, primary key, and shipper."""
        return f"customs_shipment_records:{record_id}:{owner_user_id}".encode("utf-8")

    def encrypt_record(
        self,
        record_id: int,
        owner_user_id: str,
        sensitive_payload: Dict[str, Any],
    ) -> EncryptedRecordEnvelope:
        """Encrypt a customs & container shipment record using AES-256-GCM + row-bound AAD."""
        nonce = os.urandom(self.NONCE_SIZE_BYTES)
        plaintext = json.dumps(sensitive_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        aad = self.build_aad(record_id, owner_user_id)
        ciphertext = self._aesgcm.encrypt(nonce, plaintext, aad)
        return EncryptedRecordEnvelope(
            key_id=self.key_id,
            nonce_b64=base64.b64encode(nonce).decode("ascii"),
            ciphertext_b64=base64.b64encode(ciphertext).decode("ascii"),
        )

    def decrypt_record(
        self,
        record_id: int,
        owner_user_id: str,
        envelope: EncryptedRecordEnvelope,
    ) -> Dict[str, Any]:
        """Decrypt and verify GHASH authentication tag + row-bound AAD."""
        nonce = base64.b64decode(envelope.nonce_b64)
        ciphertext = base64.b64decode(envelope.ciphertext_b64)
        aad = self.build_aad(record_id, owner_user_id)
        plaintext = self._aesgcm.decrypt(nonce, ciphertext, aad)
        return json.loads(plaintext.decode("utf-8"))


def demonstrate_db_encryption(db_path: str = ":memory:") -> Dict[str, Any]:
    """
    Demonstrate storing and retrieving an AES-256-GCM encrypted row in Task 1's
    `customs_shipment_records` table, plus tamper & AAD-mismatch failure proofs.
    """
    vault = RecordVaultCrypto()
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS customs_shipment_records (
                record_id INTEGER PRIMARY KEY,
                owner_user_id TEXT NOT NULL,
                key_id TEXT NOT NULL,
                nonce_b64 TEXT NOT NULL,
                encrypted_payload_b64 TEXT NOT NULL
            )
            """
        )
        sample_record = {
            "company_name": "Pacific Horizon Freight Ltd.",
            "container_id": "MSCU-908412-7",
            "vessel_truck_tracking": "MV Ever Horizon (AIS IMO 9811000) | 31.23N, 121.47E -> Port of Rotterdam",
            "bill_of_lading": "BOL-SHA-2026-88412",
            "customs_eori_tax_id": "NL854219034B01",
            "hs_tariff_code": "8542.31.00 (Semiconductor Modules)",
            "declared_customs_value_usd": 1480000.00,
        }
        env = vault.encrypt_record(
            record_id=1001, owner_user_id="usr_pacific", sensitive_payload=sample_record
        )
        conn.execute(
            """
            INSERT OR REPLACE INTO customs_shipment_records
            (record_id, owner_user_id, key_id, nonce_b64, encrypted_payload_b64)
            VALUES (?, ?, ?, ?, ?)
            """,
            (1001, "usr_pacific", env.key_id, env.nonce_b64, env.ciphertext_b64),
        )
        conn.commit()

        row = conn.execute(
            "SELECT record_id, owner_user_id, key_id, nonce_b64, encrypted_payload_b64 "
            "FROM customs_shipment_records WHERE record_id = ?",
            (1001,),
        ).fetchone()
        fetched_env = EncryptedRecordEnvelope(key_id=row[2], nonce_b64=row[3], ciphertext_b64=row[4])
        decrypted = vault.decrypt_record(record_id=row[0], owner_user_id=row[1], envelope=fetched_env)

        # Prove ciphertext tampering raises InvalidTag
        raw_bytes = bytearray(base64.b64decode(fetched_env.ciphertext_b64))
        raw_bytes[0] ^= 0xFF
        tampered_env = EncryptedRecordEnvelope(
            key_id=fetched_env.key_id,
            nonce_b64=fetched_env.nonce_b64,
            ciphertext_b64=base64.b64encode(bytes(raw_bytes)).decode("ascii"),
        )
        tamper_rejected = False
        try:
            vault.decrypt_record(record_id=1001, owner_user_id="usr_pacific", envelope=tampered_env)
        except InvalidTag:
            tamper_rejected = True

        # Prove AAD context swap (e.g. assigning Pacific Horizon's ciphertext to Nordic Freight) fails
        aad_swap_rejected = False
        try:
            vault.decrypt_record(record_id=1001, owner_user_id="usr_nordic", envelope=fetched_env)
        except InvalidTag:
            aad_swap_rejected = True

        return {
            "table": "customs_shipment_records",
            "record_id": row[0],
            "owner_user_id": row[1],
            "nonce_b64": row[3],
            "stored_ciphertext_preview": row[4][:64] + "...",
            "decrypted_payload": decrypted,
            "tamper_rejected": tamper_rejected,
            "aad_swap_rejected": aad_swap_rejected,
        }
    finally:
        conn.close()


if __name__ == "__main__":
    result = demonstrate_db_encryption()
    print("=== Task 2.1: AES-256-GCM Encryption Demo (customs_shipment_records) ===")
    print(json.dumps(result, indent=2))
