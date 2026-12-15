"""
CargoVault B2B Logistics Portal — End-to-End Security Verification Suite (Tasks 2–4)
Run with: `python -m pytest -v tests/test_security_architecture.py`
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

import pyotp
import pytest
from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auth.api_server import create_app
from auth.auth_service import AuthenticationError, Role
from crypto.auth_hashing_argon2id import CredentialHasher
from crypto.data_at_rest_aes_gcm import (
    EncryptedRecordEnvelope,
    RecordVaultCrypto,
    demonstrate_db_encryption,
)
from crypto.data_in_transit_tls13 import run_tls13_verification_demo
from crypto.digital_signatures_ecdsa import ShippingPaymentSigner
from network.packet_simulator import PerimeterSecuritySimulator, SimulatedPacket


# ==============================================================================
# TASK 2 TESTS: CRYPTOGRAPHIC CONTROLS
# ==============================================================================
def test_task2_aes_256_gcm_encrypt_decrypt_and_tamper_protection() -> None:
    vault = RecordVaultCrypto()
    payload = {
        "container_id": "MSCU-908412-7",
        "bill_of_lading": "BOL-SHA-2026-88412",
        "customs_eori_tax_id": "NL854219034B01",
    }
    env = vault.encrypt_record(record_id=1001, owner_user_id="usr_pacific", sensitive_payload=payload)

    assert "BOL-SHA-2026-88412" not in env.ciphertext_b64
    decrypted = vault.decrypt_record(1001, "usr_pacific", env)
    assert decrypted == payload

    raw = bytearray(base64.b64decode(env.ciphertext_b64))
    raw[2] ^= 0x01
    tampered = EncryptedRecordEnvelope(env.key_id, env.nonce_b64, base64.b64encode(bytes(raw)).decode("ascii"))
    with pytest.raises(InvalidTag):
        vault.decrypt_record(1001, "usr_pacific", tampered)

    # Row-bound AAD prevents swapping encrypted customs invoice to a competitor company
    with pytest.raises(InvalidTag):
        vault.decrypt_record(1001, "usr_nordic", env)


def test_task2_sqlite_db_encryption_demo() -> None:
    res = demonstrate_db_encryption()
    assert res["tamper_rejected"] is True
    assert res["aad_swap_rejected"] is True
    assert res["decrypted_payload"]["container_id"] == "MSCU-908412-7"


def test_task2_tls13_handshake_and_downgrade_rejection() -> None:
    res = run_tls13_verification_demo()
    assert res["negotiated_protocol"] == "TLSv1.3"
    assert res["tls12_downgrade_rejected"] is True


def test_task2_argon2id_hashing() -> None:
    hasher = CredentialHasher()
    pw_hash = hasher.hash_password("CargoVault#2026Secure")
    assert pw_hash.startswith("$argon2id$")
    assert hasher.verify_password(pw_hash, "CargoVault#2026Secure") is True
    assert hasher.verify_password(pw_hash, "WrongPassword!") is False


def test_task2_ecdsa_p256_signature_and_tamper_detection() -> None:
    signer = ShippingPaymentSigner()
    tx = {
        "payment_id": "PAY-SHP-101",
        "container_id": "MSCU-908412-7",
        "shipping_amount_usd": 185000.00,
        "carrier_iban": "NL91ABNA0417164300",
    }
    signed = signer.sign_payment(tx)
    assert signer.verify_payment(tx, signed.signature_b64) is True

    tampered_tx = {**tx, "shipping_amount_usd": 185001.00}
    assert signer.verify_payment(tampered_tx, signed.signature_b64) is False


# ==============================================================================
# TASK 3 TESTS: LOGIN, MFA, JWT ALG=NONE DEFENSE, RBAC & IDOR PREVENTION
# ==============================================================================
def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def test_task3_login_mfa_and_jwt_alg_none_rejection() -> None:
    app, db, auth_svc, secrets_bundle = create_app()
    try:
        pacific_otp = pyotp.TOTP(secrets_bundle.pacific_totp_secret).now()
        login_res = auth_svc.login("pacific_shipper", "Pacific#Cargo2026!", pacific_otp)
        assert login_res["role"] == Role.CUSTOMER.value

        claims = auth_svc.verify_jwt(login_res["access_token"])
        assert claims["sub"] == "usr_pacific"
        assert claims["mfa_verified"] is True

        with pytest.raises(AuthenticationError):
            auth_svc.login("pacific_shipper", "Pacific#Cargo2026!", "000000")

        forged_header = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
        forged_payload = _b64url(
            json.dumps(
                {
                    "sub": "usr_pacific",
                    "username": "pacific_shipper",
                    "role": "Admin",
                    "iss": auth_svc.issuer,
                    "aud": auth_svc.audience,
                    "iat": claims["iat"],
                    "exp": claims["exp"],
                }
            ).encode("utf-8")
        )
        forged_none_jwt = f"{forged_header}.{forged_payload}."
        with pytest.raises(AuthenticationError):
            auth_svc.verify_jwt(forged_none_jwt)
    finally:
        db.close()


def test_task3_api_rbac_idor_and_signed_shipping_payment() -> None:
    app, db, _, secrets_bundle = create_app()
    client = TestClient(app)
    try:
        pacific_token = client.post(
            "/api/v1/auth/login",
            json={
                "username": "pacific_shipper",
                "password": "Pacific#Cargo2026!",
                "totp_code": pyotp.TOTP(secrets_bundle.pacific_totp_secret).now(),
            },
        ).json()["access_token"]

        carol_token = client.post(
            "/api/v1/auth/login",
            json={
                "username": "carol_customs",
                "password": "Carol#Customs2026!",
                "totp_code": pyotp.TOTP(secrets_bundle.carol_totp_secret).now(),
            },
        ).json()["access_token"]

        dave_token = client.post(
            "/api/v1/auth/login",
            json={
                "username": "dave_admin",
                "password": "Dave#AdminRoot2026!",
                "totp_code": pyotp.TOTP(secrets_bundle.dave_totp_secret).now(),
            },
        ).json()["access_token"]

        # RBAC @require_role("Admin") check on GET /api/v1/admin/audit-logs
        assert (
            client.get(
                "/api/v1/admin/audit-logs",
                headers={"Authorization": f"Bearer {pacific_token}"},
            ).status_code
            == 403
        )
        assert (
            client.get(
                "/api/v1/admin/audit-logs",
                headers={"Authorization": f"Bearer {carol_token}"},
            ).status_code
            == 403
        )
        admin_resp = client.get(
            "/api/v1/admin/audit-logs",
            headers={"Authorization": f"Bearer {dave_token}"},
        )
        assert admin_resp.status_code == 200
        assert admin_resp.json()["role"] == "Admin"

        # IDOR Demonstration:
        # Vulnerable endpoint leaks rival Nordic Freight's customs paperwork (1002) to Pacific Horizon!
        vuln_resp = client.get(
            "/api/record/vulnerable/1002",
            headers={"Authorization": f"Bearer {pacific_token}"},
        )
        assert vuln_resp.status_code == 200
        assert vuln_resp.json()["data"]["company_name"] == "Nordic ColdChain Logistics GmbH"

        # Secure endpoint lets Pacific Horizon read its own container/customs record 1001...
        own_resp = client.get(
            "/api/record/1001",
            headers={"Authorization": f"Bearer {pacific_token}"},
        )
        assert own_resp.status_code == 200
        assert own_resp.json()["data"]["container_id"] == "MSCU-908412-7"

        # ...and BLOCKS Pacific Horizon from reading Nordic Freight's record 1002 (HTTP 403)
        idor_blocked = client.get(
            "/api/record/1002",
            headers={"Authorization": f"Bearer {pacific_token}"},
        )
        assert idor_blocked.status_code == 403

        # DF-03 Cross-border shipping payment signed with ECDSA P-256
        pay_resp = client.post(
            "/api/v1/payments/authorize",
            headers={"Authorization": f"Bearer {pacific_token}"},
            json={
                "container_id": "MSCU-908412-7",
                "bill_of_lading": "BOL-SHA-2026-88412",
                "carrier_iban": "NL91ABNA0417164300",
                "shipping_amount_usd": 185000.00,
            },
        )
        assert pay_resp.status_code == 200
        body = pay_resp.json()
        assert body["algorithm"] == "ECDSA-P256-SHA256"
        assert db.signer.verify_payment(body["payload"], body["signature_b64"]) is True
    finally:
        db.close()


# ==============================================================================
# TASK 4 TESTS: NETWORK PERIMETER, STATIC NAT, WAF & SNORT POLICIES
# ==============================================================================
def test_task4_perimeter_firewall_and_waf_policies() -> None:
    sim = PerimeterSecuritySimulator()

    direct_db = sim.evaluate(
        SimulatedPacket(src_ip="203.0.113.50", dst_ip="10.10.30.10", dst_port=5432)
    )
    assert direct_db.allowed is False
    assert "ASA" in (direct_db.stage_blocked or "")

    ext_to_waf = sim.evaluate(
        SimulatedPacket(
            src_ip="203.0.113.50",
            dst_ip="203.0.113.10",
            dst_port=443,
            http_method="POST",
            http_uri="/api/v1/auth/login",
        )
    )
    assert ext_to_waf.allowed is True
    assert ext_to_waf.nat_translation == "Static NAT: 203.0.113.10:443 -> 172.16.10.10:443"

    dmz_to_db = sim.evaluate(
        SimulatedPacket(src_ip="172.16.10.10", dst_ip="10.10.30.10", dst_port=5432)
    )
    assert dmz_to_db.allowed is False

    app_to_db = sim.evaluate(
        SimulatedPacket(src_ip="10.10.20.20", dst_ip="10.10.30.10", dst_port=5432)
    )
    assert app_to_db.allowed is True

    alg_none_attack = sim.evaluate(
        SimulatedPacket(
            src_ip="203.0.113.99",
            dst_ip="203.0.113.10",
            dst_port=443,
            http_uri="/api/v1/admin/audit-logs",
            auth_header="Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJyb2xlIjoiQWRtaW4ifQ.",
        )
    )
    assert alg_none_attack.allowed is False
    assert "ModSecurity" in (alg_none_attack.stage_blocked or "")
