"""
CargoVault B2B Logistics & Supply Chain Portal — Live Security Runtime Demo
=============================================================================
Prints focused live runtime proof across our cryptographic and identity layers:
  (a) AES-256-GCM database encryption & bit-flip tamper / AAD swap rejection
      (+ Argon2id hash & strict TLS 1.3 verification)
  (b) Argon2id + pyotp TOTP MFA login & forged 'alg':'none' JWT rejection
  (c) @require_role('Admin') 3-role RBAC enforcement
  (d) Vulnerable vs. secure GET /api/record/{id} customs IDOR prevention
  (e) ECDSA P-256 cross-border shipping payment signing & tamper detection
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

import pyotp
from fastapi.testclient import TestClient
from rich.console import Console
from rich.panel import Panel

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auth.api_server import create_app
from auth.auth_service import AuthenticationError
from crypto.data_at_rest_aes_gcm import demonstrate_db_encryption
from crypto.data_in_transit_tls13 import run_tls13_verification_demo

console = Console()


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def main() -> None:
    console.print(
        Panel.fit(
            "[bold cyan]CargoVault: B2B Logistics & Supply Chain Portal — Live Runtime Security Demo[/bold cyan]\n"
            "FastAPI + SQLite • AES-256-GCM • TLS 1.3 • Argon2id • TOTP MFA • HS256 JWT • RBAC • IDOR Fix • ECDSA P-256",
            border_style="cyan",
        )
    )

    app, db, auth_svc, secrets_bundle = create_app()
    client = TestClient(app)

    try:
        # ------------------------------------------------------------------
        # (a) AES-256-GCM Database Encryption & Tamper / AAD Rejection (+ TLS 1.3)
        # ------------------------------------------------------------------
        console.rule("[bold green](a) AES-256-GCM DB Encryption, Tamper/AAD Rejection & TLS 1.3[/bold green]")
        raw_row = db.fetch_raw_record_row(1001)
        aes_proof = demonstrate_db_encryption()
        tls_proof = run_tls13_verification_demo()

        console.print("[bold]SQLite `customs_shipment_records` (Row 1001 — Container MSCU-908412-7):[/bold]")
        console.print(f"  owner_user_id         : {raw_row['owner_user_id']}")
        console.print(f"  nonce_b64 (96-bit)    : {raw_row['nonce_b64']}")
        console.print(f"  encrypted_payload_b64 : [red]{raw_row['encrypted_payload_b64'][:72]}...[/red]")
        console.print(
            f"  [bold green]AEAD Integrity Proof :[/bold green] "
            f"ciphertext tamper_rejected={aes_proof['tamper_rejected']} | "
            f"competitor AAD swap_rejected={aes_proof['aad_swap_rejected']}"
        )
        console.print(
            f"  [bold]TLS 1.3 Channel       :[/bold] {tls_proof['negotiated_protocol']} "
            f"({tls_proof['negotiated_cipher_suite'][0]}) | "
            f"TLS 1.2 Downgrade Rejected: [green]{tls_proof['tls12_downgrade_rejected']}[/green]\n"
        )

        # ------------------------------------------------------------------
        # (b) Argon2id + TOTP MFA Login & Forged 'alg':'none' JWT Rejection
        # ------------------------------------------------------------------
        console.rule("[bold blue](b) Argon2id + pyotp TOTP MFA Login & JWT 'alg':'none' Defense[/bold blue]")
        raw_user = db.get_user_by_username("pacific_shipper")
        console.print(f"  D1 `user_credentials` Argon2id PHC : [magenta]{raw_user['password_hash']}[/magenta]")

        pacific_totp = pyotp.TOTP(secrets_bundle.pacific_totp_secret).now()
        carol_totp = pyotp.TOTP(secrets_bundle.carol_totp_secret).now()
        dave_totp = pyotp.TOTP(secrets_bundle.dave_totp_secret).now()

        pacific_login = client.post(
            "/api/v1/auth/login",
            json={"username": "pacific_shipper", "password": "Pacific#Cargo2026!", "totp_code": pacific_totp},
        ).json()
        carol_login = client.post(
            "/api/v1/auth/login",
            json={"username": "carol_customs", "password": "Carol#Customs2026!", "totp_code": carol_totp},
        ).json()
        dave_login = client.post(
            "/api/v1/auth/login",
            json={"username": "dave_admin", "password": "Dave#AdminRoot2026!", "totp_code": dave_totp},
        ).json()

        pacific_token = pacific_login["access_token"]
        carol_token = carol_login["access_token"]
        dave_token = dave_login["access_token"]

        console.print(f"[green]✓ Freight Shipper logged in[/green] (pacific_shipper | Role: {pacific_login['role']}, TOTP: {pacific_totp}) -> JWT: {pacific_token[:44]}...")
        console.print(f"[green]✓ Customs Coordinator logged in[/green] (carol_customs | Role: {carol_login['role']}, TOTP: {carol_totp}) -> JWT: {carol_token[:44]}...")
        console.print(f"[green]✓ Compliance Admin logged in[/green]    (dave_admin | Role: {dave_login['role']}, TOTP: {dave_totp}) -> JWT: {dave_token[:44]}...")

        forged_none = (
            f"{b64url(json.dumps({'alg': 'none', 'typ': 'JWT'}).encode())}."
            f"{b64url(json.dumps({'sub': 'usr_pacific', 'role': 'Admin'}).encode())}."
        )
        try:
            auth_svc.verify_jwt(forged_none)
        except AuthenticationError as exc:
            console.print(f"[bold red]✗ Forged JWT 'alg':'none' Rejected:[/bold red] {exc}\n")

        # ------------------------------------------------------------------
        # (c) @require_role('Admin') RBAC Enforcement
        # ------------------------------------------------------------------
        console.rule("[bold yellow](c) @require_role('Admin') Role-Based Access Control (RBAC)[/bold yellow]")
        shipper_admin = client.get("/api/v1/admin/audit-logs", headers={"Authorization": f"Bearer {pacific_token}"})
        support_admin = client.get("/api/v1/admin/audit-logs", headers={"Authorization": f"Bearer {carol_token}"})
        admin_ok = client.get("/api/v1/admin/audit-logs", headers={"Authorization": f"Bearer {dave_token}"})

        console.print(f"[red]✗ Customer (pacific_shipper)  -> GET /api/v1/admin/audit-logs => HTTP {shipper_admin.status_code}[/red]")
        console.print(f"[red]✗ Support  (carol_customs)    -> GET /api/v1/admin/audit-logs => HTTP {support_admin.status_code}[/red]")
        console.print(
            f"[green]✓ Admin    (dave_admin)       -> GET /api/v1/admin/audit-logs => HTTP {admin_ok.status_code} "
            f"({admin_ok.json()['count']} audit events)[/green]\n"
        )

        # ------------------------------------------------------------------
        # (d) Vulnerable vs. Secure GET /api/record/{id} IDOR Prevention
        # ------------------------------------------------------------------
        console.rule("[bold red](d) Vulnerable vs. Secure GET /api/record/{id} IDOR Prevention[/bold red]")
        vuln_idor = client.get("/api/record/vulnerable/1002", headers={"Authorization": f"Bearer {pacific_token}"})
        sec_own = client.get("/api/record/1001", headers={"Authorization": f"Bearer {pacific_token}"})
        sec_idor = client.get("/api/record/1002", headers={"Authorization": f"Bearer {pacific_token}"})

        console.print(
            f"[red]! VULNERABLE Route:[/red] Pacific Horizon -> `/api/record/vulnerable/1002` -> "
            f"HTTP {vuln_idor.status_code} BREACH: Exposed {vuln_idor.json()['data']['company_name']} "
            f"(BOL {vuln_idor.json()['data']['bill_of_lading']}, Container {vuln_idor.json()['data']['container_id']})"
        )
        console.print(
            f"[green]✓ SECURE Route (Own):[/green] Pacific Horizon -> `/api/record/1001` -> HTTP {sec_own.status_code} "
            f"({sec_own.json()['data']['container_id']} | {sec_own.json()['data']['vessel_truck_tracking']})"
        )
        console.print(
            f"[bold green]✓ SECURE Route (IDOR Blocked):[/bold green] Pacific Horizon -> `/api/record/1002` -> "
            f"HTTP {sec_idor.status_code}: {sec_idor.json()['detail']}\n"
        )

        # ------------------------------------------------------------------
        # (e) ECDSA P-256 Shipping Payment Signing & Tamper Detection
        # ------------------------------------------------------------------
        console.rule("[bold cyan](e) ECDSA NIST P-256 Cross-Border Shipping Payment Signing[/bold cyan]")
        pay_resp = client.post(
            "/api/v1/payments/authorize",
            headers={"Authorization": f"Bearer {pacific_token}"},
            json={
                "container_id": "MSCU-908412-7",
                "bill_of_lading": "BOL-SHA-2026-88412",
                "carrier_iban": "NL91ABNA0417164300",
                "shipping_amount_usd": 185000.00,
            },
        ).json()
        sig_valid = db.signer.verify_payment(pay_resp["payload"], pay_resp["signature_b64"])
        tampered_payload = {**pay_resp["payload"], "shipping_amount_usd": 185001.00}
        sig_tampered = db.signer.verify_payment(tampered_payload, pay_resp["signature_b64"])

        console.print(f"[cyan]✓ Payment Authorized:[/cyan] {pay_resp['payment_id']} | Algorithm: {pay_resp['algorithm']}")
        console.print(f"  ECDSA Signature (Base64) : {pay_resp['signature_b64'][:56]}...")
        console.print(f"  Original Payload Verified: [green]{sig_valid}[/green] | $1.00 Amount Tamper Verified: [bold red]{sig_tampered}[/bold red]")
    finally:
        db.close()


if __name__ == "__main__":
    main()
