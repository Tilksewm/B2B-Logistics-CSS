"""
Task 2.2 — Data in Transit Encryption (Mitigating STRIDE TH-02: Tampering)
===========================================================================
Task 1 Continuity Reference:
  - DFD Endpoints : POST /api/v1/payments/authorize (DF-03)
                    GET  /api/record/{id} (DF-02)
  - Trust Boundary: Untrusted External -> TB-1 (DMZ NGINX Gateway 172.16.10.10:443)
                    -> TB-2 (App Tier 10.10.20.20:8443)
  - Threat Mitigated: MitM tampering of vessel GPS routing, customs paperwork, or
                      freight payment destinations, plus TLS downgrade attacks.
"""

from __future__ import annotations

import datetime
import ipaddress
import json
import socket
import ssl
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


@dataclass(frozen=True)
class TLS13Config:
    """Enforces TLS 1.3 exclusively (disabling TLS 1.0, 1.1, and 1.2)."""

    host: str = "127.0.0.1"
    min_version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_3
    max_version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_3


def generate_ephemeral_pki(output_dir: Path) -> Tuple[Path, Path, Path]:
    """
    Generate an internal Root CA and an ECDSA P-256 leaf certificate for
    `api.cargovault.internal` / `127.0.0.1` for live TLS 1.3 verification.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CargoVault B2B Logistics Security"),
            x509.NameAttribute(NameOID.COMMON_NAME, "CargoVault Internal Root CA"),
        ]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    srv_key = ec.generate_private_key(ec.SECP256R1())
    srv_name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CargoVault Logistics Portal"),
            x509.NameAttribute(NameOID.COMMON_NAME, "api.cargovault.internal"),
        ]
    )
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName("api.cargovault.internal"),
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            x509.IPAddress(ipaddress.ip_address("172.16.10.10")),
            x509.IPAddress(ipaddress.ip_address("10.10.20.10")),
        ]
    )
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(san, critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    ca_cert_path = output_dir / "cargovault_root_ca.pem"
    srv_cert_path = output_dir / "cargovault_api_cert.pem"
    srv_key_path = output_dir / "cargovault_api_key.pem"

    ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    srv_cert_path.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    srv_key_path.write_bytes(
        srv_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return ca_cert_path, srv_cert_path, srv_key_path


def create_tls13_server_context(cert_path: Path, key_path: Path) -> ssl.SSLContext:
    """Build an SSLContext hardened to accept TLS 1.3 connections ONLY."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return ctx


def create_tls13_client_context(ca_cert_path: Path) -> ssl.SSLContext:
    """Build a verifying TLS 1.3 client context trusting our internal Root CA."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(ca_cert_path))
    return ctx


def run_tls13_verification_demo() -> Dict[str, Any]:
    """
    Launch an ephemeral TLS 1.3 server protecting `POST /api/v1/payments/authorize`,
    execute a verified TLS 1.3 client exchange, and prove TLS 1.2 downgrade fails.
    """
    with tempfile.TemporaryDirectory() as tmp:
        ca_cert, srv_cert, srv_key = generate_ephemeral_pki(Path(tmp))
        srv_ctx = create_tls13_server_context(srv_cert, srv_key)

        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        port = listener.getsockname()[1]

        def serve_connections() -> None:
            for _ in range(2):
                try:
                    raw_conn, _ = listener.accept()
                except OSError:
                    break
                try:
                    with srv_ctx.wrap_socket(raw_conn, server_side=True) as tls_conn:
                        request_bytes = tls_conn.recv(4096)
                        if request_bytes:
                            response = (
                                "HTTP/1.1 200 OK\r\n"
                                "Content-Type: application/json\r\n"
                                "Strict-Transport-Security: max-age=63072000; includeSubDomains\r\n\r\n"
                                '{"status":"TLS13_VERIFIED","endpoint":"/api/v1/payments/authorize"}'
                            ).encode("utf-8")
                            tls_conn.sendall(response)
                except ssl.SSLError:
                    pass
                finally:
                    raw_conn.close()

        server_thread = threading.Thread(target=serve_connections, daemon=True)
        server_thread.start()

        client_ctx = create_tls13_client_context(ca_cert)
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw_sock:
            with client_ctx.wrap_socket(raw_sock, server_hostname="api.cargovault.internal") as tls_sock:
                negotiated_version = tls_sock.version()
                negotiated_cipher = tls_sock.cipher()
                tls_sock.sendall(
                    b"POST /api/v1/payments/authorize HTTP/1.1\r\n"
                    b"Host: api.cargovault.internal\r\n\r\n"
                )
                response_text = tls_sock.recv(4096).decode("utf-8")

        downgrade_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        downgrade_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        downgrade_ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        downgrade_ctx.load_verify_locations(cafile=str(ca_cert))
        downgrade_rejected = False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw_sock2:
                with downgrade_ctx.wrap_socket(raw_sock2, server_hostname="api.cargovault.internal"):
                    pass
        except (ssl.SSLError, ConnectionResetError, OSError):
            downgrade_rejected = True

        listener.close()
        server_thread.join(timeout=2)

        return {
            "protected_endpoint": "POST /api/v1/payments/authorize",
            "negotiated_protocol": negotiated_version,
            "negotiated_cipher_suite": negotiated_cipher,
            "tls12_downgrade_rejected": downgrade_rejected,
            "server_response_snippet": response_text.splitlines()[-1],
        }


if __name__ == "__main__":
    print("=== Task 2.2: TLS 1.3 Data-in-Transit Verification ===")
    print(json.dumps(run_tls13_verification_demo(), indent=2))
