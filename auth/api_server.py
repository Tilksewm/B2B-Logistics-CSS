"""
CargoVault B2B Logistics Portal — FastAPI Application Server (Tasks 1–3)
========================================================================
Exposes the exact DFD endpoints across Application Zone (`10.10.20.10-20:8443`):
  - POST /api/v1/auth/login            (DF-01: Argon2id + pyotp TOTP -> HS256 JWT)
  - GET  /api/record/vulnerable/{id}   (DF-02: Vulnerable IDOR demonstration)
  - GET  /api/record/{id}              (DF-02: Secure ownership check + AES-256-GCM)
  - POST /api/v1/payments/authorize    (DF-03: ECDSA P-256 signed shipping payment)
  - GET  /api/v1/admin/audit-logs      (DF-02: @require_role("Admin") RBAC route)
  - GET  /api/v1/support/tickets       (Masked customs tickets @require_role("Support", "Admin"))
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel, Field

from auth.auth_service import AuthenticationError, AuthorizationError, AuthService
from auth.database import LogisticsPortalDatabase, SeedUserSecrets
from auth.records_service import CustomsAndPaymentService, RecordNotFoundError


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)
    totp_code: Optional[str] = Field(default=None, min_length=6, max_length=8)


class ShippingPaymentRequest(BaseModel):
    container_id: str = Field(..., min_length=5, max_length=32)
    bill_of_lading: str = Field(..., min_length=5, max_length=48)
    carrier_iban: str = Field(..., min_length=10, max_length=34)
    shipping_amount_usd: float = Field(..., gt=0, le=5_000_000)


def create_app(db_path: str = ":memory:") -> tuple[FastAPI, LogisticsPortalDatabase, AuthService, SeedUserSecrets]:
    """Application factory creating a unified B2B Logistics Portal FastAPI instance."""
    db = LogisticsPortalDatabase(db_path=db_path)
    secrets_bundle = db.seed_demo_data()
    auth_service = AuthService(db=db)
    logistics_service = CustomsAndPaymentService(db=db)

    app = FastAPI(
        title="CargoVault B2B Logistics & Supply Chain Security API",
        version="1.0.0",
        description="Unified implementation of Task 1 DFD, Task 2 Crypto, and Task 3 IAM/RBAC/IDOR controls.",
    )

    def get_current_user(authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing or malformed Bearer Authorization header.",
            )
        token = authorization.split(" ", 1)[1].strip()
        try:
            return auth_service.verify_jwt(token)
        except AuthenticationError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    @app.post("/api/v1/auth/login")
    def login_endpoint(req: LoginRequest) -> Dict[str, Any]:
        try:
            return auth_service.login(req.username, req.password, req.totp_code)
        except AuthenticationError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    @app.get("/api/record/vulnerable/{record_id}")
    def get_record_vulnerable_endpoint(
        record_id: int,
        current_user: Dict[str, Any] = Depends(get_current_user),
    ) -> Dict[str, Any]:
        _ = current_user  # Authenticated, yet fails to check shipper ownership!
        try:
            return logistics_service.get_record_vulnerable(record_id)
        except RecordNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    @app.get("/api/record/{record_id}")
    def get_record_secure_endpoint(
        record_id: int,
        current_user: Dict[str, Any] = Depends(get_current_user),
    ) -> Dict[str, Any]:
        try:
            return logistics_service.get_record_secure(record_id, current_user)
        except RecordNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except AuthorizationError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    @app.post("/api/v1/payments/authorize")
    def authorize_payment_endpoint(
        req: ShippingPaymentRequest,
        current_user: Dict[str, Any] = Depends(get_current_user),
    ) -> Dict[str, Any]:
        try:
            return logistics_service.authorize_shipping_payment(
                current_user=current_user,
                container_id=req.container_id,
                bill_of_lading=req.bill_of_lading,
                carrier_iban=req.carrier_iban,
                shipping_amount_usd=req.shipping_amount_usd,
            )
        except AuthorizationError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    @app.get("/api/v1/admin/audit-logs")
    def admin_audit_logs_endpoint(
        current_user: Dict[str, Any] = Depends(get_current_user),
    ) -> Dict[str, Any]:
        try:
            return logistics_service.get_admin_audit_logs(current_user=current_user)
        except AuthorizationError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    @app.get("/api/v1/support/tickets")
    def support_tickets_endpoint(
        current_user: Dict[str, Any] = Depends(get_current_user),
    ) -> Dict[str, Any]:
        try:
            return logistics_service.get_support_ticket_summary(current_user=current_user)
        except AuthorizationError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    return app, db, auth_service, secrets_bundle


app, _, _, _ = create_app()
