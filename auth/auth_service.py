"""
Task 3.1, 3.2 & 3.3 — Secure Login, HS256 JWT, TOTP MFA & RBAC
===============================================================
Task 1 & 2 Continuity Links:
  - Uses Task 2 `CredentialHasher` (Argon2id) to verify passwords against `D1: user_credentials`.
  - Uses Task 2 AES-256-GCM to unwrap encrypted TOTP seeds from `D1: user_credentials`.
  - Mitigates STRIDE TH-01 (Spoofing) via Argon2id + pyotp TOTP + strict HS256 JWT validation.
  - Mitigates STRIDE TH-06 (Elevation of Privilege) via `Role` enum + `@require_role("Admin")`.
"""

from __future__ import annotations

import datetime
import functools
import inspect
import secrets
import uuid
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, Optional

import jwt
import pyotp
import qrcode

from auth.database import LogisticsPortalDatabase

class Role(str, Enum):
    """Three least-privilege roles in the B2B Logistics Portal (Task 3.3)."""
    CUSTOMER = "Customer"  # Freight Shipper / Importer-Exporter company
    SUPPORT = "Support"    # Customs Operations Support Coordinator
    ADMIN = "Admin"        # Supply Chain Security & Compliance Administrator


class AuthenticationError(Exception):
    """Raised when credentials, TOTP MFA code, or JWT validation fails (HTTP 401)."""


class AuthorizationError(Exception):
    """Raised when an authenticated principal lacks required role or ownership (HTTP 403)."""


class AuthService:
    """
    Task 3.1 (`login`), Task 3.2 (`pyotp` TOTP MFA),
    and Task 3.3 JWT verification for RBAC.
    """

    def __init__(
        self,
        db: LogisticsPortalDatabase,
        jwt_secret: Optional[str] = None,
        issuer: str = "https://api.cargovault.internal",
        audience: str = "cargovault-logistics-api-v1",
        token_ttl_minutes: int = 30,
    ) -> None:
        self.db = db
        self._jwt_secret = jwt_secret or secrets.token_urlsafe(48)
        self.issuer = issuer
        self.audience = audience
        self.token_ttl_minutes = token_ttl_minutes

    def login(
        self,
        username: str,
        password: str,
        totp_code: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Task 3.1 + 3.2: Authenticate logistics partner via Task 2 Argon2id + pyotp TOTP MFA
        and issue a short-lived HS256-signed JWT.
        """
        user = self.db.get_user_by_username(username)
        if not user:
            self.db.log_audit_event(
                None, None, "LOGIN_ATTEMPT", "/api/v1/auth/login", "DENIED", f"Unknown username '{username}'"
            )
            raise AuthenticationError("Invalid username, password, or MFA code.")

        # 1. Verify password using Task 2 Argon2id CredentialHasher
        if not self.db.hasher.verify_password(user["password_hash"], password):
            self.db.log_audit_event(
                user["user_id"], user["role"], "LOGIN_ATTEMPT", "/api/v1/auth/login", "DENIED", "Argon2id password mismatch"
            )
            raise AuthenticationError("Invalid username, password, or MFA code.")

        # 2. Task 3.2: Verify 6-digit TOTP code via pyotp
        if user["mfa_enabled"]:
            if not totp_code:
                self.db.log_audit_event(
                    user["user_id"], user["role"], "MFA_CHALLENGE", "/api/v1/auth/login", "DENIED", "Missing TOTP code"
                )
                raise AuthenticationError("TOTP multi-factor authentication code is required.")

            totp_secret = self.db.decrypt_totp_secret(
                user["user_id"], user["totp_nonce_b64"], user["totp_secret_enc_b64"]
            )
            totp = pyotp.TOTP(totp_secret)
            if not totp.verify(str(totp_code).strip(), valid_window=1):
                self.db.log_audit_event(
                    user["user_id"], user["role"], "MFA_VERIFY", "/api/v1/auth/login", "DENIED", "Invalid TOTP MFA code"
                )
                raise AuthenticationError("Invalid username, password, or MFA code.")

        # 3. Issue HS256 JWT
        now = datetime.datetime.now(datetime.timezone.utc)
        exp = now + datetime.timedelta(minutes=self.token_ttl_minutes)
        claims = {
            "sub": user["user_id"],
            "username": user["username"],
            "role": user["role"],
            "mfa_verified": True,
            "iss": self.issuer,
            "aud": self.audience,
            "iat": int(now.timestamp()),
            "exp": int(exp.timestamp()),
            "jti": str(uuid.uuid4()),
        }
        access_token = jwt.encode(claims, self._jwt_secret, algorithm="HS256")

        self.db.log_audit_event(
            user["user_id"], user["role"], "LOGIN_SUCCESS", "/api/v1/auth/login", "ALLOWED", "Argon2id + TOTP verified; HS256 JWT issued"
        )
        return {
            "access_token": access_token,
            # OAuth2 RFC 6750 bearer scheme label (not a hardcoded secret)
            "token_type": "Bearer",  # nosec B105
            "expires_in": self.token_ttl_minutes * 60,
            "user_id": user["user_id"],
            "role": user["role"],
        }

    def verify_jwt(self, token: str) -> Dict[str, Any]:
        """
        Task 3.1 Security Rule:
        Decode and verify JWT strictly pinning `algorithms=["HS256"]`.
        Explicitly rejects "alg": "none", algorithm confusion, and expired tokens.
        """
        try:
            payload = jwt.decode(
                token,
                self._jwt_secret,
                algorithms=["HS256"],
                audience=self.audience,
                issuer=self.issuer,
                options={"require": ["sub", "role", "exp", "iat", "iss", "aud"]},
            )
            return payload
        except jwt.PyJWTError as exc:
            raise AuthenticationError(f"JWT validation failed: {exc}") from exc

    def generate_totp_provisioning_qr(self, username: str, totp_secret: str, output_png: Path) -> str:
        """Generate an otpauth:// URI and QR code PNG for logistics authenticator onboarding."""
        uri = pyotp.TOTP(totp_secret).provisioning_uri(name=username, issuer_name="CargoVault Logistics Portal")
        output_png.parent.mkdir(parents=True, exist_ok=True)
        img = qrcode.make(uri)
        img.save(output_png)
        return uri


def _extract_current_user(args: tuple[Any, ...], kwargs: Dict[str, Any]) -> Dict[str, Any]:
    """Locate `current_user` dict from bound function arguments (service & FastAPI routes)."""
    if "current_user" in kwargs and isinstance(kwargs["current_user"], dict):
        return kwargs["current_user"]
    for arg in args:
        if isinstance(arg, dict) and "sub" in arg and "role" in arg:
            return arg
    raise AuthenticationError("Authenticated `current_user` context missing.")


def require_role(*allowed_roles: str) -> Callable[..., Any]:
    """
    Task 3.3: RBAC Enforcement Decorator (Mitigates STRIDE TH-06: Elevation of Privilege).
    Usage:
        @require_role("Admin")
        def get_admin_audit_logs(current_user: dict, ...): ...
    """
    normalized_roles = {r.value if isinstance(r, Role) else str(r) for r in allowed_roles}

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(func):
            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                user = _extract_current_user(args, kwargs)
                role = user.get("role")
                if role not in normalized_roles:
                    raise AuthorizationError(
                        f"Access denied: role '{role}' lacks required permission {sorted(normalized_roles)}."
                    )
                return await func(*args, **kwargs)

            return async_wrapper

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            user = _extract_current_user(args, kwargs)
            role = user.get("role")
            if role not in normalized_roles:
                raise AuthorizationError(
                    f"Access denied: role '{role}' lacks required permission {sorted(normalized_roles)}."
                )
            return func(*args, **kwargs)

        return sync_wrapper

    return decorator
