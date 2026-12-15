"""
CargoVault B2B Logistics & Supply Chain Portal — Task 3 IAM & API Security
Integrates Task 2's Argon2id, AES-256-GCM, and ECDSA P-256 modules with:
  - HS256 JWT login & strict `alg:none` prevention
  - pyotp TOTP Multi-Factor Authentication
  - RBAC (`Customer`, `Support`, `Admin`) & `@require_role`
  - IDOR prevention on `GET /api/record/{id}` (customs paperwork & container tracking)
"""

from auth.auth_service import (
    AuthenticationError,
    AuthorizationError,
    AuthService,
    Role,
    require_role,
)
from auth.database import LogisticsPortalDatabase
from auth.records_service import (
    CustomsAndPaymentService,
    RecordNotFoundError,
    get_record_secure,
    get_record_vulnerable,
)

__all__ = [
    "AuthService",
    "AuthenticationError",
    "AuthorizationError",
    "CustomsAndPaymentService",
    "LogisticsPortalDatabase",
    "RecordNotFoundError",
    "Role",
    "get_record_secure",
    "get_record_vulnerable",
    "require_role",
]
