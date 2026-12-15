"""
Task 2.3 — Authentication Hashing (Mitigating STRIDE TH-01: Spoofing)
======================================================================
Task 1 Continuity Reference:
  - DFD Data Store: D1 `user_credentials` (Data Zone: 10.10.30.10:5432)
  - Critical Flow : DF-01 (Logistics Partner Auth & MFA Token Issuance)
  - Threat Mitigated: Offline GPU/ASIC password cracking to spoof shippers or admins.

Continuity Link -> Task 3:
  Imported directly by `auth/auth_service.py` to back `login(username, password)`.
"""

from __future__ import annotations

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError


class CredentialHasher:
    """
    Argon2id password hashing engine following OWASP Password Storage Cheat Sheet
    guidelines (Type.ID hybrid mode, 64 MiB RAM, 3 iterations, 4 parallel lanes).
    """

    def __init__(
        self,
        time_cost: int = 3,
        memory_cost: int = 65536,  # 64 MiB
        parallelism: int = 4,
        hash_len: int = 32,
        salt_len: int = 16,
    ) -> None:
        self._hasher = PasswordHasher(
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            hash_len=hash_len,
            salt_len=salt_len,
            type=Type.ID,
        )

    def hash_password(self, plaintext_password: str) -> str:
        """Hash a logistics partner password with a unique 128-bit cryptographic salt using Argon2id."""
        if not plaintext_password or len(plaintext_password) < 8:
            raise ValueError("Password must be at least 8 characters long.")
        return self._hasher.hash(plaintext_password)

    def verify_password(self, stored_hash: str, candidate_password: str) -> bool:
        """Verify a candidate password against a stored Argon2id PHC string safely."""
        if not candidate_password or not stored_hash:
            return False
        try:
            return bool(self._hasher.verify(stored_hash, candidate_password))
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False

    def needs_rehash(self, stored_hash: str) -> bool:
        """Check whether stored parameters should be upgraded upon next partner login."""
        return self._hasher.check_needs_rehash(stored_hash)


if __name__ == "__main__":
    hasher = CredentialHasher()
    sample_pw = "CargoVault#Freight!2026"
    phc = hasher.hash_password(sample_pw)
    print("=== Task 2.3: Argon2id Credential Hashing (user_credentials) ===")
    print("Argon2id PHC Hash :", phc)
    print("Valid Password    :", hasher.verify_password(phc, sample_pw))
    print("Wrong Password    :", hasher.verify_password(phc, "WrongPassword!"))
