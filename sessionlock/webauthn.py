"""WebAuthn/Passkey Device Binding for SessionLock.

Implements cryptographic device binding using WebAuthn Level 2 (CTAP2) 
to eliminate same-context cookie replay attacks. Supports passkeys, 
platform authenticators (Touch ID, Windows Hello), and security keys.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.hazmat.primitives.asymmetric.utils import (
        decode_dss_signature, encode_dss_signature
    )
    CRYPTOGRAPHY_AVAILABLE = True
except ImportError:
    CRYPTOGRAPHY_AVAILABLE = False

try:
    import cbor2
    CBOR_AVAILABLE = True
except ImportError:
    CBOR_AVAILABLE = False


class AuthenticatorAttachment(Enum):
    PLATFORM = "platform"      # Touch ID, Windows Hello, Android biometric
    CROSS_PLATFORM = "cross-platform"  # Security keys (YubiKey, etc.)


class UserVerificationRequirement(Enum):
    REQUIRED = "required"
    PREFERRED = "preferred"
    DISCOURAGED = "discouraged"


@dataclass
class PublicKeyCredentialDescriptor:
    """WebAuthn credential descriptor."""
    id: bytes
    type: str = "public-key"
    transports: List[str] = field(default_factory=list)


@dataclass
class AuthenticatorSelectionCriteria:
    """WebAuthn authenticator selection."""
    authenticator_attachment: Optional[AuthenticatorAttachment] = None
    require_resident_key: bool = False
    resident_key: str = "preferred"  # required, preferred, discouraged
    user_verification: UserVerificationRequirement = UserVerificationRequirement.PREFERRED


@dataclass
class PublicKeyCredentialParameters:
    """WebAuthn key algorithm parameters."""
    type: str = "public-key"
    alg: int = -7  # ES256 (ECDSA w/ SHA-256)


@dataclass
class RegistrationChallenge:
    """WebAuthn registration challenge."""
    challenge: bytes
    rp_id: str
    rp_name: str
    user_id: bytes
    user_name: str
    user_display_name: str
    pub_key_cred_params: List[PublicKeyCredentialParameters]
    timeout: int = 60000
    exclude_credentials: List[PublicKeyCredentialDescriptor] = field(default_factory=list)
    authenticator_selection: AuthenticatorSelectionCriteria = field(default_factory=AuthenticatorSelectionCriteria)
    attestation: str = "none"
    created_at: float = field(default_factory=time.time)
    expires_at: float = field(default_factory=lambda: time.time() + 300)


@dataclass
class AuthenticationChallenge:
    """WebAuthn authentication challenge."""
    challenge: bytes
    rp_id: str
    allow_credentials: List[PublicKeyCredentialDescriptor] = field(default_factory=list)
    user_verification: UserVerificationRequirement = UserVerificationRequirement.PREFERRED
    timeout: int = 60000
    created_at: float = field(default_factory=time.time)
    expires_at: float = field(default_factory=lambda: time.time() + 300)


@dataclass
class RegisteredCredential:
    """Stored registered credential."""
    credential_id: bytes
    public_key: bytes  # COSE-encoded
    sign_count: int
    transports: List[str]
    attestation_type: str
    aaguid: bytes
    user_id: bytes
    created_at: float
    last_used_at: float
    nickname: str = ""
    device_type: str = "unknown"  # platform, security-key, unknown
    attestation_object: Optional[bytes] = None
    client_data_json: Optional[bytes] = None


@dataclass
class WebAuthnResult:
    """Result of WebAuthn operation."""
    success: bool
    credential: Optional[RegisteredCredential] = None
    error: Optional[str] = None
    error_code: Optional[str] = None
    verification_data: Dict[str, Any] = field(default_factory=dict)


class COSEKey:
    """CBOR Object Signing and Encryption (COSE) key handling."""
    
    # COSE Key Common Parameters
    KTY = 1      # Key Type
    ALG = 3      # Algorithm
    CRV = -1     # Curve (for EC2)
    X = -2       # X coordinate
    Y = -3       # Y coordinate
    D = -4       # Private key
    
    # Key Types
    KTY_EC2 = 2   # Elliptic Curve
    KTY_RSA = 3   # RSA
    KTY_OKP = 1   # Octet Key Pair (Ed25519)
    
    # Algorithms
    ALG_ES256 = -7      # ECDSA w/ SHA-256
    ALG_ES384 = -35     # ECDSA w/ SHA-384
    ALG_ES512 = -36     # ECDSA w/ SHA-512
    ALG_RS256 = -257    # RSASSA-PKCS1-v1_5 w/ SHA-256
    ALG_EDDSA = -8      # EdDSA (Ed25519)
    
    # Curves
    CRV_P256 = 1
    CRV_P384 = 2
    CRV_P521 = 3
    CRV_ED25519 = 6
    
    @staticmethod
    def parse_cose_public_key(cose_key: bytes) -> Dict[str, Any]:
        """Parse COSE-encoded public key."""
        if not CBOR_AVAILABLE:
            raise RuntimeError("cbor2 required for COSE parsing")
        return cbor2.loads(cose_key)
    
    @staticmethod
    def cose_to_pem(cose_key: bytes) -> bytes:
        """Convert COSE public key to PEM format."""
        if not CRYPTOGRAPHY_AVAILABLE:
            raise RuntimeError("cryptography required for key conversion")
        
        key_dict = COSEKey.parse_cose_public_key(cose_key)
        kty = key_dict.get(COSEKey.KTY)
        
        if kty == COSEKey.KTY_EC2:
            crv = key_dict.get(COSEKey.CRV)
            x = key_dict.get(COSEKey.X)
            y = key_dict.get(COSEKey.Y)
            
            if crv == COSEKey.CRV_P256:
                curve = ec.SECP256R1()
            elif crv == COSEKey.CRV_P384:
                curve = ec.SECP384R1()
            elif crv == COSEKey.CRV_P521:
                curve = ec.SECP521R1()
            else:
                raise ValueError(f"Unsupported curve: {crv}")
            
            # Reconstruct public key
            public_numbers = ec.EllipticCurvePublicNumbers(
                int.from_bytes(x, "big"),
                int.from_bytes(y, "big"),
                curve
            )
            public_key = public_numbers.public_key()
            
            return public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
        
        elif kty == COSEKey.KTY_OKP:
            crv = key_dict.get(COSEKey.CRV)
            x = key_dict.get(COSEKey.X)
            
            if crv == COSEKey.CRV_ED25519:
                from cryptography.hazmat.primitives.asymmetric import ed25519
                public_key = ed25519.Ed25519PublicKey.from_public_bytes(x)
                return public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo
                )
        
        raise ValueError(f"Unsupported key type: {kty}")


class WebAuthnManager:
    """Manages WebAuthn registration and authentication for device binding."""
    
    def __init__(
        self,
        rp_id: str,
        rp_name: str,
        origin: str,
        store=None,
        require_user_verification: bool = True,
    ):
        if not CRYPTOGRAPHY_AVAILABLE:
            raise RuntimeError("cryptography package required for WebAuthn")
        if not CBOR_AVAILABLE:
            raise RuntimeError("cbor2 package required for WebAuthn")
        
        self.rp_id = rp_id
        self.rp_name = rp_name
        self.origin = origin
        self.store = store
        self.require_user_verification = require_user_verification
        
        # In-memory challenge storage (use Redis in production)
        self._registration_challenges: Dict[str, RegistrationChallenge] = {}
        self._authentication_challenges: Dict[str, AuthenticationChallenge] = {}
    
    def generate_registration_challenge(
        self,
        user_id: str,
        username: str,
        display_name: str,
        exclude_credentials: Optional[List[RegisteredCredential]] = None,
    ) -> Dict[str, Any]:
        """Generate WebAuthn registration options (PublicKeyCredentialCreationOptions)."""
        challenge = secrets.token_bytes(32)
        user_id_bytes = user_id.encode() if isinstance(user_id, str) else user_id
        
        # Build exclude list
        exclude_list = []
        if exclude_credentials:
            for cred in exclude_credentials:
                exclude_list.append(PublicKeyCredentialDescriptor(
                    id=cred.credential_id,
                    transports=cred.transports,
                ))
        
        reg_challenge = RegistrationChallenge(
            challenge=challenge,
            rp_id=self.rp_id,
            rp_name=self.rp_name,
            user_id=user_id_bytes,
            user_name=username,
            user_display_name=display_name,
            pub_key_cred_params=[
                PublicKeyCredentialParameters(alg=-7),   # ES256
                PublicKeyCredentialParameters(alg=-257), # RS256
                PublicKeyCredentialParameters(alg=-8),   # EdDSA
            ],
            exclude_credentials=exclude_list,
            authenticator_selection=AuthenticatorSelectionCriteria(
                authenticator_attachment=None,  # Allow both platform and cross-platform
                require_resident_key=True,
                resident_key="required",
                user_verification=UserVerificationRequirement.REQUIRED
                if self.require_user_verification
                else UserVerificationRequirement.PREFERRED,
            ),
            attestation="direct",
        )
        
        challenge_id = secrets.token_urlsafe(16)
        self._registration_challenges[challenge_id] = reg_challenge
        
        # Return JSON-serializable options for JavaScript
        return {
            "challenge_id": challenge_id,
            "publicKey": {
                "challenge": base64.urlsafe_b64encode(challenge).decode().rstrip("="),
                "rp": {
                    "id": self.rp_id,
                    "name": self.rp_name,
                },
                "user": {
                    "id": base64.urlsafe_b64encode(user_id_bytes).decode().rstrip("="),
                    "name": username,
                    "displayName": display_name,
                },
                "pubKeyCredParams": [
                    {"type": "public-key", "alg": -7},
                    {"type": "public-key", "alg": -257},
                    {"type": "public-key", "alg": -8},
                ],
                "timeout": reg_challenge.timeout,
                "excludeCredentials": [
                    {
                        "type": "public-key",
                        "id": base64.urlsafe_b64encode(d.id).decode().rstrip("="),
                        "transports": d.transports,
                    }
                    for d in exclude_list
                ],
                "authenticatorSelection": {
                    "authenticatorAttachment": "platform",
                    "requireResidentKey": True,
                    "residentKey": "required",
                    "userVerification": "required" if self.require_user_verification else "preferred",
                },
                "attestation": "direct",
            },
        }
    
    def verify_registration_response(
        self,
        challenge_id: str,
        credential_data: Dict[str, Any],
    ) -> WebAuthnResult:
        """Verify WebAuthn registration response (attestation)."""
        reg_challenge = self._registration_challenges.pop(challenge_id, None)
        if not reg_challenge:
            return WebAuthnResult(success=False, error="Challenge expired or invalid", error_code="CHALLENGE_EXPIRED")
        
        if time.time() > reg_challenge.expires_at:
            return WebAuthnResult(success=False, error="Challenge expired", error_code="CHALLENGE_EXPIRED")
        
        try:
            # Parse client data
            client_data_json = base64.urlsafe_b64decode(
                credential_data["response"]["clientDataJSON"] + "=="
            )
            client_data = json.loads(client_data_json)
            
            # Verify challenge
            expected_challenge_b64 = base64.urlsafe_b64encode(reg_challenge.challenge).decode().rstrip("=")
            if client_data.get("challenge") != expected_challenge_b64:
                return WebAuthnResult(success=False, error="Challenge mismatch", error_code="CHALLENGE_MISMATCH")
            
            # Verify origin
            if client_data.get("origin") != self.origin:
                return WebAuthnResult(success=False, error="Origin mismatch", error_code="ORIGIN_MISMATCH")
            
            # Verify type
            if client_data.get("type") != "webauthn.create":
                return WebAuthnResult(success=False, error="Invalid type", error_code="INVALID_TYPE")
            
            # Parse attestation object
            attestation_object = base64.urlsafe_b64decode(
                credential_data["response"]["attestationObject"] + "=="
            )
            attestation = cbor2.loads(attestation_object)
            
            # Extract credential data
            auth_data = attestation.get("authData")
            if not auth_data:
                return WebAuthnResult(success=False, error="Missing authData", error_code="MISSING_AUTH_DATA")
            
            # Parse authenticator data
            cred = self._parse_authenticator_data(auth_data)
            cred.attestation_type = attestation.get("fmt", "none")
            cred.attestation_object = attestation_object
            cred.client_data_json = client_data_json
            
            # Verify attestation (simplified - full verification requires trust anchors)
            # For production, integrate with FIDO Metadata Service
            
            # Store credential
            if self.store:
                self.store.save_credential(reg_challenge.user_id, cred)
            
            return WebAuthnResult(
                success=True,
                credential=cred,
                verification_data={
                    "fmt": cred.attestation_type,
                    "aaguid": cred.aaguid.hex() if cred.aaguid else None,
                }
            )
            
        except Exception as e:
            return WebAuthnResult(success=False, error=str(e), error_code="VERIFICATION_FAILED")
    
    def generate_authentication_challenge(
        self,
        user_id: str,
        allow_credentials: Optional[List[RegisteredCredential]] = None,
    ) -> Dict[str, Any]:
        """Generate WebAuthn authentication options (PublicKeyCredentialRequestOptions)."""
        challenge = secrets.token_bytes(32)
        
        allow_list = []
        if allow_credentials:
            for cred in allow_credentials:
                allow_list.append(PublicKeyCredentialDescriptor(
                    id=cred.credential_id,
                    transports=cred.transports,
                ))
        
        auth_challenge = AuthenticationChallenge(
            challenge=challenge,
            rp_id=self.rp_id,
            allow_credentials=allow_list,
            user_verification=UserVerificationRequirement.REQUIRED
            if self.require_user_verification
            else UserVerificationRequirement.PREFERRED,
        )
        
        challenge_id = secrets.token_urlsafe(16)
        self._authentication_challenges[challenge_id] = auth_challenge
        
        return {
            "challenge_id": challenge_id,
            "publicKey": {
                "challenge": base64.urlsafe_b64encode(challenge).decode().rstrip("="),
                "rpId": self.rp_id,
                "allowCredentials": [
                    {
                        "type": "public-key",
                        "id": base64.urlsafe_b64encode(d.id).decode().rstrip("="),
                        "transports": d.transports,
                    }
                    for d in allow_list
                ],
                "userVerification": "required" if self.require_user_verification else "preferred",
                "timeout": auth_challenge.timeout,
            },
        }
    
    def verify_authentication_response(
        self,
        challenge_id: str,
        credential_data: Dict[str, Any],
        stored_credential: RegisteredCredential,
    ) -> WebAuthnResult:
        """Verify WebAuthn authentication response (assertion)."""
        auth_challenge = self._authentication_challenges.pop(challenge_id, None)
        if not auth_challenge:
            return WebAuthnResult(success=False, error="Challenge expired or invalid", error_code="CHALLENGE_EXPIRED")
        
        if time.time() > auth_challenge.expires_at:
            return WebAuthnResult(success=False, error="Challenge expired", error_code="CHALLENGE_EXPIRED")
        
        try:
            # Parse client data
            client_data_json = base64.urlsafe_b64decode(
                credential_data["response"]["clientDataJSON"] + "=="
            )
            client_data = json.loads(client_data_json)
            
            # Verify challenge
            expected_challenge_b64 = base64.urlsafe_b64encode(auth_challenge.challenge).decode().rstrip("=")
            if client_data.get("challenge") != expected_challenge_b64:
                return WebAuthnResult(success=False, error="Challenge mismatch", error_code="CHALLENGE_MISMATCH")
            
            # Verify origin
            if client_data.get("origin") != self.origin:
                return WebAuthnResult(success=False, error="Origin mismatch", error_code="ORIGIN_MISMATCH")
            
            # Verify type
            if client_data.get("type") != "webauthn.get":
                return WebAuthnResult(success=False, error="Invalid type", error_code="INVALID_TYPE")
            
            # Parse authenticator data
            auth_data = base64.urlsafe_b64decode(
                credential_data["response"]["authenticatorData"] + "=="
            )
            signature = base64.urlsafe_b64decode(
                credential_data["response"]["signature"] + "=="
            )
            
            # Verify credential ID matches
            credential_id = credential_data.get("rawId") or credential_data.get("id")
            if credential_id:
                cred_id_bytes = base64.urlsafe_b64decode(credential_id + "==")
                if cred_id_bytes != stored_credential.credential_id:
                    return WebAuthnResult(success=False, error="Credential ID mismatch", error_code="CREDENTIAL_MISMATCH")
            
            # Verify signature
            verified = self._verify_signature(
                stored_credential.public_key,
                auth_data,
                client_data_json,
                signature,
            )
            
            if not verified:
                return WebAuthnResult(success=False, error="Signature verification failed", error_code="SIGNATURE_FAILED")
            
            # Verify sign count (replay protection)
            sign_count = self._extract_sign_count(auth_data)
            if sign_count <= stored_credential.sign_count:
                return WebAuthnResult(success=False, error="Sign count not increased (replay?)", error_code="REPLAY_DETECTED")
            
            # Update credential
            stored_credential.sign_count = sign_count
            stored_credential.last_used_at = time.time()
            
            if self.store:
                self.store.update_credential(stored_credential)
            
            return WebAuthnResult(
                success=True,
                credential=stored_credential,
                verification_data={
                    "sign_count": sign_count,
                    "user_verified": bool(auth_data[32] & 0x04),  # UV flag
                }
            )
            
        except Exception as e:
            return WebAuthnResult(success=False, error=str(e), error_code="VERIFICATION_FAILED")
    
    def _parse_authenticator_data(self, auth_data: bytes) -> RegisteredCredential:
        """Parse authenticator data from attestation."""
        # RP ID hash (32 bytes)
        rp_id_hash = auth_data[:32]
        
        # Flags (1 byte)
        flags = auth_data[32]
        
        # Sign count (4 bytes, big endian)
        sign_count = int.from_bytes(auth_data[33:37], "big")
        
        # Attested credential data (if AT flag set)
        if flags & 0x40:  # AT flag
            # AAGUID (16 bytes)
            aaguid = auth_data[37:53]
            
            # Credential ID length (2 bytes, big endian)
            cred_id_len = int.from_bytes(auth_data[53:55], "big")
            
            # Credential ID
            cred_id_start = 55
            cred_id_end = cred_id_start + cred_id_len
            credential_id = auth_data[cred_id_start:cred_id_end]
            
            # Credential public key (COSE format)
            public_key = auth_data[cred_id_end:]
        else:
            aaguid = b"\x00" * 16
            credential_id = b""
            public_key = b""
        
        return RegisteredCredential(
            credential_id=credential_id,
            public_key=public_key,
            sign_count=sign_count,
            transports=[],
            attestation_type="",
            aaguid=aaguid,
            user_id=b"",
            created_at=time.time(),
            last_used_at=time.time(),
        )
    
    def _extract_sign_count(self, auth_data: bytes) -> int:
        """Extract sign count from authenticator data."""
        return int.from_bytes(auth_data[33:37], "big")
    
    def _verify_signature(
        self,
        cose_public_key: bytes,
        auth_data: bytes,
        client_data_json: bytes,
        signature: bytes,
    ) -> bool:
        """Verify assertion signature using COSE public key."""
        if not CRYPTOGRAPHY_AVAILABLE:
            return False
        
        try:
            # Parse COSE key
            key_dict = cbor2.loads(cose_public_key)
            kty = key_dict.get(1)  # KTY
            
            # Client data hash
            client_data_hash = hashlib.sha256(client_data_json).digest()
            
            # Signed data = authData || clientDataHash
            signed_data = auth_data + client_data_hash
            
            if kty == 2:  # EC2
                crv = key_dict.get(-1)  # CRV
                x = key_dict.get(-2)    # X
                y = key_dict.get(-3)    # Y
                
                if crv == 1:  # P-256
                    curve = ec.SECP256R1()
                    hash_alg = hashes.SHA256()
                elif crv == 2:  # P-384
                    curve = ec.SECP384R1()
                    hash_alg = hashes.SHA384()
                elif crv == 3:  # P-521
                    curve = ec.SECP521R1()
                    hash_alg = hashes.SHA512()
                else:
                    return False
                
                public_numbers = ec.EllipticCurvePublicNumbers(
                    int.from_bytes(x, "big"),
                    int.from_bytes(y, "big"),
                    curve
                )
                public_key = public_numbers.public_key()
                
                # Verify ECDSA signature
                # Convert raw signature to DER format
                r, s = decode_dss_signature(signature)
                der_signature = encode_dss_signature(r, s)
                
                public_key.verify(der_signature, signed_data, ec.ECDSA(hash_alg))
                return True
                
            elif kty == 1:  # OKP (Ed25519)
                from cryptography.hazmat.primitives.asymmetric import ed25519
                x = key_dict.get(-2)  # X coordinate
                public_key = ed25519.Ed25519PublicKey.from_public_bytes(x)
                public_key.verify(signature, signed_data)
                return True
                
            elif kty == 3:  # RSA
                # RSA verification (less common for WebAuthn)
                n = key_dict.get(-1)  # modulus
                e = key_dict.get(-2)  # exponent
                public_numbers = rsa.RSAPublicNumbers(
                    int.from_bytes(e, "big"),
                    int.from_bytes(n, "big")
                )
                public_key = public_numbers.public_key()
                public_key.verify(
                    signature,
                    signed_data,
                    padding.PKCS1v15(),
                    hashes.SHA256()
                )
                return True
                
        except Exception:
            return False
        
        return False
    
    def get_user_credentials(self, user_id: str) -> List[RegisteredCredential]:
        """Get all registered credentials for a user."""
        if self.store:
            return self.store.get_credentials(user_id)
        return []


class WebAuthnStore:
    """SQLite storage for WebAuthn credentials."""
    
    def __init__(self, database_path: str):
        self.database_path = database_path
        self._init_db()
    
    def _init_db(self):
        import sqlite3
        with sqlite3.connect(self.database_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS webauthn_credentials (
                    credential_id BLOB PRIMARY KEY,
                    user_id BLOB NOT NULL,
                    public_key BLOB NOT NULL,
                    sign_count INTEGER NOT NULL DEFAULT 0,
                    transports TEXT NOT NULL DEFAULT '[]',
                    attestation_type TEXT NOT NULL DEFAULT '',
                    aaguid BLOB NOT NULL,
                    created_at REAL NOT NULL,
                    last_used_at REAL NOT NULL,
                    nickname TEXT NOT NULL DEFAULT '',
                    device_type TEXT NOT NULL DEFAULT 'unknown',
                    attestation_object BLOB,
                    client_data_json BLOB
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_webauthn_user 
                ON webauthn_credentials(user_id)
            """)
    
    def save_credential(self, user_id: bytes, credential: RegisteredCredential) -> bool:
        import sqlite3
        import json
        try:
            with sqlite3.connect(self.database_path) as conn:
                conn.execute("""
                    INSERT INTO webauthn_credentials (
                        credential_id, user_id, public_key, sign_count, transports,
                        attestation_type, aaguid, created_at, last_used_at,
                        nickname, device_type, attestation_object, client_data_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    credential.credential_id,
                    user_id,
                    credential.public_key,
                    credential.sign_count,
                    json.dumps(credential.transports),
                    credential.attestation_type,
                    credential.aaguid,
                    credential.created_at,
                    credential.last_used_at,
                    credential.nickname,
                    credential.device_type,
                    credential.attestation_object,
                    credential.client_data_json,
                ))
            return True
        except Exception:
            return False
    
    def update_credential(self, credential: RegisteredCredential) -> bool:
        import sqlite3
        import json
        try:
            with sqlite3.connect(self.database_path) as conn:
                conn.execute("""
                    UPDATE webauthn_credentials SET
                        sign_count = ?,
                        last_used_at = ?
                    WHERE credential_id = ?
                """, (
                    credential.sign_count,
                    credential.last_used_at,
                    credential.credential_id,
                ))
            return True
        except Exception:
            return False
    
    def get_credential(self, credential_id: bytes) -> Optional[RegisteredCredential]:
        import sqlite3
        import json
        try:
            with sqlite3.connect(self.database_path) as conn:
                conn.row_factory = sqlite3.Row
                row = conn.execute(
                    "SELECT * FROM webauthn_credentials WHERE credential_id = ?",
                    (credential_id,)
                ).fetchone()
            
            if not row:
                return None
            
            return RegisteredCredential(
                credential_id=row["credential_id"],
                public_key=row["public_key"],
                sign_count=row["sign_count"],
                transports=json.loads(row["transports"]),
                attestation_type=row["attestation_type"],
                aaguid=row["aaguid"],
                user_id=row["user_id"],
                created_at=row["created_at"],
                last_used_at=row["last_used_at"],
                nickname=row["nickname"],
                device_type=row["device_type"],
                attestation_object=row["attestation_object"],
                client_data_json=row["client_data_json"],
            )
        except Exception:
            return None
    
    def get_credentials(self, user_id: bytes) -> List[RegisteredCredential]:
        import sqlite3
        import json
        try:
            with sqlite3.connect(self.database_path) as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    "SELECT * FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at DESC",
                    (user_id,)
                ).fetchall()
            
            credentials = []
            for row in rows:
                credentials.append(RegisteredCredential(
                    credential_id=row["credential_id"],
                    public_key=row["public_key"],
                    sign_count=row["sign_count"],
                    transports=json.loads(row["transports"]),
                    attestation_type=row["attestation_type"],
                    aaguid=row["aaguid"],
                    user_id=row["user_id"],
                    created_at=row["created_at"],
                    last_used_at=row["last_used_at"],
                    nickname=row["nickname"],
                    device_type=row["device_type"],
                    attestation_object=row["attestation_object"],
                    client_data_json=row["client_data_json"],
                ))
            return credentials
        except Exception:
            return []
    
    def delete_credential(self, credential_id: bytes) -> bool:
        import sqlite3
        try:
            with sqlite3.connect(self.database_path) as conn:
                conn.execute(
                    "DELETE FROM webauthn_credentials WHERE credential_id = ?",
                    (credential_id,)
                )
            return True
        except Exception:
            return False