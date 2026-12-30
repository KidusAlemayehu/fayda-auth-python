import base64
import hashlib
import secrets
from jwcrypto import jwk, jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
import time

def fayda_unique_code_verifier_generator() -> str:
    """Generate a URL-safe base64-encoded code verifier."""
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode('utf-8').rstrip('=')

def fayda_unique_code_challenge_generator(verifier: str) -> str:
    """Generate a code challenge from a verifier using SHA-256."""
    hash_obj = hashlib.sha256(verifier.encode('utf-8'))
    return base64.urlsafe_b64encode(hash_obj.digest()).decode('utf-8').rstrip('=')

def _base64url_int(value: str) -> int:
    return int.from_bytes(base64.urlsafe_b64decode(value + '=' * (-len(value) % 4)), 'big')


def _normalize_rsa_jwk(jwk_data: bytes):
    """Rebuild RSA CRT parameters because some Fayda test JWKS/JWK values are malformed."""
    import json

    raw = json.loads(jwk_data.decode('utf-8'))
    n = _base64url_int(raw['n'])
    e = _base64url_int(raw['e'])
    d = _base64url_int(raw['d'])
    p = _base64url_int(raw['p'])
    q = _base64url_int(raw['q'])
    public = rsa.RSAPublicNumbers(e, n)
    private = rsa.RSAPrivateNumbers(
        p=p,
        q=q,
        d=d,
        dmp1=d % (p - 1),
        dmq1=d % (q - 1),
        iqmp=pow(q, -1, p),
        public_numbers=public,
    ).private_key()
    pem = private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    return jwk.JWK.from_pem(pem)


def fayda_client_assertion_secret_generator(client_id: str, token_url: str, private_key: str) -> str:
    """
    Generate a client assertion JWT using a JWK private key.

    Args:
        client_id: The OAuth client ID.
        token_url: The token endpoint URL.
        private_key: Base64-encoded JWK private key.

    Returns:
        A signed JWT string.
    """
    # Decode base64-encoded JWK
    try:
        jwk_data = base64.b64decode(private_key)
        key = jwk.JWK.from_json(jwk_data.decode('utf-8'))
        if key.key_type != 'RSA':
            raise ValueError("Only RSA keys are supported")
    except Exception as e:
        raise ValueError(f"Failed to parse JWK private key: {str(e)}")

    # Generate JWT claims
    claims = {
        "iss": client_id,
        "aud": token_url,
        "sub": client_id,
        "exp": int(time.time()) + 5 * 60,  # 5 minutes
        "iat": int(time.time())
    }

    # Create and sign JWT
    token = jwt.JWT(header={"alg": "RS256"}, claims=claims)
    try:
        token.make_signed_token(key)
    except ValueError:
        key = _normalize_rsa_jwk(jwk_data)
        token.make_signed_token(key)
    return token.serialize()