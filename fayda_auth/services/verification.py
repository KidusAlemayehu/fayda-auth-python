"""Signature and claim checks for tokens returned by Fayda eSignet."""

import threading
import time
from typing import Any, Dict, Iterable, Optional, Tuple

import jwt
import requests

from ..exceptions import FaydaAuthError

ALLOWED_ALGORITHMS = ("RS256", "PS256", "ES256")
ALGORITHM_KEY_TYPES = {"RS256": "RSA", "PS256": "RSA", "ES256": "EC"}
DEFAULT_CLOCK_SKEW = 60
DEFAULT_JWKS_CACHE_TTL = 3600
MIN_JWKS_REFRESH_INTERVAL = 10


class TokenVerificationError(FaydaAuthError):
    """Raised when a token from eSignet fails signature or claim checks."""

    def __init__(self, message: str):
        super().__init__(message, 401)


class JWKSCache:
    """Fetch and cache signing keys, refreshing for rotation-lagging tokens."""

    def __init__(
        self,
        issuer: str,
        jwks_url: Optional[str] = None,
        session: Optional[requests.Session] = None,
        ttl: float = DEFAULT_JWKS_CACHE_TTL,
        min_refresh_interval: float = MIN_JWKS_REFRESH_INTERVAL,
        timeout: float = 10,
        clock=time.monotonic,
    ):
        self.issuer = issuer
        self.jwks_url = jwks_url
        self.session = session or requests.Session()
        self.ttl = ttl
        self.min_refresh_interval = min_refresh_interval
        self.timeout = timeout
        self.clock = clock
        self._lock = threading.Lock()
        self._keys: Optional[Dict[str, Tuple[jwt.PyJWK, Dict[str, Any]]]] = None
        self._fetched_at = 0.0
        self._last_attempt = float("-inf")
        self._last_unknown_kid_attempt = float("-inf")

    def get_key(self, kid: Optional[str]) -> Tuple[jwt.PyJWK, Dict[str, Any]]:
        with self._lock:
            now = self.clock()
            refreshed = False
            expired = self._keys is None or now - self._fetched_at > self.ttl
            if expired and now - self._last_attempt >= self.min_refresh_interval:
                refreshed = True
                try:
                    self._refresh()
                except TokenVerificationError:
                    if self._keys is None:
                        raise

            key = self._find(kid)
            if key is not None:
                return key

            now = self.clock()
            if not refreshed and now - self._last_unknown_kid_attempt >= self.min_refresh_interval:
                self._last_unknown_kid_attempt = now
                self._refresh()
                key = self._find(kid)
                if key is not None:
                    return key
            raise TokenVerificationError(f"No signing key found for kid {kid!r}")

    def _find(self, kid: Optional[str]):
        keys = self._keys or {}
        if not kid:
            return next(iter(keys.values())) if len(keys) == 1 else None
        return keys.get(kid)

    def _get_json(self, url: str) -> Dict[str, Any]:
        try:
            response = self.session.get(
                url,
                headers={"Accept": "application/json"},
                timeout=self.timeout,
                verify=True,
            )
        except requests.RequestException as exc:
            raise TokenVerificationError(f"Failed to fetch {url}: {exc}") from exc
        if response.status_code != 200:
            raise TokenVerificationError(f"{url} returned status {response.status_code}")
        try:
            data = response.json()
        except ValueError as exc:
            raise TokenVerificationError(f"{url} did not return JSON") from exc
        if not isinstance(data, dict):
            raise TokenVerificationError(f"{url} did not return a JSON object")
        return data

    def _discover_jwks_url(self) -> str:
        discovery_url = self.issuer.rstrip("/") + "/.well-known/openid-configuration"
        document = self._get_json(discovery_url)
        if document.get("issuer") != self.issuer:
            raise TokenVerificationError(
                f"Discovery document issuer {document.get('issuer')!r} "
                f"does not match configured issuer {self.issuer!r}"
            )
        jwks_uri = document.get("jwks_uri")
        if not isinstance(jwks_uri, str) or not jwks_uri:
            raise TokenVerificationError("Discovery document has no jwks_uri")
        return jwks_uri

    def _refresh(self) -> None:
        self._last_attempt = self.clock()
        if not self.jwks_url:
            self.jwks_url = self._discover_jwks_url()
        document = self._get_json(self.jwks_url)
        keys: Dict[str, Tuple[jwt.PyJWK, Dict[str, Any]]] = {}
        raw_keys = document.get("keys", [])
        if isinstance(raw_keys, list):
            for raw in raw_keys:
                if not isinstance(raw, dict) or raw.get("use", "sig") != "sig":
                    continue
                if raw.get("kty") not in ("RSA", "EC"):
                    continue
                try:
                    key = jwt.PyJWK(raw)
                except (jwt.PyJWKError, jwt.InvalidKeyError):
                    continue
                kid = raw.get("kid")
                if isinstance(kid, str) and kid:
                    keys[kid] = (key, raw)
        if not keys:
            raise TokenVerificationError("JWKS contains no usable signing keys")
        self._keys = keys
        self._fetched_at = self.clock()


class TokenVerifier:
    """Verify ID tokens and signed userinfo responses from eSignet."""

    def __init__(
        self,
        issuer: str,
        client_id: str,
        jwks_url: Optional[str] = None,
        userinfo_jwks_url: Optional[str] = None,
        clock_skew: int = DEFAULT_CLOCK_SKEW,
        allowed_algorithms: Iterable[str] = ALLOWED_ALGORITHMS,
        session: Optional[requests.Session] = None,
        cache_ttl: float = DEFAULT_JWKS_CACHE_TTL,
    ):
        if not issuer:
            raise FaydaAuthError("Token verifier: issuer is required", 500)
        if not client_id:
            raise FaydaAuthError("Token verifier: client_id is required", 500)
        algorithms = tuple(allowed_algorithms)
        if not algorithms or any(alg not in ALLOWED_ALGORITHMS for alg in algorithms):
            raise FaydaAuthError("Token verifier: only RS256, PS256 and ES256 are allowed", 500)
        if clock_skew < 0:
            raise FaydaAuthError("Token verifier: clock_skew cannot be negative", 500)

        self.issuer = issuer
        self.client_id = client_id
        self.clock_skew = clock_skew
        self.allowed_algorithms = algorithms
        self.id_token_keys = JWKSCache(issuer, jwks_url, session=session, ttl=cache_ttl)
        if userinfo_jwks_url and userinfo_jwks_url != jwks_url:
            self.userinfo_keys = JWKSCache(issuer, userinfo_jwks_url, session=session, ttl=cache_ttl)
        else:
            self.userinfo_keys = self.id_token_keys

    def verify_id_token(self, token: Optional[str], nonce: Optional[str]) -> Dict[str, Any]:
        """Validate signature, issuer, audience, time claims, and nonce."""
        if not token:
            raise TokenVerificationError("ID token is missing from the token response")
        if not nonce:
            raise TokenVerificationError("Expected nonce is missing from the session")

        claims = self._decode(
            token,
            self.id_token_keys,
            "ID token",
            audience=self.client_id,
            issuer=self.issuer,
            options={"require": ["iss", "aud", "sub", "exp", "iat"]},
        )
        audience = claims.get("aud")
        if isinstance(audience, list) and len(audience) > 1 and claims.get("azp") != self.client_id:
            raise TokenVerificationError("Invalid ID token: azp does not match client ID")
        if claims.get("nonce") != nonce:
            raise TokenVerificationError("Invalid ID token: nonce does not match")
        return claims

    def verify_userinfo(self, token: Optional[str], expected_subject: Optional[str]) -> Dict[str, Any]:
        """Validate signed userinfo and bind its subject to the ID token."""
        token = (token or "").strip()
        if token.count(".") == 4:
            raise TokenVerificationError("Encrypted (JWE) userinfo responses are not supported")

        claims = self._decode(
            token,
            self.userinfo_keys,
            "userinfo response",
            options={"verify_aud": False, "verify_iss": False},
        )
        if "iss" in claims and claims["iss"] != self.issuer:
            raise TokenVerificationError("Invalid userinfo response: issuer does not match")
        if "aud" in claims:
            audience = claims["aud"]
            audiences = audience if isinstance(audience, list) else [audience]
            if self.client_id not in audiences:
                raise TokenVerificationError("Invalid userinfo response: audience does not match client ID")
        if not expected_subject or claims.get("sub") != expected_subject:
            raise TokenVerificationError("Invalid userinfo response: sub does not match the ID token")
        return claims

    def _decode(self, token: str, cache: JWKSCache, label: str, **kwargs) -> Dict[str, Any]:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise TokenVerificationError(f"Invalid {label}: {exc}") from exc

        algorithm = header.get("alg")
        if algorithm not in self.allowed_algorithms:
            raise TokenVerificationError(f"Invalid {label}: algorithm {algorithm!r} is not allowed")
        key, raw_key = cache.get_key(header.get("kid"))
        if raw_key.get("alg") and raw_key["alg"] != algorithm:
            raise TokenVerificationError(
                f"Invalid {label}: key is for {raw_key['alg']}, token uses {algorithm}"
            )
        if raw_key.get("kty") != ALGORITHM_KEY_TYPES[algorithm]:
            raise TokenVerificationError(f"Invalid {label}: key type does not match algorithm {algorithm}")
        try:
            claims = jwt.decode(
                token,
                key.key,
                algorithms=[algorithm],
                leeway=self.clock_skew,
                **kwargs,
            )
        except jwt.PyJWTError as exc:
            raise TokenVerificationError(f"Invalid {label}: {exc}") from exc

        issued_at = claims.get("iat")
        if isinstance(issued_at, (int, float)) and issued_at > time.time() + self.clock_skew:
            raise TokenVerificationError(f"Invalid {label}: issued in the future")
        return claims
