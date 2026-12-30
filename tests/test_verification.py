import base64
import json
import time
import unittest
from urllib.parse import parse_qs, urlparse

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from jwt.algorithms import ECAlgorithm, RSAAlgorithm
from unittest.mock import patch

from fayda_auth.exceptions import FaydaAuthError
from fayda_auth.config.hosts import HostConfigManager
from fayda_auth.handlers.fayda import FaydaOAuthHandler
from fayda_auth.services.verification import TokenVerificationError, TokenVerifier

ISSUER = "https://esignet.test"
CLIENT_ID = "test-client"
NONCE = "test-nonce"
SUBJECT = "user-123"


class SigningKey:
    def __init__(self, kid, kind="RSA"):
        self.kid = kid
        if kind == "RSA":
            self.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            self.algorithm = "RS256"
            public_jwk = json.loads(RSAAlgorithm.to_jwk(self.private.public_key()))
        else:
            self.private = ec.generate_private_key(ec.SECP256R1())
            self.algorithm = "ES256"
            public_jwk = json.loads(ECAlgorithm.to_jwk(self.private.public_key()))
        self.jwk = {**public_jwk, "kid": kid, "alg": self.algorithm, "use": "sig"}

    def sign(self, claims, algorithm=None):
        return jwt.encode(claims, self.private, algorithm=algorithm or self.algorithm, headers={"kid": self.kid})


class FakeResponse:
    def __init__(self, body, status_code=200, text=None):
        self.body = body
        self.status_code = status_code
        self.text = text if text is not None else json.dumps(body)

    def json(self):
        return self.body


class FakeEsignet:
    def __init__(self, keys, discovery_issuer=ISSUER):
        self.keys = list(keys)
        self.discovery_issuer = discovery_issuer
        self.jwks_hits = 0
        self.userinfo_response = None

    def get(self, url, **kwargs):
        if url == ISSUER + "/.well-known/openid-configuration":
            return FakeResponse({"issuer": self.discovery_issuer, "jwks_uri": ISSUER + "/jwks"})
        if url == ISSUER + "/jwks":
            self.jwks_hits += 1
            return FakeResponse({"keys": [key.jwk for key in self.keys]})
        if url == ISSUER + "/userinfo":
            return FakeResponse({}, text=self.userinfo_response)
        return FakeResponse({}, status_code=404)


def id_claims(**updates):
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": SUBJECT,
        "iat": now,
        "exp": now + 300,
        "nonce": NONCE,
    }
    claims.update(updates)
    return claims


def userinfo_claims(**updates):
    claims = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": SUBJECT,
        "iat": int(time.time()),
        "exp": int(time.time()) + 300,
        "name": "Test User",
    }
    claims.update(updates)
    return claims


class TokenVerifierTests(unittest.TestCase):
    def setUp(self):
        self.key = SigningKey("key-1")
        self.other_key = SigningKey("key-1")
        self.esignet = FakeEsignet([self.key])
        self.verifier = TokenVerifier(ISSUER, CLIENT_ID, session=self.esignet)

    def assert_rejected(self, token, nonce=NONCE):
        with self.assertRaises(TokenVerificationError):
            self.verifier.verify_id_token(token, nonce)

    def test_valid_id_token(self):
        claims = self.verifier.verify_id_token(self.key.sign(id_claims()), NONCE)
        self.assertEqual(claims["sub"], SUBJECT)

    def test_tampered_id_token(self):
        token = self.key.sign(id_claims())
        header, payload, signature = token.split(".")
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        data["sub"] = "attacker"
        forged_payload = base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")
        self.assert_rejected(".".join((header, forged_payload, signature)))

    def test_wrong_key(self):
        self.assert_rejected(self.other_key.sign(id_claims()))

    def test_missing_and_expired_claims(self):
        self.assert_rejected(self.key.sign(id_claims(exp=int(time.time()) - 600)))
        self.assert_rejected(self.key.sign({k: v for k, v in id_claims().items() if k != "exp"}))
        self.assert_rejected(self.key.sign({k: v for k, v in id_claims().items() if k != "iat"}))

    def test_future_iat_and_nbf(self):
        self.assert_rejected(self.key.sign(id_claims(iat=int(time.time()) + 600)))
        self.assert_rejected(self.key.sign(id_claims(nbf=int(time.time()) + 600)))

    def test_issuer_audience_and_nonce(self):
        self.assert_rejected(self.key.sign(id_claims(iss="https://evil.example")))
        self.assert_rejected(self.key.sign(id_claims(aud="other-client")))
        self.assert_rejected(self.key.sign(id_claims(nonce="another-login")))
        self.assert_rejected(self.key.sign(id_claims(nonce=None)))
        self.assert_rejected(self.key.sign(id_claims()), nonce=None)

    def test_multiple_audiences_require_matching_azp(self):
        self.assert_rejected(self.key.sign(id_claims(aud=[CLIENT_ID, "other"])))
        valid = self.key.sign(id_claims(aud=[CLIENT_ID, "other"], azp=CLIENT_ID))
        self.verifier.verify_id_token(valid, NONCE)

    def test_only_configured_asymmetric_algorithms_are_accepted(self):
        none_token = jwt.encode(id_claims(), None, algorithm="none", headers={"kid": self.key.kid})
        self.assert_rejected(none_token)
        with self.assertRaises(FaydaAuthError):
            TokenVerifier(ISSUER, CLIENT_ID, allowed_algorithms=("HS256",))
        with self.assertRaises(TokenVerificationError):
            self.verifier._decode(
                self.key.sign(id_claims(), algorithm="PS256"),
                self.verifier.id_token_keys,
                "ID token",
            )

    def test_elliptic_curve_key(self):
        ec_key = SigningKey("ec-key", "EC")
        verifier = TokenVerifier(ISSUER, CLIENT_ID, session=FakeEsignet([ec_key]))
        self.assertEqual(verifier.verify_id_token(ec_key.sign(id_claims()), NONCE)["sub"], SUBJECT)

    def test_discovery_issuer_must_match(self):
        bad = FakeEsignet([self.key], discovery_issuer="https://evil.example")
        verifier = TokenVerifier(ISSUER, CLIENT_ID, session=bad)
        with self.assertRaises(TokenVerificationError):
            verifier.verify_id_token(self.key.sign(id_claims()), NONCE)

    def test_unknown_kid_refreshes_for_rotation(self):
        next_key = SigningKey("key-2")
        verifier = TokenVerifier(ISSUER, CLIENT_ID, session=self.esignet)
        verifier.verify_id_token(self.key.sign(id_claims()), NONCE)
        self.esignet.keys.append(next_key)
        self.assertEqual(verifier.verify_id_token(next_key.sign(id_claims()), NONCE)["sub"], SUBJECT)
        self.assertEqual(self.esignet.jwks_hits, 2)

    def test_valid_userinfo_and_subject_binding(self):
        claims = self.verifier.verify_userinfo(self.key.sign(userinfo_claims()), SUBJECT)
        self.assertEqual(claims["name"], "Test User")
        with self.assertRaises(TokenVerificationError):
            self.verifier.verify_userinfo(self.key.sign(userinfo_claims(sub="attacker")), SUBJECT)

    def test_userinfo_issuer_audience_and_time_checks(self):
        with self.assertRaises(TokenVerificationError):
            self.verifier.verify_userinfo(self.key.sign(userinfo_claims(iss="https://evil.example")), SUBJECT)
        with self.assertRaises(TokenVerificationError):
            self.verifier.verify_userinfo(self.key.sign(userinfo_claims(aud="other-client")), SUBJECT)
        with self.assertRaises(TokenVerificationError):
            self.verifier.verify_userinfo(self.key.sign(userinfo_claims(exp=int(time.time()) - 600)), SUBJECT)

    def test_userinfo_jwe_and_unsigned_json_are_rejected(self):
        with self.assertRaises(TokenVerificationError):
            self.verifier.verify_userinfo("a.b.c.d.e", SUBJECT)
        with self.assertRaises(TokenVerificationError):
            self.verifier.verify_userinfo(json.dumps(userinfo_claims()), SUBJECT)

    def test_userinfo_can_use_a_separate_jwks(self):
        userinfo_key = SigningKey("userinfo-key")
        esignet = FakeEsignet([self.key])
        esignet.get = lambda url, **kwargs: (
            FakeResponse({"issuer": ISSUER, "jwks_uri": ISSUER + "/jwks"})
            if url.endswith("openid-configuration")
            else FakeResponse({"keys": [userinfo_key.jwk]})
        )
        verifier = TokenVerifier(
            ISSUER,
            CLIENT_ID,
            userinfo_jwks_url="https://userinfo.test/jwks",
            session=esignet,
        )
        self.assertEqual(verifier.verify_userinfo(userinfo_key.sign(userinfo_claims()), SUBJECT)["sub"], SUBJECT)

    def test_authorize_nonce_is_saved_and_sent(self):
        from unittest.mock import Mock

        from fayda_auth import FaydaAuth

        redis = Mock()
        auth = FaydaAuth(
            redis_client=redis,
            client_id=CLIENT_ID,
            authorize_url=ISSUER + "/authorize",
            token_url=ISSUER + "/token",
            user_info_url=ISSUER + "/userinfo",
            private_key="dGVzdA==",
            client_assertion_type="test",
            issuer=ISSUER,
            host_configs={"https://app.test": "https://app.test/callback"},
        )
        result = auth.authorize("https://app.test")
        query = parse_qs(urlparse(result["data"]["auth_url"]).query)
        saved_nonce = redis.hmset.call_args.args[1]["nonce"]
        self.assertEqual(query["nonce"], [saved_nonce])

    def test_missing_issuer_fails_setup(self):
        from unittest.mock import Mock

        from fayda_auth import FaydaAuth

        with self.assertRaises(FaydaAuthError):
            FaydaAuth(
                redis_client=Mock(),
                client_id=CLIENT_ID,
                authorize_url=ISSUER + "/authorize",
                token_url=ISSUER + "/token",
                user_info_url=ISSUER + "/userinfo",
                private_key="dGVzdA==",
                client_assertion_type="test",
            )


class FakeRedis:
    def __init__(self):
        self.sessions = {}

    def hmset(self, session_id, values):
        self.sessions[session_id] = {key.encode(): value.encode() for key, value in values.items()}

    def expire(self, session_id, seconds):
        return True

    def hgetall(self, session_id):
        return self.sessions.get(session_id, {})


class HandlerVerificationTests(unittest.TestCase):
    def setUp(self):
        self.key = SigningKey("handler-key")
        self.esignet = FakeEsignet([self.key])
        self.verifier = TokenVerifier(ISSUER, CLIENT_ID, session=self.esignet)
        self.redis = FakeRedis()
        self.handler = FaydaOAuthHandler(
            self.redis,
            CLIENT_ID,
            ISSUER + "/authorize",
            ISSUER + "/token",
            ISSUER + "/userinfo",
            "unused-private-key",
            "unused-assertion-type",
            token_verifier=self.verifier,
        )
        self.host_manager = HostConfigManager({"https://app.test": "https://app.test/callback"})
        self.authorization = self.handler.authorize(self.host_manager, "https://app.test")
        self.session_id = self.authorization["data"]["session_id"]
        self.nonce = parse_qs(urlparse(self.authorization["data"]["auth_url"]).query)["nonce"][0]

    def authenticate(self, id_token_nonce=None, userinfo_token=None):
        id_token = self.key.sign(id_claims(nonce=id_token_nonce or self.nonce))
        if userinfo_token is None:
            userinfo_token = self.key.sign(userinfo_claims())
        with (
            patch(
                "fayda_auth.handlers.fayda.fayda_oauth_get_token",
                return_value={"access_token": "access-token", "id_token": id_token},
            ),
            patch.object(
                self.handler.http_client,
                "get",
                return_value=FakeResponse({}, text=userinfo_token),
            ) as userinfo_request,
        ):
            result = self.handler.authenticate(self.session_id, "auth-code", self.redis.sessions[self.session_id][b"csrf_token"].decode())
        userinfo_request.assert_called_once()
        self.assertEqual(
            userinfo_request.call_args.kwargs["headers"]["Authorization"],
            "Bearer access-token",
        )
        return result

    def test_authorize_authenticate_returns_verified_userinfo(self):
        response = self.authenticate()
        self.assertEqual(response["data"]["sub"], SUBJECT)

    def test_authenticate_rejects_wrong_id_token_nonce(self):
        with self.assertRaises(TokenVerificationError):
            self.authenticate(id_token_nonce="nonce-from-another-login")

    def test_authenticate_rejects_forged_userinfo(self):
        attacker = SigningKey("attacker-key")
        with self.assertRaises(TokenVerificationError):
            self.authenticate(userinfo_token=attacker.sign(userinfo_claims()))

    def test_authenticate_fails_closed_without_verifier(self):
        self.handler.token_verifier = None
        with self.assertRaises(FaydaAuthError):
            self.handler.authenticate(self.session_id, "auth-code", "state")
