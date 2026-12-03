import base64
import json
import hashlib
import time
import unittest

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from common.oidc import IdTokenError, make_pkce_pair, new_nonce
from tests.helpers import FakeGoogle

NONCE = "nonce-da-conexao"


class IdTokenValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.google = FakeGoogle()
        cls.verifier = cls.google.verifier()

    def assertRejected(self, token, reason, nonce=NONCE):
        with self.assertRaises(IdTokenError) as ctx:
            self.verifier.verify(token, nonce)
        self.assertIn(reason, str(ctx.exception))

    def test_valid_token_returns_identity(self):
        identity = self.verifier.verify(
            self.google.issue(NONCE, email="Alice@Example.com", sub="1234"), NONCE
        )
        self.assertEqual(identity.google_sub, "1234")
        self.assertEqual(identity.email, "alice@example.com")
        self.assertEqual(identity.name, "Alice")

    def test_both_google_issuers_are_accepted_and_others_rejected(self):
        for issuer in ("accounts.google.com", "https://accounts.google.com"):
            with self.subTest(issuer=issuer):
                self.verifier.verify(self.google.issue(NONCE, iss=issuer), NONCE)
        self.assertRejected(self.google.issue(NONCE, iss="https://evil.example"), "iss")

    def test_signature_is_checked_against_jwks(self):
        attacker = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        # Same kid as Google's key, different private key.
        self.assertRejected(self.google.issue(NONCE, key=attacker), "assinatura")
        # Unknown kid: not in the JWKS at all.
        self.assertRejected(self.google.issue(NONCE, key=attacker, kid="forjado"), "kid")

    def test_alg_none_and_hs256_are_rejected(self):
        claims = jwt.decode(self.google.issue(NONCE), options={"verify_signature": False})
        header = base64.urlsafe_b64encode(b'{"alg":"none","kid":"google-test-key"}').rstrip(b"=")
        body = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=")
        none_token = (header + b"." + body + b".").decode()
        self.assertRejected(none_token, "inválido")
        hs_token = jwt.encode(claims, "segredo", algorithm="HS256", headers={"kid": "google-test-key"})
        self.assertRejected(hs_token, "inválido")

    def test_exp_aud_and_iat_are_enforced(self):
        now = int(time.time())
        self.assertRejected(self.google.issue(NONCE, iat=now - 7200, exp=now - 3600), "expirado")
        self.assertRejected(self.google.issue(NONCE, aud="outro-app.apps.googleusercontent.com"), "aud")
        self.assertRejected(self.google.issue(NONCE, iat=now - 3000), "antigo")
        self.assertRejected(self.google.issue(NONCE, iat=now + 600), "futuro")
        self.assertRejected(self.google.issue(NONCE, iat=None), "iat")

    def test_nonce_must_match_the_server_challenge(self):
        self.assertRejected(self.google.issue("nonce-de-outra-conexao"), "nonce")
        self.assertRejected(self.google.issue(None), "nonce")

    def test_email_requires_email_verified(self):
        self.assertRejected(self.google.issue(NONCE, email_verified=False), "email_verified")
        self.assertRejected(self.google.issue(NONCE, email_verified=None), "email_verified")
        self.assertRejected(self.google.issue(NONCE, email=None), "email")

    def test_malformed_and_oversized_tokens(self):
        self.assertRejected("isto-nao-e-um-jwt", "malformado")
        self.assertRejected("", "ausente")
        self.assertRejected("a" * 5000, "grande")


class PkceTests(unittest.TestCase):
    def test_challenge_is_base64url_sha256_of_verifier(self):
        verifier, challenge = make_pkce_pair()
        self.assertTrue(43 <= len(verifier) <= 128)
        expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=")
        self.assertEqual(challenge, expected.decode())
        self.assertNotEqual(make_pkce_pair()[0], verifier)

    def test_nonces_are_random_and_long(self):
        nonces = {new_nonce() for _ in range(50)}
        self.assertEqual(len(nonces), 50)
        self.assertTrue(all(len(n) >= 43 for n in nonces))


if __name__ == "__main__":
    unittest.main()
