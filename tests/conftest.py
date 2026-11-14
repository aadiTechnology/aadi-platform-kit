import base64
import json
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ISSUER = "https://id.test"


class Idp:
    """A pretend Identity: signs tokens with its own RSA key and serves the matching JWKS."""

    def __init__(self, kid="k1"):
        self.kid = kid
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def jwks(self) -> dict:
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key()))
        jwk.update(kid=self.kid, use="sig", alg="RS256")
        return {"keys": [jwk]}

    def token(self, claims: dict, minutes=5, typ=None, kid=None, key=None, alg="RS256"):
        now = int(time.time())
        body = {"iss": ISSUER, "iat": now, "exp": now + minutes * 60, **claims}
        headers = {"kid": kid or self.kid, **({"typ": typ} if typ else {})}
        return jwt.encode(body, key or self.key, algorithm=alg, headers=headers)


@pytest.fixture()
def idp():
    return Idp()


@pytest.fixture()
def fetch(idp):
    calls = []

    def f(url):
        calls.append(url)
        return idp.jwks()
    f.calls = calls
    return f


def pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def mock_client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))
