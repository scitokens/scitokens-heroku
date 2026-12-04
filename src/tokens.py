"""SciToken signing / verification helpers.

Ported from the Flask app's issueToken / Verify / Certs logic, kept on the
Python ``scitokens`` library.  The one change required to run on the Cloudflare
Workers (Pyodide) runtime is that verification passes the issuer public key
directly to ``SciToken.deserialize(..., public_key=...)`` instead of letting the
library fetch the issuer JWKS over the network (the runtime has no synchronous
sockets, and the library's on-disk key cache is unavailable).

Keys are passed around as a ``{algorithm: PEM}`` mapping (see ``KEY_IDS``).
RS256 and ES256 are always present; ML-DSA-44 (RFC 9964, post-quantum) is
present only when its private key is configured.
"""

import base64
import binascii
import json
import time

import cryptography.utils
import scitokens
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization

ISSUER = "https://demo.scitokens.org"
DEFAULT_AUDIENCE = "https://demo.scitokens.org"

KEY_IDS = {"RS256": "key-rs256", "ES256": "key-es256", "ML-DSA-44": "key-mldsa44"}


class AlgorithmUnavailable(ValueError):
    """The requested algorithm is known but has no signing key configured."""


def _b64url(data):
    """Unpadded base64url, as RFC 7515 requires for new JWK members."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _load_private(pem):
    """Load a PEM private key (str or bytes) into a cryptography key object."""
    if isinstance(pem, str):
        pem = pem.encode("utf-8")
    return serialization.load_pem_private_key(pem, password=None, backend=default_backend())


def _private_for(algorithm, keys):
    pem = keys.get(algorithm)
    if pem is None:
        raise AlgorithmUnavailable("%s signing is not configured on this server" % algorithm)
    return _load_private(pem), KEY_IDS[algorithm]


def issue_token(payload, algorithm, keys):
    """Sign and serialize a SciToken.  Returns the compact token as ``str``.

    Mirrors ``issueToken`` from the original ``app.py``.  Unknown algorithm
    names fall back to RS256, as before; a known algorithm without a key raises
    :class:`AlgorithmUnavailable`.
    """
    if algorithm not in KEY_IDS:
        algorithm = "RS256"
    private_key, key_id = _private_for(algorithm, keys)

    token = scitokens.SciToken(key=private_key, algorithm=algorithm, key_id=key_id)
    for key, value in (payload or {}).items():
        token.update_claims({key: value})

    if "ver" not in token:
        token["ver"] = "scitoken:2.0"

    # If exp was supplied honor it (no less than a 10 minute lifetime).
    lifetime = 600
    if "exp" in token and (token["exp"] - time.time()) > 600:
        lifetime = int(token["exp"]) - int(time.time())

    if token.get("ver") == "scitoken:2.0" and "aud" not in token:
        token["aud"] = DEFAULT_AUDIENCE

    serialized = token.serialize(issuer=ISSUER, lifetime=lifetime)
    if isinstance(serialized, bytes):
        serialized = serialized.decode("utf-8")
    return serialized


def _decode_segment(segment):
    """base64url-decode a JWT segment to a dict."""
    if isinstance(segment, bytes):
        segment = segment.decode("ascii")
    padding = "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(segment + padding))


def _public_pem_for_token(serialized, keys):
    """Pick the local public key matching the token header's algorithm."""
    header = _decode_segment(serialized.split(".")[0])
    algorithm = header.get("alg", "RS256")
    if algorithm not in KEY_IDS:
        # Keep the old behaviour: verify against the RSA key, which fails with
        # the library's own error for a foreign algorithm.
        algorithm = "RS256"
    private_key, _ = _private_for(algorithm, keys)
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def verify_token(serialized, keys, audience=DEFAULT_AUDIENCE):
    """Deserialize/verify a token with the local public key.

    Returns the validated :class:`scitokens.SciToken`.  Raises on failure.
    """
    public_key = _public_pem_for_token(serialized, keys)
    return scitokens.SciToken.deserialize(serialized, public_key=public_key, audience=audience)


def enforce(serialized, audience, scope, issuers, keys):
    """Authorize a token against a scope, mirroring ``scitokens_protect.protect``.

    Returns ``(token, None)`` on success or ``(None, failure_message)``.
    """
    token = verify_token(serialized, keys, audience=audience)
    if not isinstance(issuers, list):
        issuers = [issuers]
    authz, path = scope.split(":")
    last_failure = None
    for issuer in issuers:
        enforcer = scitokens.Enforcer(issuer, audience=audience)
        if enforcer.test(token, authz, path):
            return token, None
        last_failure = enforcer.last_failure
    return None, last_failure


def _string_from_long(value):
    return base64.urlsafe_b64encode(cryptography.utils.int_to_bytes(value)).decode("ascii")


def mldsa_jwk(public_key, algorithm="ML-DSA-44"):
    """RFC 9964 ``AKP`` JWK for an ML-DSA public key (never carries ``priv``)."""
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return {"kty": "AKP", "alg": algorithm, "use": "sig", "kid": KEY_IDS[algorithm], "pub": _b64url(raw)}


def jwks(signing_keys):
    """Build the JWKS document, mirroring the static ``/oauth2/certs`` file."""
    keys = []

    rsa_numbers = _load_private(signing_keys["RS256"]).public_key().public_numbers()
    keys.append(
        {
            "alg": "RS256",
            "n": _string_from_long(rsa_numbers.n),
            "e": _string_from_long(rsa_numbers.e),
            "kty": "RSA",
            "use": "sig",
            "kid": "key-rs256",
        }
    )

    ec_numbers = _load_private(signing_keys["ES256"]).public_key().public_numbers()
    keys.append(
        {
            "alg": "ES256",
            "x": _string_from_long(ec_numbers.x),
            "y": _string_from_long(ec_numbers.y),
            "kty": "EC",
            "use": "sig",
            "kid": "key-es256",
        }
    )

    if signing_keys.get("ML-DSA-44") is not None:
        keys.append(mldsa_jwk(_load_private(signing_keys["ML-DSA-44"]).public_key()))

    return {"keys": keys}
