"""Verify KMS signatures *outside* KMS, with the public key from GetPublicKey.

test_sign_verify.py only round-trips Sign -> Verify through KMS itself, which passes
whatever encoding the signer uses as long as it agrees with its own verifier. Real
consumers (JWT libraries, OpenSSL, other languages) verify with a standard
implementation, so the signature must be standards-conformant.

Notably for RSASSA-PSS: AWS KMS signatures are expected to use a salt length equal to
the hash length (the RFC 8017 / JWS RFC 7518 s3.5 convention). A signer using any other
salt length (e.g. the maximum) round-trips through its own Verify but is rejected by
standard verifiers.
"""

import hashlib
import random
from base64 import b64decode, b64encode

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.primitives.serialization import load_der_public_key

from tests.seeded.test_sign_verify import SIGN_VERIFY_CASES

HASHES = {"256": hashes.SHA256, "384": hashes.SHA384, "512": hashes.SHA512}


def _externally_verifiable(signing_algorithm: str) -> bool:
    # cryptography has no Ed25519ph, and ML-DSA is out of scope here.
    return signing_algorithm.startswith(("RSASSA_", "ECDSA_")) or signing_algorithm == "ED25519_SHA_512"


EXTERNAL_CASES = [c for c in SIGN_VERIFY_CASES if _externally_verifiable(c.values[1])]


@pytest.mark.parametrize("key_spec,signing_algorithm,message_type,key_id", EXTERNAL_CASES)
def test_signature_verifies_with_standard_library(
    kms_client,
    key_spec: str,
    signing_algorithm: str,
    message_type: str,
    key_id: str,
) -> None:
    code, content = kms_client.post("GetPublicKey", {"KeyId": key_id})
    assert code == 200
    public_key = load_der_public_key(b64decode(content["PublicKey"]))

    if signing_algorithm == "ED25519_SHA_512":
        hash_alg = None
    else:
        hash_alg = HASHES[signing_algorithm.rsplit("_", 1)[1]]()

    # RAW messages are limited to 4096 bytes; DIGEST sends the hash of a larger message.
    raw = bytes(random.getrandbits(8) for _ in range(4096 if message_type == "RAW" else 5000))
    if message_type == "RAW":
        message = raw
    else:
        message = hashlib.new(hash_alg.name, raw).digest()

    code, content = kms_client.post("Sign", {
        "KeyId": key_id,
        "MessageType": message_type,
        "SigningAlgorithm": signing_algorithm,
        "Message": b64encode(message).decode("ascii"),
    })
    assert code == 200
    signature = b64decode(content["Signature"])

    # What the standard verifier is told: the original bytes for RAW, or "this is
    # already a digest" for DIGEST.
    signed_with = hash_alg if message_type == "RAW" else Prehashed(hash_alg)

    if signing_algorithm.startswith("RSASSA_PSS"):
        public_key.verify(
            signature,
            message,
            padding.PSS(mgf=padding.MGF1(hash_alg), salt_length=hash_alg.digest_size),
            signed_with,
        )
    elif signing_algorithm.startswith("RSASSA_PKCS1_V1_5"):
        public_key.verify(signature, message, padding.PKCS1v15(), signed_with)
    elif signing_algorithm.startswith("ECDSA"):
        # KMS returns an ASN.1 DER-encoded ECDSA signature.
        public_key.verify(signature, message, ec.ECDSA(signed_with))
    else:
        assert isinstance(public_key, ed25519.Ed25519PublicKey)
        public_key.verify(signature, message)
