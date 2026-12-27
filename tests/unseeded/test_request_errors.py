from base64 import b64decode, b64encode
from uuid import uuid4

import pytest

from tests.helpers import assert_client_error


PLAINTEXT = b64encode(b"error contract test").decode("ascii")


@pytest.fixture
def ciphertext(kms_client, symmetric_key):
    code, content = kms_client.post(
        "Encrypt",
        {
            "KeyId": symmetric_key["KeyId"],
            "Plaintext": PLAINTEXT,
            "EncryptionContext": {"a": "bc"},
        },
    )
    assert code == 200, content
    return content["CiphertextBlob"]


@pytest.fixture
def other_symmetric_key(kms_client):
    code, content = kms_client.post("CreateKey")
    assert code == 200, content
    key_id = content["KeyMetadata"]["KeyId"]
    yield key_id
    code, content = kms_client.post(
        "ScheduleKeyDeletion", {"KeyId": key_id, "PendingWindowInDays": 7}
    )
    assert code == 200, content


def _decrypt_request(operation, key_id, ciphertext_blob, context, destination_key_id):
    payload = {"CiphertextBlob": ciphertext_blob}
    if operation == "Decrypt":
        payload.update(KeyId=key_id)
        if context is not None:
            payload["EncryptionContext"] = context
    else:
        payload.update(SourceKeyId=key_id, DestinationKeyId=destination_key_id)
        if context is not None:
            payload["SourceEncryptionContext"] = context
    return payload


def test_encryption_context_is_order_independent(kms_client, symmetric_key):
    code, content = kms_client.post(
        "Encrypt",
        {
            "KeyId": symmetric_key["KeyId"],
            "Plaintext": PLAINTEXT,
            "EncryptionContext": {"a": "bc", "x": "yz"},
        },
    )
    assert code == 200, content
    code, content = kms_client.post(
        "Decrypt",
        {
            "CiphertextBlob": content["CiphertextBlob"],
            "EncryptionContext": {"x": "yz", "a": "bc"},
        },
    )
    assert code == 200, content
    assert content["Plaintext"] == PLAINTEXT


@pytest.mark.parametrize("operation", ["Decrypt", "ReEncrypt"])
@pytest.mark.parametrize(
    "context",
    [
        pytest.param(None, id="omitted"),
        pytest.param({"a": "wrong"}, id="different-value"),
        pytest.param({"ab": "c"}, id="ambiguous-concatenation"),
    ],
)
def test_wrong_encryption_context(kms_client, symmetric_key, ciphertext, operation, context):
    key_id = symmetric_key["KeyId"]
    payload = _decrypt_request(operation, key_id, ciphertext, context, key_id)
    code, content = kms_client.post(operation, payload)
    assert_client_error(code, content, "InvalidCiphertextException")


@pytest.mark.parametrize("operation", ["Decrypt", "ReEncrypt"])
def test_wrong_decryption_key(
    kms_client, symmetric_key, other_symmetric_key, ciphertext, operation
):
    payload = _decrypt_request(
        operation, other_symmetric_key, ciphertext, {"a": "bc"}, symmetric_key["KeyId"]
    )
    code, content = kms_client.post(operation, payload)
    assert_client_error(code, content, "IncorrectKeyException")


@pytest.mark.parametrize("operation", ["Decrypt", "ReEncrypt"])
@pytest.mark.parametrize("damage", ["one-byte", "short-payload", "truncated", "corrupted"])
def test_invalid_ciphertext(kms_client, symmetric_key, ciphertext, operation, damage):
    blob = b64decode(ciphertext)
    if damage == "one-byte":
        blob = blob[:1]
    elif damage == "short-payload":
        # Retain the leading bytes while removing most of the encrypted payload.
        blob = blob[:-40]
    elif damage == "truncated":
        blob = blob[:-1]
    else:
        blob = blob[:-1] + bytes([blob[-1] ^ 1])

    key_id = symmetric_key["KeyId"]
    payload = _decrypt_request(
        operation, key_id, b64encode(blob).decode("ascii"), {"a": "bc"}, key_id
    )
    code, content = kms_client.post(operation, payload)
    assert_client_error(code, content, "InvalidCiphertextException")


def test_encrypt_with_incompatible_algorithm(kms_client, symmetric_key):
    code, content = kms_client.post(
        "Encrypt",
        {
            "KeyId": symmetric_key["KeyId"],
            "Plaintext": PLAINTEXT,
            "EncryptionAlgorithm": "RSAES_OAEP_SHA_256",
        },
    )
    assert_client_error(code, content, "InvalidKeyUsageException")


def test_encrypt_with_signing_key(kms_client, rsa_signing_key):
    code, content = kms_client.post(
        "Encrypt",
        {
            "KeyId": rsa_signing_key["KeyId"],
            "Plaintext": PLAINTEXT,
            "EncryptionAlgorithm": "RSAES_OAEP_SHA_256",
        },
    )
    assert_client_error(code, content, "InvalidKeyUsageException")


def test_sign_with_encryption_key(kms_client, rsa_encryption_key):
    code, content = kms_client.post(
        "Sign",
        {
            "KeyId": rsa_encryption_key["KeyId"],
            "Message": PLAINTEXT,
            "SigningAlgorithm": "RSASSA_PKCS1_V1_5_SHA_256",
        },
    )
    assert_client_error(code, content, "InvalidKeyUsageException")


@pytest.mark.parametrize("operation", ["DescribeKey", "Encrypt"])
def test_key_not_found(kms_client, operation):
    payload = {"KeyId": str(uuid4())}
    if operation == "Encrypt":
        payload["Plaintext"] = PLAINTEXT
    code, content = kms_client.post(operation, payload)
    assert_client_error(code, content, "NotFoundException")


# These requests must return structured HTTP 400 responses. Exact exception
# names for malformed or incomplete requests require confirmation against AWS.
@pytest.mark.parametrize(
    "operation,payload",
    [
        pytest.param("Encrypt", {"Plaintext": PLAINTEXT}, id="missing-key-id"),
        pytest.param("GenerateRandom", {}, id="missing-random-size"),
        pytest.param("GenerateRandom", {"NumberOfBytes": None}, id="null-random-size"),
        pytest.param("GenerateRandom", {"NumberOfBytes": -1}, id="negative-random-size"),
        pytest.param("GenerateRandom", {"NumberOfBytes": 0}, id="zero-random-size"),
        pytest.param("GenerateRandom", {"NumberOfBytes": 1025}, id="oversized-random-size"),
    ],
)
def test_invalid_request_parameters(kms_client, operation, payload):
    code, content = kms_client.post(operation, payload)
    assert_client_error(code, content)


@pytest.mark.parametrize(
    "operation,payload",
    [
        pytest.param("Encrypt", {}, id="missing-plaintext"),
        pytest.param("Encrypt", {"Plaintext": "not!base64"}, id="invalid-base64"),
        pytest.param("PutKeyPolicy", {"PolicyName": "default"}, id="missing-policy"),
        pytest.param(
            "PutKeyPolicy", {"PolicyName": "default", "Policy": None}, id="null-policy"
        ),
    ],
)
def test_invalid_key_request_parameters(kms_client, symmetric_key, operation, payload):
    code, content = kms_client.post(
        operation, {"KeyId": symmetric_key["KeyId"], **payload}
    )
    assert_client_error(code, content)


@pytest.mark.parametrize("operation", ["GenerateDataKey", "GenerateDataKeyWithoutPlaintext"])
@pytest.mark.parametrize(
    "payload",
    [
        pytest.param({}, id="missing-size-and-spec"),
        pytest.param({"NumberOfBytes": -1}, id="negative-size"),
        pytest.param({"NumberOfBytes": 0}, id="zero-size"),
        pytest.param({"NumberOfBytes": 1025}, id="oversized-size"),
        pytest.param({"NumberOfBytes": 32, "KeySpec": "AES_256"}, id="size-and-spec"),
    ],
)
def test_invalid_data_key_size(kms_client, symmetric_key, operation, payload):
    code, content = kms_client.post(
        operation, {"KeyId": symmetric_key["KeyId"], **payload}
    )
    assert_client_error(code, content)


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(b'{"NumberOfBytes":', id="truncated-json"),
        pytest.param(b'{"NumberOfBytes":"not-an-integer"}', id="wrong-json-type"),
    ],
)
def test_malformed_request_body(kms_client, body):
    code, content = kms_client.post("GenerateRandom", raw_body=body)
    assert_client_error(code, content)
