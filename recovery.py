import hashlib
import hmac
import json
import secrets
from pathlib import Path

from key_manager import get_recovery_path

ITERATIONS = 200_000


def _derive_keys(recovery_code, salt):
    if not isinstance(recovery_code, str) or not recovery_code.strip():
        raise ValueError("Please enter your recovery code.")

    material = hashlib.pbkdf2_hmac(
        "sha256",
        recovery_code.encode("utf-8"),
        salt,
        ITERATIONS,
        dklen=64
    )

    return material[:32], material[32:]


def _xor_stream(data, key, nonce):
    output = bytearray()
    counter = 0

    while len(output) < len(data):
        block = hmac.new(
            key,
            nonce + counter.to_bytes(8, "big"),
            hashlib.sha256
        ).digest()

        output.extend(block)
        counter += 1

    return bytes(
        a ^ b for a, b in zip(data, output)
    )


def create_recovery_file(file_path, transposition_key):
    recovery_code = secrets.token_urlsafe(18)

    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)

    encryption_key, authentication_key = _derive_keys(
        recovery_code, salt
    )

    plaintext = transposition_key.encode("utf-8")

    encrypted_key = _xor_stream(
        plaintext,
        encryption_key,
        nonce
    )

    payload = {
        "version": 1,
        "iterations": ITERATIONS,
        "salt": salt.hex(),
        "nonce": nonce.hex(),
        "encrypted_key": encrypted_key.hex()
    }

    authenticated = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")

    payload["tag"] = hmac.new(
        authentication_key,
        authenticated,
        hashlib.sha256
    ).hexdigest()

    recovery_path = str(get_recovery_path(file_path))

    with open(recovery_path, "x", encoding="utf-8") as file:
        json.dump(payload, file, separators=(",", ":"))

    return recovery_path, recovery_code


def recover_transposition_key(file_path, recovery_code):
    recovery_path = str(get_recovery_path(file_path))

    if not Path(recovery_path).is_file():
        raise FileNotFoundError(
            "Recovery information was not found for this encrypted file."
        )

    try:
        with open(recovery_path, "r", encoding="utf-8") as file:
            payload = json.load(file)

        if (
            payload.get("version") != 1
            or payload.get("iterations") != ITERATIONS
        ):
            raise ValueError("Unsupported recovery file format.")

        salt = bytes.fromhex(payload["salt"])
        nonce = bytes.fromhex(payload["nonce"])
        encrypted_key = bytes.fromhex(payload["encrypted_key"])
        stored_tag = payload["tag"]

        authenticated_payload = dict(payload)
        del authenticated_payload["tag"]

        authenticated = json.dumps(
            authenticated_payload,
            sort_keys=True,
            separators=(",", ":")
        ).encode("utf-8")

        encryption_key, authentication_key = _derive_keys(
            recovery_code, salt
        )

        expected_tag = hmac.new(
            authentication_key,
            authenticated,
            hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(stored_tag, expected_tag):
            raise ValueError(
                "Incorrect recovery code or corrupted recovery file."
            )

        recovered = _xor_stream(
            encrypted_key,
            encryption_key,
            nonce
        ).decode("utf-8")

        from key_manager import validate_transposition_key

        return validate_transposition_key(recovered)

    except (
        KeyError,
        TypeError,
        ValueError,
        json.JSONDecodeError
    ) as error:

        if isinstance(error, ValueError) and str(error).startswith(
            ("Incorrect", "Unsupported")
        ):
            raise

        raise ValueError(
            "Recovery file is invalid or corrupted."
        ) from error
