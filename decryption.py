import base64
import hashlib
import hmac
import json
from pathlib import Path

from transposition import decrypt_transposition
from otp import otp_decrypt

from key_manager import (
    validate_transposition_key,
    load_otp_key,
    get_otp_key_path
)

from file_handler import read_file, save_file


MAGIC = "SECUREMED"
FORMAT_VERSION = 1


def _authentication_tag(otp_key, ciphertext, metadata_without_tag):
    mac_key = hashlib.sha256(
        b"SecureMed integrity key v1" + otp_key
    ).digest()

    authenticated_data = (
        json.dumps(
            metadata_without_tag,
            sort_keys=True,
            separators=(",", ":")
        ).encode("utf-8")
        + ciphertext
    )

    return hmac.new(
        mac_key,
        authenticated_data,
        hashlib.sha256
    ).hexdigest()


def decrypt_file(input_path, transposition_key):
    transposition_key = validate_transposition_key(
        transposition_key
    )

    input_path = str(input_path)

    if not input_path.lower().endswith(".enc"):
        raise ValueError(
            "Please select an encrypted .enc file."
        )

    raw_data = read_file(input_path)

    try:
        metadata = json.loads(
            raw_data.decode("utf-8")
        )

        if metadata.get("magic") != MAGIC:
            raise ValueError(
                "This is not a SecureMed encrypted file."
            )

        if metadata.get("version") != FORMAT_VERSION:
            raise ValueError(
                "Unsupported encrypted file version."
            )

        if metadata.get("algorithm") != (
            "Columnar Transposition followed by "
            "One-Time Pad (XOR)"
        ):
            raise ValueError(
                "Unsupported encryption algorithm."
            )

        encrypted_data = base64.b64decode(
            metadata["ciphertext"],
            validate=True
        )

        padding_count = metadata["padding_count"]
        original_length = metadata["original_length"]
        original_hash = metadata["sha256"]
        stored_tag = metadata["hmac_sha256"]

        if (
            not isinstance(padding_count, int)
            or not isinstance(original_length, int)
        ):
            raise ValueError(
                "Invalid encrypted file metadata."
            )

        if (
            original_length < 1
            or not isinstance(original_hash, str)
            or not isinstance(stored_tag, str)
        ):
            raise ValueError(
                "Invalid encrypted file metadata."
            )

    except (
        KeyError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        TypeError
    ) as error:

        raise ValueError(
            "Invalid or corrupted encrypted file."
        ) from error

    key_path = str(get_otp_key_path(input_path))
    otp_key = load_otp_key(key_path)

    if len(otp_key) != len(encrypted_data):
        raise ValueError(
            "OTP key does not match the encrypted data. "
            "The key file may be wrong."
        )

    metadata_without_tag = dict(metadata)
    del metadata_without_tag["hmac_sha256"]

    expected_tag = _authentication_tag(
        otp_key,
        encrypted_data,
        metadata_without_tag
    )

    if not hmac.compare_digest(stored_tag, expected_tag):
        raise ValueError(
            "Wrong OTP key or corrupted encrypted file."
        )

    transposed_data = otp_decrypt(
        encrypted_data,
        otp_key
    )

    original_data = decrypt_transposition(
        transposed_data,
        transposition_key,
        padding_count
    )

    if len(original_data) != original_length:
        raise ValueError(
            "Wrong Transposition key or corrupted data."
        )

    calculated_hash = hashlib.sha256(
        original_data
    ).hexdigest()

    if not hmac.compare_digest(
        calculated_hash,
        original_hash
    ):
        raise ValueError(
            "Wrong Transposition key or corrupted data."
        )

    output_path = (
        str(Path(input_path).with_suffix(""))
        + "_decrypted.txt"
    )

    if Path(output_path).exists():
        raise FileExistsError(
            "The decrypted output file already exists. "
            "Rename or move it first."
        )

    save_file(output_path, original_data)

    return output_path