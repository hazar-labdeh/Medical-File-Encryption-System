import base64
import hashlib
import hmac
import json
from pathlib import Path

from transposition import encrypt_transposition
from otp import otp_encrypt

from key_manager import (
    validate_transposition_key,
    create_otp_key,
    save_otp_key,
    get_otp_key_path,
    get_recovery_path
)

from file_handler import read_file, save_file
from recovery import create_recovery_file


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


def encrypt_file(input_path, transposition_key):
    transposition_key = validate_transposition_key(
        transposition_key
    )

    input_path = str(input_path)

    original_data = read_file(input_path)

    if not original_data:
        raise ValueError(
            "The input file is empty. Please select a non-empty text file."
        )

    transposed_data, padding_count = encrypt_transposition(
        original_data,
        transposition_key
    )

    otp_key = create_otp_key(len(transposed_data))

    encrypted_data = otp_encrypt(
        transposed_data,
        otp_key
    )

    metadata = {
        "magic": MAGIC,
        "version": FORMAT_VERSION,
        "algorithm": (
            "Columnar Transposition followed by "
            "One-Time Pad (XOR)"
        ),
        "padding_count": padding_count,
        "original_length": len(original_data),
        "sha256": hashlib.sha256(original_data).hexdigest(),
        "ciphertext": base64.b64encode(
            encrypted_data
        ).decode("ascii")
    }

    metadata["hmac_sha256"] = _authentication_tag(
        otp_key,
        encrypted_data,
        metadata
    )

    output_path = input_path + ".enc"

    key_path = str(get_otp_key_path(input_path))
    recovery_path = str(get_recovery_path(input_path))

    if (
        Path(output_path).exists()
        or Path(key_path).exists()
        or Path(recovery_path).exists()
    ):
        raise FileExistsError(
            "The output .enc or key files already exist. "
            "Rename or move the existing files first."
        )

    save_file(
        output_path,
        json.dumps(
            metadata,
            separators=(",", ":")
        ).encode("utf-8")
    )

    try:
        save_otp_key(key_path, otp_key)

        recovery_path, recovery_code = create_recovery_file(
            input_path,
            transposition_key
        )

    except Exception:
        Path(output_path).unlink(missing_ok=True)
        Path(key_path).unlink(missing_ok=True)
        Path(recovery_path).unlink(missing_ok=True)
        raise

    return (
        output_path,
        key_path,
        recovery_path,
        recovery_code
    )