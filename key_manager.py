import base64
import json
import os
from pathlib import Path

from otp import generate_otp_key

DEFAULT_TRANSPOSITION_KEY = "SHOES"


def get_keys_directory(file_path):
    parent = Path(file_path).resolve().parent

    if parent.name.lower() == "data":
        directory = parent.parent / "keys"
    else:
        directory = parent / "keys"

    directory.mkdir(parents=True, exist_ok=True)
    return directory


def _source_stem(file_path):
    path = Path(file_path)

    if path.suffix.lower() == ".enc":
        path = path.with_suffix("")

    return path.stem


def get_otp_key_path(file_path):
    return get_keys_directory(file_path) / (
        _source_stem(file_path) + ".key"
    )


def get_recovery_path(file_path):
    return get_keys_directory(file_path) / (
        _source_stem(file_path) + ".recovery"
    )


def validate_transposition_key(key):
    if key is None or not str(key).strip():
        key = DEFAULT_TRANSPOSITION_KEY

    key = str(key).strip().upper()

    if not key.isascii() or not key.isalpha():
        raise ValueError(
            "Transposition key must contain English letters only."
        )

    if not 2 <= len(key) <= 64:
        raise ValueError(
            "Transposition key length must be between 2 and 64 letters."
        )

    return key


def create_otp_key(data_length):
    return generate_otp_key(data_length)


def save_otp_key(key_path, otp_key):
    key_data = {
        "version": 1,
        "otp_key": base64.b64encode(otp_key).decode("ascii")
    }

    temporary_path = str(key_path) + ".tmp"

    with open(temporary_path, "w", encoding="utf-8") as file:
        json.dump(key_data, file)

    os.replace(temporary_path, key_path)


def load_otp_key(key_path):
    if not os.path.exists(key_path):
        raise FileNotFoundError(
            "OTP key file was not found. "
            "Keep the matching .key file in the keys folder."
        )

    try:
        with open(key_path, "r", encoding="utf-8") as file:
            key_data = json.load(file)

        if key_data.get("version") != 1:
            raise ValueError("Unsupported OTP key file version.")

        encoded_key = key_data["otp_key"]

        if not isinstance(encoded_key, str):
            raise ValueError("Invalid OTP key format.")

        return base64.b64decode(encoded_key, validate=True)

    except (json.JSONDecodeError, KeyError,
            UnicodeDecodeError, TypeError) as error:

        raise ValueError(
            "OTP key file is invalid or corrupted."
        ) from error