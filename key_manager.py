import base64
import json
import os
from pathlib import Path

from otp import generate_otp_seed, SEED_SIZE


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
    # Keep the existing .key path so the GUI and project folder structure stay unchanged.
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


def create_otp_seed():
    return generate_otp_seed()


def save_otp_seed(key_path, seed):
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != SEED_SIZE:
        raise ValueError("Invalid OTP seed.")

    seed_data = {
        "version": 2,
        "seed": base64.b64encode(bytes(seed)).decode("ascii")
    }

    temporary_path = str(key_path) + ".tmp"

    try:
        with open(temporary_path, "w", encoding="utf-8") as file:
            json.dump(seed_data, file, separators=(",", ":"))

        os.replace(temporary_path, key_path)

    except OSError:
        Path(temporary_path).unlink(missing_ok=True)
        raise


def load_otp_seed(key_path):
    if not os.path.exists(key_path):
        raise FileNotFoundError(
            "OTP seed file was not found. "
            "Keep the matching .key file in the keys folder."
        )

    try:
        with open(key_path, "r", encoding="utf-8") as file:
            seed_data = json.load(file)

        if seed_data.get("version") != 2:
            raise ValueError("Unsupported OTP seed file version.")

        encoded_seed = seed_data["seed"]

        if not isinstance(encoded_seed, str):
            raise ValueError("Invalid OTP seed format.")

        seed = base64.b64decode(encoded_seed, validate=True)

        if len(seed) != SEED_SIZE:
            raise ValueError("Invalid OTP seed length.")

        return seed

    except (json.JSONDecodeError, KeyError,
            UnicodeDecodeError, TypeError) as error:

        raise ValueError(
            "OTP seed file is invalid or corrupted."
        ) from error


# Compatibility aliases for any existing imports elsewhere in the project.
def create_otp_key():
    return create_otp_seed()


def save_otp_key(key_path, seed):
    return save_otp_seed(key_path, seed)


def load_otp_key(key_path):
    return load_otp_seed(key_path)
