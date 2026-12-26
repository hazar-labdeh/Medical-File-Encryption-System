import hashlib
import hmac
import secrets


SEED_SIZE = 32
STREAM_DOMAIN = b"SecureMed stream cipher v2"


def generate_otp_seed():
    """Generate a fresh 256-bit random seed for one encrypted file."""
    return secrets.token_bytes(SEED_SIZE)


def generate_key_stream(seed, data_length):
    """Deterministically expand a seed into a byte stream using HMAC-SHA256."""
    if not isinstance(seed, (bytes, bytearray)):
        raise TypeError("Seed must be bytes.")

    seed = bytes(seed)

    if len(seed) != SEED_SIZE:
        raise ValueError("Seed must be exactly 32 bytes.")

    if not isinstance(data_length, int) or isinstance(data_length, bool) or data_length < 0:
        raise ValueError("Invalid data length.")

    output = bytearray()
    counter = 0

    while len(output) < data_length:
        block = hmac.new(
            seed,
            STREAM_DOMAIN + counter.to_bytes(8, "big"),
            hashlib.sha256
        ).digest()

        output.extend(block)
        counter += 1

    return bytes(output[:data_length])


def otp_encrypt(data, seed):
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("OTP input must be bytes.")

    data = bytes(data)
    key_stream = generate_key_stream(seed, len(data))

    return bytes(
        value ^ stream_byte
        for value, stream_byte in zip(data, key_stream)
    )


def otp_decrypt(ciphertext, seed):
    return otp_encrypt(ciphertext, seed)
