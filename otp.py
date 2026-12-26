import secrets


def generate_otp_key(data_length):
    if not isinstance(data_length, int) or data_length < 0:
        raise ValueError("Invalid data length.")

    return secrets.token_bytes(data_length)


def otp_encrypt(data, otp_key):
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("OTP input must be bytes.")

    if not isinstance(otp_key, (bytes, bytearray)):
        raise TypeError("OTP key must be bytes.")

    data = bytes(data)
    otp_key = bytes(otp_key)

    if len(data) != len(otp_key):
        raise ValueError(
            "OTP key length must match data length."
        )

    return bytes(
        value ^ key_byte
        for value, key_byte in zip(data, otp_key)
    )


def otp_decrypt(ciphertext, otp_key):
    return otp_encrypt(ciphertext, otp_key)