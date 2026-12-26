def validate_transposition_key(key):
    if not isinstance(key, str):
        raise ValueError("Transposition key must be text.")

    key = key.strip().upper()

    if not key:
        raise ValueError("Please enter a Transposition key.")

    if not key.isascii() or not key.isalpha():
        raise ValueError(
            "Key must contain English letters only."
        )

    if not 2 <= len(key) <= 64:
        raise ValueError(
            "Key length must be between 2 and 64 letters."
        )

    return key


def get_key_order(key):
    key = validate_transposition_key(key)

    indexed_chars = list(enumerate(key))

    sorted_indices = sorted(
        indexed_chars,
        key=lambda item: (item[1], item[0])
    )

    weights = [0] * len(key)

    for rank, (original_index, _) in enumerate(
        sorted_indices, start=1
    ):
        weights[original_index] = rank

    return weights


def encrypt_transposition(data, key):
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("Transposition input must be bytes.")

    data = bytes(data)

    weights = get_key_order(key)
    columns = len(weights)

    padding_count = (-len(data)) % columns

    padding = bytes(
        65 + (i % 26)
        for i in range(padding_count)
    )

    padded_data = data + padding

    rows = len(padded_data) // columns

    grid = [
        padded_data[i:i + columns]
        for i in range(0, len(padded_data), columns)
    ]

    encrypted = bytearray()

    for weight in range(1, columns + 1):
        column_index = weights.index(weight)

        for row in range(rows):
            encrypted.append(grid[row][column_index])

    return bytes(encrypted), padding_count


def decrypt_transposition(ciphertext, key, padding_count):
    if not isinstance(ciphertext, (bytes, bytearray)):
        raise TypeError("Transposition input must be bytes.")

    ciphertext = bytes(ciphertext)

    weights = get_key_order(key)
    columns = len(weights)

    if not isinstance(padding_count, int):
        raise ValueError("Invalid padding information.")

    if not 0 <= padding_count < columns:
        raise ValueError("Invalid padding information.")

    if len(ciphertext) % columns != 0:
        raise ValueError(
            "Invalid ciphertext length for this Transposition key."
        )

    rows = len(ciphertext) // columns

    grid = [
        [0] * columns
        for _ in range(rows)
    ]

    position = 0

    for weight in range(1, columns + 1):
        column_index = weights.index(weight)

        for row in range(rows):
            grid[row][column_index] = ciphertext[position]
            position += 1

    decrypted = bytearray()

    for row in range(rows):
        for column in range(columns):
            decrypted.append(grid[row][column])

    if padding_count:
        del decrypted[-padding_count:]

    return bytes(decrypted)
