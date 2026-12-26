from pathlib import Path


def read_file(file_path):
    try:
        with open(file_path, "rb") as file:
            return file.read()

    except OSError as error:
        raise OSError(
            f"Could not read file: {error}"
        ) from error


def save_file(file_path, data):
    destination = Path(file_path)
    destination.parent.mkdir(parents=True, exist_ok=True)

    temporary_path = str(destination) + ".tmp"

    try:
        with open(temporary_path, "wb") as file:
            file.write(data)

        Path(temporary_path).replace(destination)

    except OSError as error:
        try:
            Path(temporary_path).unlink(missing_ok=True)
        except OSError:
            pass

        raise OSError(
            f"Could not save file: {error}"
        ) from error
