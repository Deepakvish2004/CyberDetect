import hashlib
import os


def calculate_sha256(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        while True:
            chunk = file.read(4096)

            if not chunk:
                break

            sha256.update(chunk)

    return sha256.hexdigest()


def get_file_information(file_path):
    return {
        "file_name": os.path.basename(file_path),
        "file_size": round(os.path.getsize(file_path) / (1024 * 1024), 2),
        "sha256": calculate_sha256(file_path)
    }