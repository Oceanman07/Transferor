import os
import socket
import hashlib
import random

from .elements import CHUNK_FOR_LARGE_SIZE, System, PathSeparator


def get_local_ipaddr():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # connect to a random remote address (cloudfare public dns) just to establish connection to get IP
        sock.connect(("1.1.1.1", 80))
        return sock.getsockname()[0]
    except:
        raise Exception("Unable to get local IP address")
    finally:
        sock.close()


def get_random_challenge_nonce(size=16):
    return os.urandom(size)


def digest_password_and_nonce(password, nonce):
    return hashlib.sha256(password.encode() + nonce).hexdigest()


def convert_bytes(size):
    for i in ["bytes", "KB", "MB", "GB", "TB"]:
        if size < 1024:
            return f"{size:.2f} {i}"
        size = size / 1024


def get_path_name(path):
    return os.path.basename(path)


def read_file(path):
    with open(path, "rb") as f:
        return f.read()


def read_file_in_chunk(path):
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK_FOR_LARGE_SIZE):
            yield chunk


def write_file(path, data, mode="wb"):
    with open(path, mode) as f:
        f.write(data)


def generate_random_string(length=32):
    lower_case = "qwertyuiopasdfghjklzxcvbnm"
    upper_case = lower_case.upper()
    number = "0123456789"
    special_chrs = "!@#$%^&*()/|`?<>"
    total = lower_case + upper_case + number + special_chrs
    return "".join(random.choices(total, k=length))


def change_working_dir(directory):
    os.makedirs(directory, exist_ok=True)
    os.chdir(directory)


def create_directory(directory):
    os.makedirs(os.path.join(os.getcwd(), directory), exist_ok=True)


def correct_path_separator(path, system):
    # Macos cannot recognize before '\\' is a directory, Windows recognizes '\' is a directory
    return (
        path.replace(PathSeparator.WINDOWS, PathSeparator.UNIX)
        if system == System.WINDOWS
        else path
    )
