import os
import hashlib
import random

from .elements import System, PathSeparator


def get_random_challenge_nonce(size=16):
    return os.urandom(size)

def digest_password_and_nonce(password, nonce):
    return hashlib.sha256(password.encode() + nonce).hexdigest()

def convert_bytes(size):
    for i in ["bytes", "KB", "MB", "GB", "TB"]:
        if size < 1024:
            return f'{size:.2f} {i}'
        size = size / 1024

def get_path_name(path):
    return os.path.basename(path)

def read_file(path, mode='rb'):
    with open(path, mode) as f:
        return f.read()

def write_file(path, data, mode='wb'):
    with open(path, mode) as f:
        f.write(data)

def generate_random_string(length=32):
    lower_case = 'qwertyuiopasdfghjklzxcvbnm'
    upper_case = lower_case.upper()
    number = '0123456789'
    special_chrs = '!@#$%^&*()/|`?<>'
    total = lower_case + upper_case + number + special_chrs
    return ''.join(random.choices(total, k=length))

def change_working_dir(directory):
    os.makedirs(directory, exist_ok=True)
    os.chdir(directory)

def create_directory(directory):
    os.makedirs(os.path.join(os.getcwd(), directory), exist_ok=True)

def correct_path_separator(path, system):
    # Macos cannot recognize before '\\' is a directory, Windows recognizes '\' is a directory
    return path.replace(PathSeparator.WINDOWS, PathSeparator.UNIX) if system == System.WINDOWS else path

