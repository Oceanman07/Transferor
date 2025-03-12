import os
import random
from tempfile import gettempdir

from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA

from .utils import read_file, write_file

_RANDOM_NUMBER = str(random.randint(1000, 9999))
_PRIVATE_KEY_PATH = os.path.join(gettempdir(), 'private' + _RANDOM_NUMBER + '.pem')
_PUBLIC_KEY_PATH = os.path.join(gettempdir(), 'public' + _RANDOM_NUMBER + '.pem')

def generate_public_and_private_key():
    key = RSA.generate(2048)
    private_key = key.export_key()
    public_key = key.public_key().export_key()

    write_file(_PRIVATE_KEY_PATH, private_key)
    write_file(_PUBLIC_KEY_PATH, public_key)
    return None

def get_public_pem_key():
    return read_file(_PUBLIC_KEY_PATH)

def get_private_pem_key():
    return read_file(_PRIVATE_KEY_PATH)

def load_private_key(pem_key):
    return RSA.import_key(pem_key)

def load_public_key(pem_key):
    return RSA.import_key(pem_key)

def encrypt(public_key, data):
    cipher = PKCS1_OAEP.new(public_key)
    return cipher.encrypt(data)

def decrypt(private_key, encrypted_data):
    cipher = PKCS1_OAEP.new(private_key)
    return cipher.decrypt(encrypted_data)

