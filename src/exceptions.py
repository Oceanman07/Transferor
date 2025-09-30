class LengthPrefixError(Exception):
    """Raised when a client trying to fool the length prefix

    Encrypted login data from client is a dictionary
    {
        'encrypted_login_data': value (value is an encrypted dictionary serialized by pickle or json)
    }

    if the serialization format is pickle:
        the value is 300 bytes

    if the serialization format is json:
        the value is 372 bytes

    Prevent clients' attemps to sabotage the length prefix (8 bytes) with 1MB, 10MB, 100MB after unpacking - which should be 300 bytes or 372 bytes -> if not, the connection will get stuck
    """

    def __init__(self):
        super().__init__("Length prefix violation")


class LoginDataKeyError(Exception):
    """Raised when a client trying to fool the login data

    Encrypted login data from client is a dictionary
    {
        'encrypted_login_data': value (value is an encrypted dictionary serialized by pickle or json)
    }

    if 'encrypted_login_data' key is modified:
        Exception will be raised

    Login data is also a dictionary after decrypting encrypted_login_data dictionary
    {
        'auth_token': value,
        'symmetric_key': value
    }

    if 'auth_token' or 'symmetric_key' key is changed or missed:
        Exception will be raised

    if another key appears inside the dictionary:
        Exception will be raised

    Prevent any potential damage from clients' modifications
    """

    def __init__(self):
        super().__init__("Login data modification")
