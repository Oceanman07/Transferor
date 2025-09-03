class LengthPrefixError(Exception):
    """Raised when a client trying to fool the length prefix

    Encrypted login data from client is a dictionary
    {
        'encrypted_login_data': value (value is an encrypted dictionary serialized by pickle or json)
    }

    if the serialization format is pickle:
        then the value is 300 bytes

    if the serialization format is json:
        then the value is 372 bytes

    Prevent clients' attemps to sabotage the length prefix (8 bytes) with 1MB, 10MB, 100MB after unpacking - which should be 300 bytes or 372 bytes -> if not, the connection will get stuck
    """
    def __init__(self):
        super().__init__('Length prefix sabotage')
