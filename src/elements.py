import platform


_ONE_MB = 1024 * 1024
_ONE_GB = 1024 * _ONE_MB

# Default config args
DEFAULT_DIRECTORY = '.'
DEFAULT_PORT = 50000
DEFAULT_MAX_CLIENTS = 1
DEFAULT_MAX_SIZE = _ONE_GB

# Format character of struct
STRUCT_FORMAT = "!Q"
STRUCT_PACKED_LENGTH = 8 # Q = unsigned long long = 8 bytes
ENCRYPTED_LOGIN_DATA_SERIALIZED_BY_PICKLE_LENGTH = 300
ENCRYPTED_LOGIN_DATA_SERIALIZED_BY_JSON_LENGTH = 372
ENCRYPTED_LOGIN_DATA_KEYS_NUM = 2 # auto_token and symmetric_key

# The maxinum file size for sending at once
# if file size is bigger that this split into each 5MB
LARGE_FILE_SIZE = 5 * _ONE_MB
CHUNK_FOR_LARGE_SIZE = LARGE_FILE_SIZE

class Serializer:
    PICKLE = 'pickle'
    JSON = 'json'

class TypeContent:
    FILE = 'file'
    DIRECTORY = 'dir'
    SUCCESSFUL = 'sent!'
    CLOSE_SIGNAL = 'close'

class System:
    MACOS = 'Darwin'
    LINUX = 'Linux'
    WINDOWS = 'Windows'

class PathSeparator:
    SIGN = '/' if platform.system() in (System.MACOS, System.LINUX) else '\\'
    UNIX = '/'
    WINDOWS = '\\'
