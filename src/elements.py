import platform


_1_MB = 1024 * 1024

# Default CLI args
DEFAULT_PORT = 50000
DEFAULT_MAX_CLIENTS = 1
DEFAULT_MAX_SIZE = 50 * _1_MB

# Format character of struct
STRUCT_FORMAT = "!Q"
STRUCT_PACKED_LENGTH = 8 # Q = unsigned long long = 8 bytes

# The maxinum file size for sending at once
# if file size is bigger that this split into each 7MB
LARGE_FILE_SIZE = 7 * _1_MB
CHUNK_FOR_LARGE_SIZE = LARGE_FILE_SIZE

class Serializator:
    PICKLE = 'pickle'
    JSON = 'json'

class TypeContent:
    FILE = 'file'
    DIRECTORY = 'dir'
    SERVER_INFO = 'server_info'
    SUCCESSFUL = 'sent!'
    CLOSE_SIGNAL = 'close'

class System:
    MACOS = 'Darwin'
    LINUX = 'Linux'
    WINDOWS = 'Windows'

class AfterDirSign:
    SIGN = '/' if platform.system() in (System.MACOS, System.LINUX) else '\\'
    UNIX = '/'
    WINDOWS = '\\'
