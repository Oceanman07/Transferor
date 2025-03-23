import platform

_1_MB = 1024 * 1024

DEFAULT_PORT = 50000
DEFAULT_MAX_CLIENTS = 1
DEFAULT_MAX_SIZE = 50 * _1_MB
LARGE_FILE_SIZE = 7 * _1_MB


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
