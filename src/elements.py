import platform


DEFAULT_PORT = 50000
DEFAULT_MAX_CLIENTS = 1
DEFAULT_MAX_SIZE = 50 * 1024 * 1024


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
