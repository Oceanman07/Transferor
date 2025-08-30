import os
import platform

from .elements import PathSeparator
from .utils import digest_password_and_nonce


class ServerRules:
    def __init__(self, serializer, password, max_clients, max_size, excluded_directories, excluded_files, excluded_file_suffixes, verbose):
        self.__server_system = platform.system()
        self.__root_directory = "."
        self.__serializer = serializer
        self.__password = password
        self.__max_clients = max_clients
        self.__max_size = max_size
        self.__excluded_directories = excluded_directories
        self.__excluded_files = excluded_files
        self.__excluded_file_suffixes = excluded_file_suffixes
        self.__verbose = verbose

    @property
    def server_system(self):
        return self.__server_system

    @property
    def root_directory(self):
        return self.__root_directory

    @property
    def root_directory_name(self):
        return os.getcwd().split(PathSeparator.SIGN)[-1]

    @property
    def serializer(self):
        return self.__serializer

    @property
    def password(self):
        return self.__password

    @property
    def max_clients(self):
        return self.__max_clients

    @property
    def max_allowed_size(self):
        return self.__max_size

    @property
    def excluded_directories(self):
        return self.__excluded_directories

    @property
    def excluded_files(self):
        return self.__excluded_files

    @property
    def excluded_file_suffixes(self):
        return self.__excluded_file_suffixes

    def is_valid_token(self, client_auth_token, nonce):
        return client_auth_token == digest_password_and_nonce(self.__password, nonce)

    def is_valid_directory(self, directory):
        return all(os.path.basename(directory) != os.path.basename(excluded_dir) for excluded_dir in self.__excluded_directories)

    def __is_valid_size(self, file):
        file_size = os.path.getsize(file)
        return file_size <= self.__max_size

    def __is_valid_filename(self, file):
        return os.path.basename(file) not in self.__excluded_files

    def __is_valid_file_suffixes(self, file):
        return all(not file.endswith(excluded_suffix) for excluded_suffix in self.__excluded_file_suffixes)

    def is_valid_file(self, file):
        if not self.__is_valid_filename(file):
            return False
        if not self.__is_valid_file_suffixes(file):
            return False
        if not self.__is_valid_size(file):
            return False
        return True

    def is_verbose(self):
        return self.__verbose

class ClientRules:
    def __init__(self, serializer, password, is_create_new_directory):
        self.__serializer = serializer
        self.__password = password
        self.__is_create_new_directory = is_create_new_directory

    @property
    def serializer(self):
        return self.__serializer

    @property
    def password(self):
        return self.__password

    @property
    def is_create_new_directory(self):
        return self.__is_create_new_directory

