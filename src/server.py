import os
import time
import logging 
import platform
import threading

from colorama import Fore

from .connector import ServerConnection
from .elements import TypeContent, AfterDirSign
from .utils import read_file, convert_bytes


class Rules:
    def __init__(self, max_clients, excluded_directories, excluded_files, excluded_file_suffixes, max_size):
        self.__root_directory = "."
        self.__server_system = platform.system()
        self.__max_clients = max_clients
        self.__max_size = max_size
        self.__excluded_directories = excluded_directories
        self.__excluded_files = excluded_files
        self.__excluded_file_suffixes = excluded_file_suffixes

    def root_directory(self):
        return self.__root_directory

    def server_system(self):
        return self.__server_system

    def max_clients(self):
        return self.__max_clients

    def max_allowed_size(self):
        return self.__max_size

    def get_excluded_directories(self):
        return self.__excluded_directories

    def get_excluded_files(self):
        return self.__excluded_files

    def get_excluded_file_suffixes(self):
        return self.__excluded_file_suffixes

    def is_valid_directory(self, directory):
        return all(os.path.basename(directory) != os.path.basename(excluded_dir) for excluded_dir in self.__excluded_directories)

    def __is_valid_size(self, file):
        file_size = os.path.getsize(file)
        return file_size <= self.__max_size

    def __is_valid_file(self, file):
        return os.path.basename(file) not in self.__excluded_files

    def __is_valid_file_suffixes(self, file):
        return all(not file.endswith(excluded_suffix) for excluded_suffix in self.__excluded_file_suffixes)

    def is_valid_file(self, file):
        if not self.__is_valid_file(file):
            return False
        if not self.__is_valid_file_suffixes(file):
            return False
        if not self.__is_valid_size(file):
            return False
        return True

class DirSyncSender:
    def __init__(self, connection: ServerConnection, rules: Rules):
        self.__connection = connection
        self.__rules = rules
        self.__sending = True
        self.__sending_files_num = self.__get_sending_files_num(self.__rules.root_directory())

    def __sendall_files(self, client, root_directory):
        for path in os.listdir(root_directory):
            relative_path = os.path.join(root_directory, path)
            if os.path.isfile(relative_path):
                if not self.__rules.is_valid_file(relative_path):
                    continue
                data = {
                    "content_type": TypeContent.FILE,
                    "file_name": AfterDirSign.SIGN.join(relative_path.split(AfterDirSign.SIGN)[1:]),
                    "file_content": read_file(relative_path)
                }
                self.__connection.send_data(client, data)
            else:
                if not self.__rules.is_valid_directory(relative_path):
                    continue
                data = {
                    "content_type": TypeContent.DIRECTORY,
                    "dir_name": AfterDirSign.SIGN.join(relative_path.split(AfterDirSign.SIGN)[1:])
                }
                self.__connection.send_data(client, data)
                self.__sendall_files(client, relative_path)

    def __get_sending_files(self, root_directory):
        for path in os.listdir(root_directory):
            relative_path = os.path.join(root_directory, path)
            if os.path.isfile(relative_path):
                if not self.__rules.is_valid_file(relative_path):
                    continue
                yield relative_path
            else:
                if not self.__rules.is_valid_directory(relative_path):
                    continue
                yield from self.__get_sending_files(relative_path)

    def __get_sending_files_num(self, root_directory):
        return len(list(self.__get_sending_files(root_directory)))

    def __send_server_info(self, client):
        self.__connection.send_data(
            client, 
            {
                'content_type': TypeContent.SERVER_INFO,
                'system': self.__rules.server_system(), # sending server system to track the after directory sign
                'total_files': self.__sending_files_num
            }
        )

    def __handle(self, client):
        addr = self.__connection.get_connection_addr(client)
        self.__sending = True
        self.__send_server_info(client)
        try:
            self.__sendall_files(client, self.__rules.root_directory())
        except (ConnectionResetError, BrokenPipeError):
            # This exception raises when client suddenly losing connection
            self.__connection.disconnect(client)
            logging.info(f'{Fore.RED}>>> Lost connection with {addr}')
            self.__sending = False
            return
        except OSError:
            # This exception raises when keyboardinterupt received
            self.__sending = False
            return 

        self.__connection.send_data(client, TypeContent.CLOSE_SIGNAL)
        self.__connection.disconnect(client)
        self.__sending = False
        logging.info(f'>>> Successfully sending files to {addr}')

    def __init_handling_thread(self, client):
        thread = threading.Thread(target=self.__handle, args=(client,))
        thread.start()

    def __show_server_rules(self):
        logging.info(f'PID: {os.getpid()}')
        logging.info(f'Sending {self.__sending_files_num} files in: {os.getcwd()}')
        logging.info(f'Max clients: {self.__rules.max_clients()}')
        logging.info(f'Max file size: {convert_bytes(self.__rules.max_allowed_size())}')
        if self.__rules.get_excluded_directories():
            logging.info(f'Excluded directories: {self.__rules.get_excluded_directories()}')
        if self.__rules.get_excluded_files():
            logging.info(f'Excluded files: {self.__rules.get_excluded_files()}')
        if self.__rules.get_excluded_file_suffixes():
            logging.info(f'Excluded file suffixes: {self.__rules.get_excluded_file_suffixes()}')

    def run(self):
        self.__show_server_rules()
        self.__connection.start_listening(self.__rules.max_clients())
        logging.info('>>> Start listening for incoming connections')
        
        accepted_clients = 0
        while True:
            conn = self.__connection.accept_connection()
            if not conn['accepted']:
                logging.info(f'>>> Refuse connection to {conn["address"]}')
                continue

            self.__init_handling_thread(conn['connection'])
            logging.info(f'>>> Got a new connection from {conn["address"]}')

            accepted_clients += 1
            if accepted_clients == self.__rules.max_clients():
                while True:
                    if not self.__sending:
                        return
                    time.sleep(1)

