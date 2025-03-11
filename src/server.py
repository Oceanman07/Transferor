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
    def __init__(self, max_clients, excluded_prefixes, excluded_suffixes, max_size):
        self.__root_directory = "."
        self.__server_system = platform.system()
        self.__max_clients = max_clients
        self.__max_size = max_size
        self.__excluded_prefixes = excluded_prefixes
        self.__excluded_suffixes = excluded_suffixes

    def root_directory(self):
        return self.__root_directory

    def server_system(self):
        return self.__server_system

    def max_clients(self):
        return self.__max_clients

    def max_allowed_size(self):
        return self.__max_size

    def is_valid_size(self, file_path):
        file_size = os.path.getsize(file_path)
        return file_size <= self.__max_size

    def get_excluded_prefixes(self):
        return self.__excluded_prefixes

    def get_excluded_suffixes(self):
        return self.__excluded_suffixes

    def is_check_startpath_name(self):
        return True if self.__excluded_prefixes else False

    def is_check_endpath_name(self):
        return True if self.__excluded_suffixes else False

    def is_valid_startpath_name(self, path):
        if not self.__excluded_prefixes:
            return True
        return all(not os.path.basename(path).startswith(invalid_starting) for invalid_starting in self.__excluded_prefixes)

    def is_valid_endpath_name(self, path): 
        if not self.__excluded_suffixes:
            return True
        return all(not path.endswith(invalid_ending) for invalid_ending in self.__excluded_suffixes)

class Sender:
    def __init__(self, connection: ServerConnection, rules: Rules):
        self.__connection = connection
        self.__rules = rules
        self.__sending = True

    def __sendall_files(self, client, root_directory):
        for path in os.listdir(root_directory):
            relative_path = os.path.join(root_directory, path)
            if os.path.isfile(relative_path):
                if not self.__rules.is_valid_endpath_name(relative_path):
                    continue
                if not self.__rules.is_valid_startpath_name(relative_path):
                    continue
                if not self.__rules.is_valid_size(relative_path):
                    continue
                data = {
                    "content_type": TypeContent.FILE,
                    "file_name": AfterDirSign.SIGN.join(relative_path.split(AfterDirSign.SIGN)[1:]),
                    "file_content": read_file(relative_path)
                }
                self.__connection.send_data(client, data)
            else:
                if not self.__rules.is_valid_endpath_name(relative_path):
                    continue
                if not self.__rules.is_valid_startpath_name(relative_path):
                    continue
                data = {
                    "content_type": TypeContent.DIRECTORY,
                    "dir_name": AfterDirSign.SIGN.join(relative_path.split(AfterDirSign.SIGN)[1:])
                }
                self.__connection.send_data(client, data)
                self.__sendall_files(client, relative_path)

    def __get_sending_files_num(self):
        num = 0
        for dir_path, _, file_names in os.walk(self.__rules.root_directory()):
            for file_name in file_names:
                file_path = os.path.join(dir_path, file_name)
                if os.path.isfile(file_path):
                    num += 1
        return num

    def __send_server_info(self, client):
        self.__connection.send_data(
            client, 
            {
                'content_type': TypeContent.SERVER_INFO,
                'system': self.__rules.server_system(), # sending server system to track the after directory sign
                'total_files': self.__get_sending_files_num()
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
        logging.info(f'Sending files in: {os.getcwd()}')
        logging.info(f'PID: {os.getpid()}')
        logging.info(f'Max clients: {self.__rules.max_clients()}')
        logging.info(f'Max file size: {convert_bytes(self.__rules.max_allowed_size())}')
        if self.__rules.is_check_startpath_name():
            logging.info(f'Files not starting with {self.__rules.get_excluded_prefixes()}')
        if self.__rules.is_check_endpath_name():
            logging.info(f'Files not ending with {self.__rules.get_excluded_suffixes()}')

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

