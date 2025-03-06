import os
import time
import logging 
import platform
import threading

from colorama import Fore

from .connector import ServerConnection
from .elements import AfterDirSign
from .utils import read_file, convert_bytes


class Rules:
    def __init__(self, max_clients, excluded_suffixes, max_size):
        self.__root_directory = "."
        self.__server_system = platform.system()
        self.__max_clients = max_clients
        self.__max_size = max_size
        self.__excluded_suffixes = excluded_suffixes

    def root_directory(self):
        return self.__root_directory

    def server_system(self):
        return self.__server_system

    def max_clients(self):
        return self.__max_clients

    def limited_size(self):
        return self.__max_size

    def is_valid_size(self, file_path):
        file_size = os.path.getsize(file_path)
        return file_size <= self.__max_size

    def is_valid_endpath(self, file_path): 
        if not self.__excluded_suffixes:
            return True
        for invalid_ending in self.__excluded_suffixes:
            if file_path.endswith(invalid_ending):
                return False
        return True

class Sender:
    def __init__(self, connection: ServerConnection, rules: Rules):
        self.__connection = connection
        self.__rules = rules
        self.__sending = True

    def __sendall_files(self, client, root_directory):
        for path in os.listdir(root_directory):
            relative_path = os.path.join(root_directory, path)
            if os.path.isfile(relative_path):
                if not self.__rules.is_valid_endpath(relative_path):
                    continue
                if not self.__rules.is_valid_size(relative_path):
                    continue
                data = {
                    "is_file": True,
                    "file_name": AfterDirSign.SIGN.join(relative_path.split(AfterDirSign.SIGN)[1:]),
                    "file_content": read_file(relative_path)
                }
                self.__connection.send_data(client, data)
            else:
                if not self.__rules.is_valid_endpath(relative_path):
                    continue
                data = {
                    "is_file": False,
                    "dir_name": AfterDirSign.SIGN.join(relative_path.split(AfterDirSign.SIGN)[1:])
                }
                self.__connection.send_data(client, data)
                self.__sendall_files(client, relative_path)

    def __handle(self, client):
        addr = self.__connection.get_connection_addr(client)

        self.__sending = True
        self.__connection.send_data(client, self.__rules.server_system())
        try:
            self.__sendall_files(client, self.__rules.root_directory())
        except (ConnectionResetError, BrokenPipeError):
            self.__connection.disconnect(client)
            logging.info(f'{Fore.RED}>>> Lost connection with {addr}')
            self.__sending = False
            return
        except OSError:
            # This exception raises when keyboardinterupt received
            self.__sending = False
            return 

        print('>>> Sent all files <<<')
        self.__connection.send_data(client, '__BruhPlzStop__')
        self.__connection.disconnect(client)
        print(f'>>> Stop {addr} connection')
        self.__sending = False
        logging.info(f'>>> Successfully sending files to {addr}')

    def __init_handling_thread(self, client):
        thread = threading.Thread(target=self.__handle, args=(client,))
        thread.start()

    def run(self):
        logging.info(f'Sending files in: {os.getcwd()}')
        logging.info(f'PID: {os.getpid()}')
        logging.info(f'Max clients: {self.__rules.max_clients()}')
        logging.info(f'Limited size: {convert_bytes(self.__rules.limited_size())}')

        self.__connection.start_listening(2)
        logging.info('>>> Start listening for incoming connections')
        
        accepted_clients = 0
        while True:
            client = self.__connection.accept_connection()
            self.__init_handling_thread(client)

            addr = self.__connection.get_connection_addr(client)
            logging.info(f'>>> Got a new connection from {addr}')

            accepted_clients += 1
            if accepted_clients == self.__rules.max_clients():
                while True:
                    if not self.__sending:
                        return
                    time.sleep(1)

