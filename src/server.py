import os
import socket
import pickle
import struct
import time
import logging 
import platform
import threading

from colorama import Fore

from . import aes, rsa
from .elements import STRUCT_FORMAT, STRUCT_PACKED_LENGTH, TypeContent, AfterDirSign, LARGE_FILE_SIZE
from .utils import read_file, convert_bytes


class Rules:
    def __init__(self, password, max_clients, excluded_directories, excluded_files, excluded_file_suffixes, max_size):
        self.__root_directory = "."
        self.__server_system = platform.system()
        self.__password = password
        self.__max_clients = max_clients
        self.__max_size = max_size
        self.__excluded_directories = excluded_directories
        self.__excluded_files = excluded_files
        self.__excluded_file_suffixes = excluded_file_suffixes

    @property
    def root_directory(self):
        return self.__root_directory

    @property
    def root_directory_name(self):
        return os.getcwd().split(AfterDirSign.SIGN)[-1]

    @property
    def server_system(self):
        return self.__server_system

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

    def is_valid_password(self, password):
        if not self.__password:
            return True
        return password == self.__password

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

class ServerConnection:
    def __init__(self, address_and_port):
        self.__server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.__set_socket_options()
        self.__server.bind(address_and_port)
        self.__symmetric_key = aes.generate_key()

    def __set_socket_options(self):
        # prevent Address already in use error after server cashing then restarting immediately
        self.__server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    def start_listening(self, backlog=10):
        self.__server.listen(backlog)

    def get_symmetric_key(self):
        return self.__symmetric_key

    def accept_connection(self):
        return self.__server.accept()

    def __pack_data(self, data, encrypt=True):
        serialized_data = pickle.dumps(data)
        if encrypt:
            serialized_data = aes.encrypt(self.__symmetric_key, serialized_data)
        length_prefix = struct.pack(STRUCT_FORMAT, len(serialized_data))
        return length_prefix + serialized_data

    def send_data(self, connection, data, encrypt=True):
        if not data['is_large_file']:
            packed_data = self.__pack_data(data, encrypt=encrypt)
            connection.sendall(packed_data)
        else:
            file_content_size = len(data["file_content"])
            data_sent_length = 0
            data_send = {
                'content_type': TypeContent.FILE,
                'is_large_file': True,
                'done': False,
                'file_name': data['file_name'],
                'file_size': data['file_size']
            }
            while data_sent_length < file_content_size:
                chunk = data["file_content"][data_sent_length : data_sent_length + LARGE_FILE_SIZE]
                chunk_size = len(chunk)
                data_send['chunk'] = chunk
                data_send['chunk_size'] = chunk_size
                connection.sendall(self.__pack_data(data_send))

                data_sent_length += chunk_size

            data_send.pop('chunk')
            data_send['done'] = True
            connection.sendall(self.__pack_data(data_send))

    def recv_data(self, connection):
        length_prefix = connection.recv(STRUCT_PACKED_LENGTH)
        length = struct.unpack(STRUCT_FORMAT, length_prefix)[0]

        data = b""
        while len(data) < length:
            chunk = connection.recv(length - len(data))
            data += chunk
            del chunk

        return pickle.loads(data)

    def close(self):
        self.__server.close()

class DirSyncSender(ServerConnection):
    def __init__(self, address_and_port, rules: Rules):
        super().__init__(address_and_port)
        self.__init_public_and_private_keys()
        self.__rules = rules
        self.__sending_files_num, self.__sending_files_size = self.__get_sending_files_info(self.__rules.root_directory)

        self.__connections = []
        self.__connections_dict = {}
        self.__sendings_status = {}
        self.__reached_max_allow_clients = False

    def __init_public_and_private_keys(self):
        rsa.generate_public_and_private_key()

    def __get_sending_files_info(self, root_directory, current_files_num=0, total_size=0):
        for path in os.listdir(root_directory):
            relative_path = os.path.join(root_directory, path)
            if os.path.isfile(relative_path):
                if not self.__rules.is_valid_file(relative_path):
                    continue
                current_files_num += 1
                total_size += os.path.getsize(relative_path)
            else:
                if not self.__rules.is_valid_directory(relative_path):
                    continue
                files_num, size = self.__get_sending_files_info(relative_path, 0)
                current_files_num += files_num
                total_size += size

        return current_files_num, total_size

    def __get_connection_addr(self, connection):
        return self.__connections_dict[connection]

    def __send_server_info(self, client):
        info = {
            'content_type': TypeContent.SERVER_INFO,
            'is_large_file': False,
            'system': self.__rules.server_system, # sending server system to track the after directory sign
            'root_name': self.__rules.root_directory_name,
            'total_files': self.__sending_files_num
        }
        self.send_data(client, info)

    def __sendall_files(self, client, root_directory):
        for path in os.listdir(root_directory):
            relative_path = os.path.join(root_directory, path)
            if os.path.isfile(relative_path):
                if not self.__rules.is_valid_file(relative_path):
                    continue
                file_content = read_file(relative_path)
                file_size = len(file_content)
                data = {
                    "content_type": TypeContent.FILE,
                    "is_large_file": False if file_size < LARGE_FILE_SIZE else True,
                    "file_name": AfterDirSign.SIGN.join(relative_path.split(AfterDirSign.SIGN)[1:]),
                    "file_content": file_content,
                    "file_size": file_size
                }
                self.send_data(client, data)
            else:
                if not self.__rules.is_valid_directory(relative_path):
                    continue
                data = {
                    "content_type": TypeContent.DIRECTORY,
                    "is_large_file": False,
                    "dir_name": AfterDirSign.SIGN.join(relative_path.split(AfterDirSign.SIGN)[1:])
                }
                self.send_data(client, data)
                self.__sendall_files(client, relative_path)

    def __disconnect(self, connection, status=TypeContent.CLOSE_SIGNAL):
        self.send_data(connection, {'content_type': status, 'is_large_file': False})
        connection.close()

    def __remove_connection(self, connection):
        self.__connections.remove(connection)
        self.__connections_dict.pop(connection)

    def close(self):
        list(map(self.__disconnect, self.__connections))
        super().close()

    def __is_done(self):
        # This method only is only called, after reaching the max client
        # which means there's no part of the program modifying the SIZE of self.__sendings_status
        # so there's no need to use GIL
        return all(list(map(lambda conn: self.__sendings_status[conn], self.__connections)))

    def __handle_sending_files(self, client):
        addr = self.__get_connection_addr(client)
        self.__send_server_info(client)
        try:
            self.__sendall_files(client, self.__rules.root_directory)
        except (ConnectionResetError, BrokenPipeError):
            # This exception raises when client suddenly losing connection
            # ResetError on Windows, BrokenPipe on Linux and macOS
            # it means the client socket is not available anymore so just remove (not disconnect)
            self.__remove_connection(client)
            logging.info(f'{Fore.RED}>>> Lost connection with {addr}')
            self.__sendings_status[client] = True
            return
        except OSError:
            # This exception raises when keyboardinterupt received
            # when received keyboardInterupt sender will close in main.py 
            # and in close method it disconnects with all the clients
            # then there are no client available to send data (this error is caught in sendall_files method)
            # the error: Bad file descriptor
            self.__sendings_status[client] = True
            return

        self.__sendings_status[client] = True
        self.__disconnect(client, status=TypeContent.SUCCESSFUL)
        self.__remove_connection(client)
        logging.info(f'>>> Successfully sent files to {addr}')

    def __init_handle_sending_files_thread(self, client):
        thread = threading.Thread(target=self.__handle_sending_files, args=(client,))
        thread.start()

    def __send_symmetric_key_to_client(self, connection, client_public_key):
        encrypted_symmetric_key = rsa.encrypt(client_public_key, self.get_symmetric_key())
        data = {
            'accepted': True,
            'is_large_file': False,
            'encrypted_symmetric_key': encrypted_symmetric_key
        }
        self.send_data(connection, data, encrypt=False)

    def __extract_client_password(self, encrypted_password):
        private_pem_key = rsa.get_private_pem_key()
        private_key = rsa.load_private_key(private_pem_key)
        return rsa.decrypt(private_key, encrypted_password).decode()

    def __recv_requirements(self, connection):
        requirements = self.recv_data(connection)
        return {
            'password': self.__extract_client_password(requirements['encrypted_password']),
            'public_key': rsa.load_public_key(requirements['public_pem_key'])
        }

    def __send_server_pubic_pem_key(self, connection):
        public_pem_key = rsa.get_public_pem_key()
        data = {
            'is_large_file': False,
            'public_pem_key': public_pem_key
        }
        self.send_data(connection, data, encrypt=False)

    def __refuse_connection(self, connection, error="error"):
        response = {
            'accepted': False,
            'is_large_file': False,
            'error': error
        }
        self.send_data(connection, response, encrypt=False)

    def __handle_login_request(self):
        try:
            connection, addr = self.accept_connection()
        except ConnectionAbortedError:
            # This exception raises when reaching max clients
            # which exits the program when succesfully sent files to all the clients
            # before exiting it close the server in the parent class
            # so the server cannot wait to accept a new connection 
            # the error: [Errno 53] Software caused connection abort
            return {
                'accepted': False,
                'exit': True,
            }

        self.__send_server_pubic_pem_key(connection)
        requirements = self.__recv_requirements(connection)

        # Refuse to join <= Reaching max allowed clients
        if self.__reached_max_allow_clients:
            self.__refuse_connection(connection, error="Max clients reached")
            return {
                'accepted': False,
                'exit': False,
                'address': addr
            }
        # Refuse to join <= Wrong password
        if not self.__rules.is_valid_password(requirements['password']):
            self.__refuse_connection(connection, error="Invalid password")
            return {
                'accepted': False,
                'exit': False,
                'address': addr
            }

        self.__send_symmetric_key_to_client(connection, requirements['public_key'])
        self.__connections.append(connection)
        self.__connections_dict[connection] = addr
        self.__sendings_status[connection] = False
        return {
            'accepted': True,
            'connection': connection,
            'address': addr
        }

    def __show_server_rules(self):
        logging.info(f'PID: {os.getpid()}')
        logging.info(f'Sending {self.__sending_files_num} files in: {os.getcwd()}')
        logging.info(f'Total size: {convert_bytes(self.__sending_files_size)}')
        logging.info(f'Password: {self.__rules.password}')
        logging.info(f'Max clients: {self.__rules.max_clients}')
        logging.info(f'Max file size: {convert_bytes(self.__rules.max_allowed_size)}')
        if self.__rules.excluded_directories:
            logging.info(f'Excluded directories: {self.__rules.excluded_directories}')
        if self.__rules.excluded_files:
            logging.info(f'Excluded files: {self.__rules.excluded_files}')
        if self.__rules.excluded_file_suffixes:
            logging.info(f'Excluded file suffixes: {self.__rules.excluded_file_suffixes}')

    def __exit_when_done(self):
        while True:
            if self.__is_done():
                super().close()
                exit()
            time.sleep(1)

    def run(self):
        self.__show_server_rules()
        self.start_listening()
        logging.info('>>> Start listening for incoming connections')

        accepted_clients = 0
        while True:
            conn = self.__handle_login_request()
            if not conn['accepted']:
                if conn['exit']:
                    return
                logging.info(f'>>> {Fore.RED}Refuse connection to {conn["address"]}')
            else:
                self.__init_handle_sending_files_thread(conn['connection'])
                logging.info(f'>>> Sending files to {conn["address"]}')

                accepted_clients += 1
                if accepted_clients == self.__rules.max_clients:
                    self.__reached_max_allow_clients = True
                    exit_thread = threading.Thread(target=self.__exit_when_done)
                    exit_thread.start()

