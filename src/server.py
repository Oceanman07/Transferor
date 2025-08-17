import os
import socket
import pickle
import json
import base64
import struct
import time
import logging
import platform
import threading

from colorama import Fore

from . import aes, rsa
from .elements import CHUNK_FOR_LARGE_SIZE, STRUCT_FORMAT, STRUCT_PACKED_LENGTH, Serializer, TypeContent, AfterDirSign, LARGE_FILE_SIZE
from .utils import read_file, convert_bytes


class Rules:
    def __init__(self, serializer, password, max_clients, excluded_directories, excluded_files, excluded_file_suffixes, max_size):
        self.__serializer = serializer
        self.__root_directory = "."
        self.__server_system = platform.system()
        self.__password = password
        self.__max_clients = max_clients
        self.__max_size = max_size
        self.__excluded_directories = excluded_directories
        self.__excluded_files = excluded_files
        self.__excluded_file_suffixes = excluded_file_suffixes

    @property
    def serializer(self):
        return self.__serializer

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
    def __init__(self, address_and_port, rules: Rules):
        self.__server = self.__init_socket()
        self.__set_socket_options()
        self.__bind(address_and_port)

        self.__rules = rules
        self.__symmetric_key = aes.generate_key()

    def __init_socket(self):
        return socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    def __bind(self, address_and_port):
        try:
            self.__server.bind(address_and_port)
        except OSError:
            raise Exception(f'{address_and_port[0]} might not be your IP address')

    def __set_socket_options(self):
        # prevent Address already in use error after server cashing then restarting immediately
        self.__server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    def start_listening(self, backlog=10):
        self.__server.listen(backlog)

    def accept_connection(self):
        return self.__server.accept()

    @property
    def symmetric_key(self):
        return self.__symmetric_key

    @property
    def rules(self):
        return self.__rules

    def __pack_data(self, data, encrypt=True):
        if self.rules.serializer == Serializer.PICKLE:
            serialized_data = pickle.dumps(data)
        elif self.rules.serializer == Serializer.JSON:
            serialized_data = json.dumps(data).encode()

        if encrypt:
            serialized_data = aes.encrypt(self.__symmetric_key, serialized_data)
        length_prefix = struct.pack(STRUCT_FORMAT, len(serialized_data))
        return length_prefix + serialized_data

    def send_data(self, connection, data, encrypt=True):
        packed_data = self.__pack_data(data, encrypt=encrypt)
        connection.sendall(packed_data)

    def recv_data(self, connection):
        length_prefix = connection.recv(STRUCT_PACKED_LENGTH)
        length = struct.unpack(STRUCT_FORMAT, length_prefix)[0]

        data = b""
        while len(data) < length:
            chunk = connection.recv(length - len(data))
            data += chunk
            del chunk

        if self.rules.serializer == Serializer.PICKLE:
            return pickle.loads(data)
        elif self.rules.serializer == Serializer.JSON:
            return json.loads(data.decode())

    def close(self):
        self.__server.close()

class DirSyncSender(ServerConnection):
    def __init__(self, address_and_port, rules: Rules):
        super().__init__(address_and_port, rules)
        self.__init_public_and_private_keys()
        self.__sending_files_num, self.__sending_files_size = self.__get_sending_files_info(self.rules.root_directory)

        self.__connections = []
        self.__connections_dict = {}
        self.__sending_status = {}
        self.__reached_max_allowed_client = False

    def __init_public_and_private_keys(self):
        rsa.generate_public_and_private_key()

    def __get_sending_files_info(self, root_directory, current_files_num=0, total_size=0):
        for path in os.listdir(root_directory):
            relative_path = os.path.join(root_directory, path)
            if os.path.isfile(relative_path):
                if not self.rules.is_valid_file(relative_path):
                    continue
                current_files_num += 1
                total_size += os.path.getsize(relative_path)
            else:
                if not self.rules.is_valid_directory(relative_path):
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
            'system': self.rules.server_system, # sending server system to track the after directory sign
            'root_name': self.rules.root_directory_name,
            'total_files': self.__sending_files_num,
            'total_size': self.__sending_files_size
        }
        self.send_data(client, info)

    def __handle_small_file(self, client, file_path):
        file_content = read_file(file_path)
        if self.rules.serializer == Serializer.JSON:
            file_content = base64.b64encode(file_content).decode()
        data = {
            "content_type": TypeContent.FILE,
            "is_large_file": False,
            "file_name": AfterDirSign.SIGN.join(file_path.split(AfterDirSign.SIGN)[1:]),
            "file_content": file_content,
            "file_size": os.path.getsize(file_path)
        }
        self.send_data(client, data)

    def __handle_large_file(self, client, file_path):
        data = {
            'content_type': TypeContent.FILE,
            'is_large_file': True,
            'done': False,
            'file_name': AfterDirSign.SIGN.join(file_path.split(AfterDirSign.SIGN)[1:]),
            'file_size': os.path.getsize(file_path),
            'chunk': b"",
            'chunk_size': 0,
        }
        with open(file_path, 'rb') as f:
            while True:
                chunk = f.read(CHUNK_FOR_LARGE_SIZE)
                if not chunk:
                    break

                data['chunk_size'] = len(chunk)
                if self.rules.serializer == Serializer.JSON:
                    chunk = base64.b64encode(chunk).decode()

                data['chunk'] = chunk
                self.send_data(client, data)

        data.pop('chunk')
        data.pop('chunk_size')
        data['done'] = True
        self.send_data(client, data)

    def __sendall_files(self, client, root_directory):
        for path in os.listdir(root_directory):
            relative_path = os.path.join(root_directory, path)

            if os.path.isfile(relative_path):
                if not self.rules.is_valid_file(relative_path):
                    continue

                # one-shot for file size <= 7MB
                if os.path.getsize(relative_path) <= LARGE_FILE_SIZE:
                    self.__handle_small_file(client, relative_path)
                else:
                    self.__handle_large_file(client, relative_path)

            else:
                if not self.rules.is_valid_directory(relative_path):
                    continue
                data = {
                    "content_type": TypeContent.DIRECTORY,
                    "dir_name": AfterDirSign.SIGN.join(relative_path.split(AfterDirSign.SIGN)[1:])
                }
                self.send_data(client, data)
                self.__sendall_files(client, relative_path)

    def __disconnect(self, connection, status=TypeContent.CLOSE_SIGNAL):
        self.send_data(connection, {'content_type': status})
        connection.close()

    def __remove_connection(self, connection):
        self.__connections.remove(connection)
        self.__connections_dict.pop(connection)

    def close(self):
        list(map(self.__disconnect, self.__connections))
        super().close()

    def __is_done(self):
        # This method only is only called after reaching the max clients num
        # which means there's no part of the program modifying the SIZE of self.__sending_status
        # so there's no need to use GIL
        return all(list(map(lambda conn: self.__sending_status[conn], self.__connections)))

    def __handle_sending_files(self, client):
        addr = self.__get_connection_addr(client)
        self.__send_server_info(client)
        try:
            self.__sendall_files(client, self.rules.root_directory)
        except (ConnectionResetError, BrokenPipeError) as e:
            # This exception raises when client suddenly losing connection
            # ResetError on Windows, BrokenPipe on Linux and macOS
            # it means the client socket is not available anymore so just remove (not disconnect)
            self.__remove_connection(client)
            self.__sending_status[client] = True
            logging.info(f'{Fore.RED}>>> Lost connection with {addr} - {e}')
            return
        except OSError:
            # This exception raises when keyboardinterupt received
            # when received keyboardInterupt sender will close in main.py 
            # and in close method it disconnects with all the clients
            # then there are no client available to send data (this error is caught in sendall_files method)
            # the error: Bad file descriptor
            self.__sending_status[client] = True
            return

        self.__sending_status[client] = True
        self.__disconnect(client, status=TypeContent.SUCCESSFUL)
        self.__remove_connection(client)
        logging.info(f'>>> Successfully sent files to {addr}')

    def __init_handle_sending_files_thread(self, client):
        thread = threading.Thread(target=self.__handle_sending_files, args=(client,))
        thread.start()

    def __send_symmetric_key_to_client(self, connection, client_public_key):
        encrypted_symmetric_key = rsa.encrypt(client_public_key, self.symmetric_key)

        if self.rules.serializer == Serializer.JSON:
            encrypted_symmetric_key = base64.b64encode(encrypted_symmetric_key).decode()

        data = {
            'accepted': True,
            'encrypted_symmetric_key': encrypted_symmetric_key
        }
        self.send_data(connection, data, encrypt=False)

    def __decrypt_client_password(self, encrypted_password):
        private_pem_key = rsa.get_private_pem_key()
        private_key = rsa.load_private_key(private_pem_key)
        return rsa.decrypt(private_key, encrypted_password).decode()

    def __recv_requirements(self, connection):
        requirements = self.recv_data(connection)
        encrypted_password = requirements['encrypted_password']
        public_pem_key = requirements['public_pem_key']

        if self.rules.serializer == Serializer.JSON:
            encrypted_password = base64.b64decode(encrypted_password)
            public_pem_key = requirements['public_pem_key'].encode()

        return {
            'password': self.__decrypt_client_password(encrypted_password),
            'public_key': rsa.load_public_key(public_pem_key)
        }

    def __send_server_pubic_pem_key(self, connection):
        public_pem_key = rsa.get_public_pem_key()

        if self.rules.serializer == Serializer.JSON:
            public_pem_key = public_pem_key.decode()

        data = {
            'public_pem_key': public_pem_key
        }
        self.send_data(connection, data, encrypt=False)

    def __refuse_connection(self, connection, error="error"):
        response = {
            'accepted': False,
            'error': error
        }
        self.send_data(connection, response, encrypt=False)

    def __handle_login_request(self):
        try:
            connection, addr = self.accept_connection()
        except (ConnectionAbortedError, OSError):
            # This exception raises when reaching max clients
            # which exits the program when succesfully sent files to all the clients
            # before exiting it close the server in the parent class
            # so the server cannot wait to accept a new connection
            # ConnectionAbortedError on macOS, OSError on Windows
            return {
                'accepted': False,
                'exit': True,
            }

        self.__send_server_pubic_pem_key(connection)
        try:
            requirements = self.__recv_requirements(connection)
        except struct.error:
            raise Exception(f'{Fore.RED}>>> Failed to communicate with {addr} - Probably wrong serialization format')

        # Refuse to join <= Reaching max allowed clients
        if self.__reached_max_allowed_client:
            error = "Max clients reached"
            self.__refuse_connection(connection, error=error)
            return {
                'accepted': False,
                'exit': False,
                'address': addr,
                'error': error
            }
        # Refuse to join <= Wrong password
        if not self.rules.is_valid_password(requirements['password']):
            error = "Invalid password"
            self.__refuse_connection(connection, error=error)
            return {
                'accepted': False,
                'exit': False,
                'address': addr,
                'error': error
            }

        self.__send_symmetric_key_to_client(connection, requirements['public_key'])
        self.__connections.append(connection)
        self.__connections_dict[connection] = addr
        self.__sending_status[connection] = False
        return {
            'accepted': True,
            'connection': connection,
            'address': addr
        }

    def __show_server_rules(self):
        logging.info(f'PID: {os.getpid()}')
        logging.info(f'Serialization format: {self.rules.serializer}')
        logging.info(f'Sending {self.__sending_files_num} files in: {os.getcwd()}')
        logging.info(f'Total size: {convert_bytes(self.__sending_files_size)}')
        logging.info(f'Password: {self.rules.password}')
        logging.info(f'Max clients: {self.rules.max_clients}')
        logging.info(f'Max file size: {convert_bytes(self.rules.max_allowed_size)}')
        if self.rules.excluded_directories:
            logging.info(f'Excluded directories: {self.rules.excluded_directories}')
        if self.rules.excluded_files:
            logging.info(f'Excluded files: {self.rules.excluded_files}')
        if self.rules.excluded_file_suffixes:
            logging.info(f'Excluded file suffixes: {self.rules.excluded_file_suffixes}')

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
            try:
                conn = self.__handle_login_request()
            except Exception as e:
                logging.info(e)
                continue

            if not conn['accepted']:
                if conn['exit']:
                    return
                logging.info(f'{Fore.RED}>>> Refuse connection to {conn["address"]} - {conn["error"]}')
            else:
                self.__init_handle_sending_files_thread(conn['connection'])
                logging.info(f'>>> Sending files to {conn["address"]}')

                accepted_clients += 1
                if accepted_clients == self.rules.max_clients:
                    self.__reached_max_allowed_client = True
                    exit_thread = threading.Thread(target=self.__exit_when_done)
                    exit_thread.start()

