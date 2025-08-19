import os
import json
import base64
import socket
import pickle
import struct
import logging

from colorama import Fore, Style

from .rules import ClientRules
from . import aes, rsa
from .elements import STRUCT_FORMAT, STRUCT_PACKED_LENGTH, Serializer, TypeContent
from .utils import change_working_dir, convert_bytes, correct_after_directory_sign, create_directory, write_file


class ClientConnection:
    def __init__(self, address_and_port, serializer):
        self.__connection = self.__init_client_socket()
        self.__connect_to_server(address_and_port)

        self.__serializer = serializer
        self.__private_key, self.__public_key = rsa.generate_keys()
        self.__symmetric_key = None

    @property
    def private_key(self):
        return self.__private_key

    @property
    def public_key(self):
        if self.__serializer == Serializer.JSON:
            return self.__public_key.decode()
        return self.__public_key

    def __init_client_socket(self):
        return socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    def __connect_to_server(self, address_and_port):
        try:
            self.__connection.connect(address_and_port)
        except ConnectionRefusedError:
            logging.info('Server is not available')
            exit()

    def init_symmetric_key(self, key):
        self.__symmetric_key = key

    def send_data(self, data):
        if self.__serializer == Serializer.PICKLE:
            serialized_data = pickle.dumps(data)
        elif self.__serializer == Serializer.JSON:
            serialized_data = json.dumps(data).encode()

        prefix_length = struct.pack(STRUCT_FORMAT, len(serialized_data))
        self.__connection.sendall(prefix_length + serialized_data)

    def __unpack_data(self, data, is_encrypted):
        if is_encrypted:
            data = aes.decrypt(self.__symmetric_key, data)

        if self.__serializer == Serializer.PICKLE:
            return pickle.loads(data)
        elif self.__serializer == Serializer.JSON:
            return json.loads(data.decode())

    def recv_data(self, is_encrypted=True):
        prefix_length = self.__connection.recv(STRUCT_PACKED_LENGTH)
        length = struct.unpack(STRUCT_FORMAT, prefix_length)[0]

        data = b""
        while len(data) < length:
            chunk = self.__connection.recv(length - len(data))
            data += chunk

        return self.__unpack_data(data, is_encrypted)

    def close(self):
        self.__connection.close()

class DirSyncReceiver(ClientConnection):
    def __init__(self, address_and_port, rules: ClientRules):
        self.__rules = rules
        super().__init__(address_and_port, self.__rules.serializer)
        self.__server_system = None
        self.__total_receiving_file_nums = 0
        self.__writting_large_file = False
        self.__current_large_file_size = 0
        self.__transfered_files_num = 0

    def __decrypt_symmetric_key(self, encrypted_symmetric_key):
        if self.__rules.serializer == Serializer.JSON:
            encrypted_symmetric_key = base64.b64decode(encrypted_symmetric_key)

        return rsa.decrypt(self.private_key, encrypted_symmetric_key)

    def __send_requirements(self, server_public_key, password):
        encrypted_password = rsa.encrypt(server_public_key, password.encode())

        if self.__rules.serializer == Serializer.JSON:
            encrypted_password = base64.b64encode(encrypted_password).decode()

        data = {
            'encrypted_password': encrypted_password,
            'client_public_key': self.public_key
        }
        self.send_data(data)

    def __recv_server_public_key(self):
        data = self.recv_data(is_encrypted=False)
        server_public_key = data['server_public_key']

        if self.__rules.serializer == Serializer.JSON:
            server_public_key = server_public_key.encode()

        return server_public_key

    def login(self, password):
        try:
            # first receive the server's public key to protect the password
            server_public_key = self.__recv_server_public_key()
        except pickle.UnpicklingError:
            logging.info(f'Invalid serialization format - Server probably uses JSON')
            exit()
        except UnicodeDecodeError:
            logging.info(f'Invalid serialization format - Server probably uses PICKLE')
            exit()

        # send password (encrypted by server public key)
        # and client public key (to encrypt aes key if server accepts)
        self.__send_requirements(server_public_key, password)

        server_response = self.recv_data(is_encrypted=False)
        if not server_response["accepted"]:
            logging.info(server_response["error"])
            exit()

        logging.info('>>> Server accepted')
        symmetric_key = self.__decrypt_symmetric_key(server_response['encrypted_symmetric_key'])
        self.init_symmetric_key(symmetric_key)

    def __write_file(self, data, large_file=False):
        file_name = correct_after_directory_sign(data['file_name'], self.__server_system)
        file_content = data['file_content'] if not large_file else data['chunk']
        mode = 'ab' if large_file and self.__writting_large_file else 'wb'

        if self.__rules.serializer == Serializer.JSON:
            file_content = base64.b64decode(file_content)

        try:
            write_file(os.path.join(os.getcwd(), file_name), file_content, mode=mode)
        except OSError:
            # this exception raises when trying to write "Icon\r" (Icon directory file) from macOS
            logging.info(f'{Fore.RED}>>> Failed to write {file_name}')

    def __log_written_file(self, file_name, file_size):
        self.__transfered_files_num += 1
        logging.info(f'{Style.BRIGHT}Transfered [{str(self.__transfered_files_num).zfill(len(str(self.__total_receiving_file_nums)))}/{self.__total_receiving_file_nums}]{Style.RESET_ALL}     {file_name}: {convert_bytes(file_size)}')

    def __log_during_writting_large_file(self, file_name, file_size, chunk_size):
        self.__current_large_file_size += chunk_size
        logging.info(f'{Style.BRIGHT}Transfering{" " * (8 + 2 * len(str(self.__total_receiving_file_nums)))}{Style.RESET_ALL}{file_name}: {convert_bytes(self.__current_large_file_size)}/{convert_bytes(file_size)}')

    def run(self):
        while True:
            try:
                data = self.recv_data()
            except struct.error:
                # This exception raises when server suddenly closes
                # by closing Terminal (running tab), power off, network issue
                # not by actively pressing Ctrl+C (Server will send close signal)
                logging.info(f'{Fore.RED}>>> Lost connection to server - Server probably crashed')
                return

            if data['content_type'] == TypeContent.SERVER_INFO:
                self.__server_system = data['system']
                self.__total_receiving_file_nums = data['total_files']
                if self.__rules.is_create_new_directory:
                    root_directory_name = data['root_name']
                    change_working_dir(root_directory_name)

                logging.info(f'>>> Start receiving {data["total_files"]} files ({convert_bytes(data["total_size"])})')

            elif data['content_type'] == TypeContent.FILE:
                if not data['is_large_file']:
                    self.__write_file(data)
                    self.__log_written_file(data['file_name'], data['file_size'])
                else:
                    if data['done']:
                        self.__writting_large_file = False
                        self.__current_large_file_size = 0
                        self.__log_written_file(data['file_name'], data['file_size'])
                    else:
                        self.__writting_large_file = True
                        self.__write_file(data, large_file=True)
                        self.__log_during_writting_large_file(data['file_name'], data['file_size'], data['chunk_size'])

            elif data['content_type'] == TypeContent.DIRECTORY:
                directory_name = correct_after_directory_sign(data['dir_name'], self.__server_system)
                create_directory(directory_name)

            elif data['content_type'] == TypeContent.CLOSE_SIGNAL:
                logging.info(f'{Fore.RED}>>> Server is closed')
                self.close()
                return

            elif data['content_type'] == TypeContent.SUCCESSFUL:
                logging.info('>>> Succesfully received')
                self.close()
                return

