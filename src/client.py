import base64
import json
import os
import socket
import pickle
import struct
import logging

from colorama import Fore, Style

from . import aes, rsa
from .elements import STRUCT_FORMAT, STRUCT_PACKED_LENGTH, Serializer, TypeContent, AfterDirSign, System
from .utils import convert_bytes, write_file


class ClientConnection:
    def __init__(self, address_and_port, serializer):
        self.__connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.__connection.connect(address_and_port)
        except ConnectionRefusedError:
            raise Exception('Server is not available')

        self.__serializer = serializer
        self.__symmetric_key = None

    def init_symmetric_key(self, key):
        self.__symmetric_key = key

    @property
    def serializer(self):
        return self.__serializer

    def send_data(self, data):
        if self.serializer == Serializer.PICKLE:
            serialized_data = pickle.dumps(data)
        elif self.serializer == Serializer.JSON:
            serialized_data = json.dumps(data).encode()

        prefix_length = struct.pack(STRUCT_FORMAT, len(serialized_data))
        self.__connection.sendall(prefix_length + serialized_data)

    def __unpack_data(self, data, is_encrypted):
        if is_encrypted:
            data = aes.decrypt(self.__symmetric_key, data)

        if self.serializer == Serializer.PICKLE:
            return pickle.loads(data)
        elif self.serializer == Serializer.JSON:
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
    def __init__(self, address_and_port, serializer, create_new_directory=False):
        super().__init__(address_and_port, serializer)
        self.__init_public_and_private_key()
        self.__create_new_directory = create_new_directory
        self.__server_system = None
        self.__total_receiving_file_nums = 0
        self.__writting_large_file = False
        self.__current_large_file_size = 0

    def __init_public_and_private_key(self):
        rsa.generate_public_and_private_key()

    def __correct_after_directory_sign(self, path):
        # Macos cannot recognize before '\\' is a directory, Windows recognizes '\' is a directory
        return path.replace(AfterDirSign.WINDOWS, AfterDirSign.UNIX) if self.__server_system == System.WINDOWS else path

    def __write_file(self, data, large_file=False):
        file_name = self.__correct_after_directory_sign(data['file_name'])
        file_content = data['file_content'] if not large_file else data['chunk']
        mode = 'ab' if large_file and self.__writting_large_file else 'wb'
        try:
            if self.serializer == Serializer.JSON:
                file_content = base64.b64decode(file_content)
            write_file(os.path.join(os.getcwd(), file_name), file_content, mode=mode)
        except OSError:
            # this exception raises when trying to write "Icon\r" (Icon file) from macOS
            logging.info(f'{Fore.RED}>>> Failed to write {file_name}')

    def __make_dir(self, data):
        dir_name = self.__correct_after_directory_sign(data['dir_name'])
        os.makedirs(os.path.join(os.getcwd(), dir_name), exist_ok=True)

    def __change_dir(self, directory):
        os.makedirs(directory, exist_ok=True)
        os.chdir(directory)

    def __decrypt_symmetric_key(self, encrypted_symmetric_key):
        private_pem_key = rsa.get_private_pem_key()
        private_key = rsa.load_private_key(private_pem_key)

        if self.serializer == Serializer.PICKLE:
            return rsa.decrypt(private_key, encrypted_symmetric_key)
        elif self.serializer == Serializer.JSON:
            return rsa.decrypt(private_key, base64.b64decode(encrypted_symmetric_key))

    def __recv_server_public_key(self):
        data = self.recv_data(is_encrypted=False)
        if self.serializer == Serializer.PICKLE:
            return rsa.load_public_key(data['public_pem_key'])
        elif self.serializer == Serializer.JSON:
            return rsa.load_public_key(data['public_pem_key'].encode())

    def __send_requirements(self, server_public_key, password):
        if self.serializer == Serializer.PICKLE:
            encrypted_password = rsa.encrypt(server_public_key, password.encode())
            public_pem_key = rsa.get_public_pem_key()
        elif self.serializer == Serializer.JSON:
            encrypted_password = base64.b64encode(rsa.encrypt(server_public_key, password.encode())).decode()
            public_pem_key = rsa.get_public_pem_key().decode()
        data = {
            'encrypted_password': encrypted_password,
            'public_pem_key': public_pem_key
        }
        self.send_data(data)

    def login(self, password):
        # First receive the server's public key to protect the password
        try:
            server_public_key = self.__recv_server_public_key()
        except pickle.UnpicklingError:
            logging.info(f'{Fore.RED}Invalid serialization format - Server probably uses JSON')
            exit()
        except UnicodeDecodeError:
            logging.info(f'{Fore.RED}Invalid serialization format - Server probably uses PICKLE')
            exit()

        self.__send_requirements(server_public_key, password)

        server_response = self.recv_data(is_encrypted=False)
        if not server_response["accepted"]:
            logging.info(server_response["error"])
            exit()

        logging.info('>>> Server accepted')
        symmetric_key = self.__decrypt_symmetric_key(server_response['encrypted_symmetric_key'])
        self.init_symmetric_key(symmetric_key)

    def run(self):
        transfered_file_nums = 0
        while True:
            try:
                data = self.recv_data()
            except struct.error:
                logging.info(f'{Fore.RED}>>> Lost connection to server')
                return

            if data['content_type'] == TypeContent.SERVER_INFO:
                self.__server_system = data['system']
                self.__total_receiving_file_nums = data['total_files']
                if self.__create_new_directory:
                    root_directory_name = data['root_name']
                    self.__change_dir(root_directory_name)

            elif data['content_type'] == TypeContent.FILE:
                if not data['is_large_file']:
                    self.__write_file(data)
                    transfered_file_nums += 1
                    logging.info(f'{Fore.CYAN}Transfered [{str(transfered_file_nums).zfill(len(str(self.__total_receiving_file_nums)))}/{self.__total_receiving_file_nums}]{Style.RESET_ALL}     {data["file_name"]}: {convert_bytes(data["file_size"])}')
                else:
                    if data['done']:
                        self.__writting_large_file = False
                        self.__current_large_file_size = 0
                        transfered_file_nums += 1
                        logging.info(f'{Fore.CYAN}Transfered [{str(transfered_file_nums).zfill(len(str(self.__total_receiving_file_nums)))}/{self.__total_receiving_file_nums}]{Style.RESET_ALL}     {data["file_name"]}: {convert_bytes(data["file_size"])}')
                    else:
                        self.__writting_large_file = True
                        self.__write_file(data, large_file=True)
                        self.__current_large_file_size += data['chunk_size']
                        logging.info(f'{Fore.CYAN}Transfering{" " * (8 + 2 * len(str(self.__total_receiving_file_nums)))}{Style.RESET_ALL}{data["file_name"]}: {convert_bytes(self.__current_large_file_size)}/{convert_bytes(data["file_size"])}')

            elif data['content_type'] == TypeContent.DIRECTORY:
                self.__make_dir(data)

            elif data['content_type'] == TypeContent.CLOSE_SIGNAL:
                logging.info('>>> Server is closed')
                self.close()
                return

            elif data['content_type'] == TypeContent.SUCCESSFUL:
                logging.info('>>> Succesfully received')
                self.close()
                return

