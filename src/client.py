import os
import sys
import json
import base64
import socket
import pickle
import struct
import logging

from colorama import Fore, Style

from . import aes, rsa
from .config import Config
from .elements import Serializer, TypeContent, STRUCT_FORMAT, STRUCT_PACKED_LENGTH
from .utils import (
    write_file,
    convert_bytes,
    create_directory,
    change_working_dir,
    correct_path_separator,
    digest_password_and_nonce,
)


class Client:
    def __init__(self, config: Config):
        self.__config = config
        self.__client = self.__init_client_socket()
        self.__connect_to_server()
        self.__symmetric_key = aes.generate_key()

    @property
    def symmetric_key(self):
        return self.__symmetric_key

    def __init_client_socket(self):
        return socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    def __connect_to_server(self):
        try:
            self.__client.connect(self.__config.address_and_port)
        except ConnectionRefusedError:
            logging.info("Server is not available")
            sys.exit(0)

    def send_data(self, data):
        if self.__config.serializer == Serializer.PICKLE:
            serialized_data = pickle.dumps(data)
        elif self.__config.serializer == Serializer.JSON:
            serialized_data = json.dumps(data).encode()

        prefix_length = struct.pack(STRUCT_FORMAT, len(serialized_data))
        self.__client.sendall(prefix_length + serialized_data)

    def recv_data(self, is_encrypted=True):
        prefix_length = self.__client.recv(STRUCT_PACKED_LENGTH)
        length = struct.unpack(STRUCT_FORMAT, prefix_length)[0]

        data = b""
        while len(data) < length:
            chunk = self.__client.recv(length - len(data))
            data += chunk

        if is_encrypted:
            data = aes.decrypt(self.symmetric_key, data)

        if self.__config.serializer == Serializer.PICKLE:
            return pickle.loads(data)
        elif self.__config.serializer == Serializer.JSON:
            return json.loads(data.decode())

    def close(self):
        self.__client.close()


class LoginRequestClient:
    def __init__(self, client: Client, config: Config):
        self.__client = client
        self.__config = config

    def __recv_public_key_and_challenge_nonce(self):
        data = self.__client.recv_data(is_encrypted=False)
        public_key = data["public_key"]
        nonce = data["nonce"]

        if self.__config.serializer == Serializer.JSON:
            public_key = public_key.encode()
            nonce = base64.b64decode(nonce)

        return public_key, nonce

    def __encrypt_login_data(self, public_key, login_data):
        if self.__config.serializer == Serializer.PICKLE:
            serialized_login_data = pickle.dumps(login_data)
        elif self.__config.serializer == Serializer.JSON:
            serialized_login_data = json.dumps(login_data).encode()

        encrypted_login_data = rsa.encrypt(public_key, serialized_login_data)
        if self.__config.serializer == Serializer.JSON:
            return base64.b64encode(encrypted_login_data).decode()
        return encrypted_login_data

    def login(self):
        # first receive the server's public key to protect password and symmetric_key
        try:
            public_key, nonce = self.__recv_public_key_and_challenge_nonce()
        except pickle.UnpicklingError:
            return {
                "accepted": False,
                "error": "Invalid serialization format - Server probably uses JSON",
            }
        except UnicodeDecodeError:
            return {
                "accepted": False,
                "error": "Invalid serialization format - Server probably uses PICKLE",
            }
        login_data = {
            "auth_token": digest_password_and_nonce(self.__config.password, nonce),
            "symmetric_key": self.__client.symmetric_key
            if self.__config.serializer == Serializer.PICKLE
            else base64.b64encode(self.__client.symmetric_key).decode(),
        }
        self.__client.send_data(
            {"encrypted_login_data": self.__encrypt_login_data(public_key, login_data)}
        )
        try:
            response = self.__client.recv_data()
            return response
        except (ConnectionResetError, struct.error):
            # This exception raise when length prefix or login data is modified on purpose
            # -> Server only closes the client socket
            return {
                "accepted": False,
                "error": "Length prefix of sending data or login data is probably modified",
            }


class DirSyncReceiver:
    def __init__(
        self, client: Client, login_handler: LoginRequestClient, config: Config
    ):
        self.__client = client
        self.__login_handler = login_handler
        self.__config = config
        self.__server_system = None
        self.__total_receiving_files_num = 0
        self.__is_writting_large_file = False
        self.__current_large_file_size = 0
        self.__transfered_files_num = 0

    def __write_file(self, data, is_large_file=False):
        file_name = correct_path_separator(data["file_name"], self.__server_system)
        file_content = data["chunk"] if is_large_file else data["file_content"]
        # Check if the file is large and also in writting process -> continue writting mode='ab'
        # if not in writting process -> write a new file mode='wb'
        mode = "ab" if is_large_file and self.__is_writting_large_file else "wb"

        if self.__config.serializer == Serializer.JSON:
            file_content = base64.b64decode(file_content)

        try:
            write_file(os.path.join(os.getcwd(), file_name), file_content, mode=mode)
        except OSError:
            # this exception raises when trying to write "Icon\r" (Icon directory file) from macOS
            logging.info(f"{Fore.RED}>>> Failed to write {file_name}")

    def __log_written_file(self, file_name, file_size):
        self.__transfered_files_num += 1
        logging.info(
            f"{Style.BRIGHT}Transfered [{str(self.__transfered_files_num).zfill(len(str(self.__total_receiving_files_num)))}/{self.__total_receiving_files_num}]{Style.RESET_ALL}     {file_name}: {convert_bytes(file_size)}"
        )

    def __log_during_writting_large_file(self, file_name, file_size, chunk_size):
        self.__current_large_file_size += chunk_size
        logging.info(
            f"{Style.BRIGHT}Transfering{' ' * (8 + 2 * len(str(self.__total_receiving_files_num)))}{Style.RESET_ALL}{file_name}: {convert_bytes(self.__current_large_file_size)}/{convert_bytes(file_size)}"
        )

    def close(self):
        self.__client.close()

    def __handle_receiving_files(self):
        while True:
            try:
                data = self.__client.recv_data()
            except struct.error:
                # This exception raises when server suddenly closes
                # by closing Terminal (running tab), power off, network issue
                # not by actively pressing Ctrl+C (Server will send close signal)
                logging.info(
                    f"{Fore.RED}>>> Lost connection to server - Server probably crashed"
                )
                return

            if data["content_type"] == TypeContent.FILE:
                if not data["is_large_file"]:
                    self.__write_file(data)
                    self.__log_written_file(data["file_name"], data["file_size"])
                else:
                    if data["done"]:
                        self.__is_writting_large_file = False
                        self.__current_large_file_size = 0
                        self.__log_written_file(data["file_name"], data["file_size"])
                    else:
                        self.__is_writting_large_file = True
                        self.__write_file(data, is_large_file=True)
                        self.__log_during_writting_large_file(
                            data["file_name"], data["file_size"], data["chunk_size"]
                        )

            elif data["content_type"] == TypeContent.DIRECTORY:
                directory_name = correct_path_separator(
                    data["dir_name"], self.__server_system
                )
                create_directory(directory_name)

            elif data["content_type"] == TypeContent.CLOSE_SIGNAL:
                logging.info(f"{Fore.RED}>>> Server is closed")
                self.close()
                return

            elif data["content_type"] == TypeContent.SUCCESSFUL:
                logging.info(">>> Succesfully received")
                self.close()
                return

    def run(self):
        response = self.__login_handler.login()

        if not response["accepted"]:
            logging.info(response["error"])
            return

        logging.info(">>> Server accepted")

        self.__server_system = response["system"]
        self.__total_receiving_files_num = response["total_files"]
        if self.__config.is_create_new_directory:
            root_directory_name = response["root_name"]
            change_working_dir(root_directory_name)

        logging.info(
            f">>> Start receiving {response['total_files']} files ({convert_bytes(response['total_size'])})"
        )
        self.__handle_receiving_files()
