import os
import socket
import pickle
import json
import base64
import struct
import time
import logging
import threading

from colorama import Fore, Style

from . import aes, rsa
from .config import Config
from .filter import SecureFilter
from .exceptions import LengthPrefixError, LoginDataKeyError
from .elements import (
    Serializer,
    TypeContent,
    STRUCT_FORMAT,
    LARGE_FILE_SIZE,
    STRUCT_PACKED_LENGTH,
)
from .utils import (
    read_file,
    convert_bytes,
    read_file_in_chunk,
    get_random_challenge_nonce,
    digest_password_and_nonce,
)


class Server:
    def __init__(self, config: Config):
        self.__config = config
        self.__server = self.__init_socket()
        self.__set_socket_options()
        self.__bind()
        self.__private_key, self.__public_key = rsa.generate_keys()

    @property
    def private_key(self):
        return self.__private_key

    @property
    def public_key(self):
        if self.__config.serializer == Serializer.JSON:
            return self.__public_key.decode()
        return self.__public_key

    def __init_socket(self):
        return socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    def __bind(self):
        try:
            self.__server.bind(self.__config.address_and_port)
            logging.info(
                f"Host server on {Fore.GREEN}{self.__config.address_and_port[0]}:{self.__config.address_and_port[1]}"
            )
        except OSError:
            raise Exception(
                f"Unable to bind requested address {Fore.GREEN}{self.__config.address_and_port}"
            )

    def __set_socket_options(self):
        # prevent Address already in use error after server cashing then restarting immediately
        self.__server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    def start_listening(self, backlog=10):
        self.__server.listen(backlog)

    def accept_connection(self):
        return self.__server.accept()

    def send_data(self, connection, data, symmetric_key=None):
        if self.__config.serializer == Serializer.PICKLE:
            serialized_data = pickle.dumps(data)
        elif self.__config.serializer == Serializer.JSON:
            serialized_data = json.dumps(data).encode()

        if symmetric_key:
            serialized_data = aes.encrypt(symmetric_key, serialized_data)
        length_prefix = struct.pack(STRUCT_FORMAT, len(serialized_data))

        connection.sendall(length_prefix + serialized_data)

    def recv_data(self, connection):
        length_prefix = connection.recv(STRUCT_PACKED_LENGTH)
        length = struct.unpack(STRUCT_FORMAT, length_prefix)[0]

        if not SecureFilter.is_valid_encrypted_login_data_length(length):
            raise LengthPrefixError

        data = b""
        while len(data) < length:
            chunk = connection.recv(length - len(data))
            data += chunk
            del chunk

        if self.__config.serializer == Serializer.PICKLE:
            return pickle.loads(data)
        elif self.__config.serializer == Serializer.JSON:
            return json.loads(data.decode())

    def close(self):
        # file descriptor = -1 -> socket is closed
        if self.__server.fileno() != -1:
            try:
                self.__server.shutdown(socket.SHUT_RDWR)
            except:
                pass
            self.__server.close()


class LoginRequestServer:
    def __init__(self, server: Server, config: Config):
        self.__server = server
        self.__config = config
        self.__is_reached_max_allowed_clients = False
        self.__nonce = b""

    @property
    def is_reached_max_allowed_clients(self):
        return self.__is_reached_max_allowed_clients

    @is_reached_max_allowed_clients.setter
    def is_reached_max_allowed_clients(self, is_reached):
        self.__is_reached_max_allowed_clients = is_reached

    def __send_public_key_and_challenge_nonce(self, client):
        self.__nonce = get_random_challenge_nonce()
        data = {
            "public_key": self.__server.public_key,
            "nonce": self.__nonce
            if self.__config.serializer == Serializer.PICKLE
            else base64.b64encode(self.__nonce).decode(),
        }
        self.__server.send_data(client, data)

    def __is_valid_token(self, client_auth_token):
        return client_auth_token == digest_password_and_nonce(
            self.__config.password, self.__nonce
        )

    def __decrypt_login_data(self, private_key, encrypted_login_data):
        if self.__config.serializer == Serializer.JSON:
            encrypted_login_data = base64.b64decode(encrypted_login_data)

        serialized_login_data = rsa.decrypt(private_key, encrypted_login_data)
        if self.__config.serializer == Serializer.PICKLE:
            login_data = pickle.loads(serialized_login_data)
        elif self.__config.serializer == Serializer.JSON:
            login_data = json.loads(serialized_login_data.decode())

        if not SecureFilter.is_valid_login_data(login_data):
            raise LoginDataKeyError

        return {
            "auth_token": login_data["auth_token"],
            "symmetric_key": login_data["symmetric_key"]
            if self.__config.serializer == Serializer.PICKLE
            else base64.b64decode(login_data["symmetric_key"]),
        }

    def handle_login_request(self, client):
        # first send public key to protect client's (auth_token, symmetric_key)
        # auth_token = hash(password + nonce)
        self.__send_public_key_and_challenge_nonce(client)
        # then receive encrypted_login_data encrypted by public key
        encrypted_login_data = self.__server.recv_data(client)

        if not SecureFilter.is_valid_encrypted_login_data(encrypted_login_data):
            raise LoginDataKeyError

        login_data = self.__decrypt_login_data(
            self.__server.private_key, encrypted_login_data["encrypted_login_data"]
        )

        # default result
        result = {"accepted": False, "symmetric_key": login_data["symmetric_key"]}

        # refuse to join <= reaching max allowed clients
        if self.is_reached_max_allowed_clients:
            result["error"] = "Max clients reached"
            return result

        # refuse to join <= Wrong auth token - hash(wrong password + challenge nonce)
        if not self.__is_valid_token(login_data["auth_token"]):
            result["error"] = "Invalid password"
            return result

        result["accepted"] = True
        return result


class DirSyncSender:
    def __init__(
        self, server: Server, login_handler: LoginRequestServer, config: Config
    ):
        self.__server = server
        self.__login_handler = login_handler
        self.__config = config
        self.__connections = []
        self.__addresses = {}
        self.__symmetric_keys = {}
        self.__sending_status = {}
        self.__sending_files_num, self.__sending_files_size = (
            self.__get_sending_files_info(self.__config.root_directory)
        )

    def __get_sending_files_info(
        self, root_directory, current_files_num=0, total_size=0
    ):
        for path in os.listdir(root_directory):
            relative_path = os.path.join(root_directory, path)
            if os.path.isfile(relative_path):
                if not self.__config.is_valid_file(relative_path):
                    continue
                current_files_num += 1
                total_size += os.path.getsize(relative_path)
            else:
                if not self.__config.is_valid_directory(relative_path):
                    continue
                files_num, size = self.__get_sending_files_info(relative_path, 0)
                current_files_num += files_num
                total_size += size

        return current_files_num, total_size

    def __get_connection_addr(self, client):
        return self.__addresses[client]

    def __disconnect(self, client, status=TypeContent.CLOSE_SIGNAL):
        self.__server.send_data(
            client, {"content_type": status}, self.__symmetric_keys[client]
        )
        client.close()

    def __remove_connection(self, client):
        self.__connections.remove(client)
        self.__addresses.pop(client)
        self.__symmetric_keys.pop(client)

    def close(self):
        for client in self.__connections:
            self.__disconnect(client)
            self.__remove_connection(client)
        self.__server.close()

    def __send_server_info(self, client):
        info = {
            "accepted": True,
            "system": self.__config.server_system,  # sending server system to track the after directory sign
            "root_name": self.__config.root_directory_name,
            "total_files": self.__sending_files_num,
            "total_size": self.__sending_files_size,
        }
        self.__server.send_data(client, info, self.__symmetric_keys[client])

    def __send_small_file(self, client, file_path):
        file_content = read_file(file_path)
        file_size = len(file_content)

        if self.__config.serializer == Serializer.JSON:
            file_content = base64.b64encode(file_content).decode()

        data = {
            "content_type": TypeContent.FILE,
            "is_large_file": False,
            "file_name": file_path,
            "file_content": file_content,
            "file_size": file_size,
        }
        self.__server.send_data(client, data, self.__symmetric_keys[client])

        if self.__config.is_verbose():
            logging.info(
                f">>> Sent {Fore.GREEN}{self.__get_connection_addr(client)}{Fore.RESET} file=[{Style.BRIGHT}{file_path}{Style.RESET_ALL}]: {convert_bytes(file_size)}"
            )

    def __send_large_file(self, client, file_path):
        data = {
            "content_type": TypeContent.FILE,
            "is_large_file": True,
            "done": False,
            "file_name": file_path,
            "file_size": os.path.getsize(file_path),
            "chunk": b"",
            "chunk_size": 0,
        }

        sent_chunk_size = 0
        for chunk in read_file_in_chunk(file_path):
            data["chunk_size"] = len(chunk)
            if self.__config.serializer == Serializer.JSON:
                chunk = base64.b64encode(chunk).decode()

            data["chunk"] = chunk
            self.__server.send_data(client, data, self.__symmetric_keys[client])

            if self.__config.is_verbose():
                sent_chunk_size += data["chunk_size"]
                logging.info(
                    f">>> Sent {Fore.GREEN}{self.__get_connection_addr(client)}{Fore.RESET} chunk=[{Style.BRIGHT}{file_path}{Style.RESET_ALL}]: {convert_bytes(sent_chunk_size)}/{convert_bytes(data['file_size'])}"
                )

        data.pop("chunk")
        data.pop("chunk_size")
        data["done"] = True
        self.__server.send_data(client, data, self.__symmetric_keys[client])

        if self.__config.is_verbose():
            logging.info(
                f">>> Sent {Fore.GREEN}{self.__get_connection_addr(client)}{Fore.RESET} file=[{Style.BRIGHT}{file_path}{Style.RESET_ALL}]: {convert_bytes(data['file_size'])}"
            )

    def __send_directory(self, client, directory_path):
        data = {"content_type": TypeContent.DIRECTORY, "dir_name": directory_path}
        self.__server.send_data(client, data, self.__symmetric_keys[client])

    def __sendall_files(self, client, root_directory):
        for path in os.listdir(root_directory):
            relative_path = os.path.join(root_directory, path)

            if os.path.isfile(relative_path):
                if not self.__config.is_valid_file(relative_path):
                    continue

                # one-shot for file size <= 5 MB
                if os.path.getsize(relative_path) <= LARGE_FILE_SIZE:
                    self.__send_small_file(client, relative_path)
                else:
                    self.__send_large_file(client, relative_path)

            else:
                if not self.__config.is_valid_directory(relative_path):
                    continue
                self.__send_directory(client, relative_path)
                self.__sendall_files(client, relative_path)

    def __handle_sending_files(self, client):
        addr = self.__get_connection_addr(client)
        try:
            self.__sendall_files(client, self.__config.root_directory)
        except (ConnectionResetError, BrokenPipeError):
            # This exception raises when suddenly losing connection with client
            # ResetError on Windows, BrokenPipe on Linux and macOS
            # which means the client socket is not available anymore so just remove (not disconnect)
            self.__sending_status[client] = True
            self.__remove_connection(client)
            logging.info(f"{Fore.RED}>>> Lost connection with {addr}")
            return
        except (OSError, KeyError):
            # This exception raises when keyboardInterupt received
            # when receiving keyboardInterupt Sender will close in main.py
            # and in close method it disconnects with all the clients (close all clients socket)
            # then there are no clients socket available to keep sendall_files (OSError: Bad file descriptor)
            # sendall_files -> send_small_file, send_lagre_file, send_directory -> they all need symmetric_key
            # (symmetric_key is in a dictionary where key=socket:value=symmetric_key)
            # and since all the clients socket are disconnected -> invalid key (KeyError: <socket.socket [closed]
            return

        self.__sending_status[client] = True
        self.__disconnect(client, status=TypeContent.SUCCESSFUL)
        self.__remove_connection(client)
        logging.info(f">>> Successfully sent files to {Fore.GREEN}{addr}")

    def __init_handle_sending_files_thread(self, client, address):
        thread = threading.Thread(
            target=self.__handle_sending_files, args=(client,), name=address
        )
        thread.start()

    def __handle_accepted_client(self, client, address, symmetric_key):
        self.__connections.append(client)
        self.__addresses[client] = address
        self.__sending_status[client] = False
        self.__symmetric_keys[client] = symmetric_key
        self.__send_server_info(client)
        self.__init_handle_sending_files_thread(client, address)

    def __is_done(self):
        # This method only is only called after reaching the max clients num
        # which means there's no part of the program modifying the SIZE of self.__sending_status
        # so there's no need to use GIL
        return all(
            list(map(lambda conn: self.__sending_status[conn], self.__connections))
        )

    def __exit_on_complete(self):
        while True:
            if self.__is_done():
                self.__server.close()
                return
            time.sleep(1)

    def __init_exit_on_complete_thread(self):
        thread = threading.Thread(
            target=self.__exit_on_complete, name="Exit on complete"
        )
        thread.start()

    def __show_server_rules(self):
        logging.info(f"PID: {Fore.GREEN}{os.getpid()}")
        logging.info(f"Sync directory: {Fore.GREEN}{os.getcwd()}")
        logging.info(f"Total files: {Fore.GREEN}{self.__sending_files_num}")
        logging.info(
            f"Total size: {Fore.GREEN}{convert_bytes(self.__sending_files_size)}"
        )
        logging.info(f"Serialization format: {Fore.GREEN}{self.__config.serializer}")
        logging.info(f"Password: {Fore.GREEN}{self.__config.password}")
        logging.info(f"Max clients: {Fore.GREEN}{self.__config.max_clients}")
        logging.info(
            f"Max file size: {Fore.GREEN}{convert_bytes(self.__config.max_allowed_size)}"
        )
        if self.__config.excluded_directories:
            logging.info(
                f"Excluded directories: {Fore.GREEN}{self.__config.excluded_directories}"
            )
        if self.__config.excluded_files:
            logging.info(f"Excluded files: {Fore.GREEN}{self.__config.excluded_files}")
        if self.__config.excluded_file_suffixes:
            logging.info(
                f"Excluded file suffixes: {Fore.GREEN}{self.__config.excluded_file_suffixes}"
            )

    def run(self):
        self.__show_server_rules()
        self.__server.start_listening()
        logging.info(">>> Start listening for incoming connections")

        accepted_clients = 0
        while True:
            try:
                connection, addr = self.__server.accept_connection()
            except (ConnectionAbortedError, OSError):
                # This exception raises when reaching max clients and succesfully sent files to them
                # before exiting it closes the server socket
                # then there's no server socket left to wait to accept a new connection
                # ConnectionAbortedError on macOS, OSError on Windows
                return

            try:
                result = self.__login_handler.handle_login_request(connection)

            except struct.error:
                # This exception raises when client's serialization format doesnt match with server
                # then client failed to deserialize -> client exits the program
                # then server receives nothing -> nothing for struct to unpack (unpack zero bytes)
                logging.info(
                    f"{Fore.RED}>>> Failed to communicate with {addr} - Probably wrong serialization format"
                )
                continue

            except LengthPrefixError as e:
                connection.close()
                logging.info(f"{Fore.RED}>>> Suspicious activity detected {addr} - {e}")
                continue

            except LoginDataKeyError as e:
                connection.close()
                logging.info(f"{Fore.RED}>>> Suspicious activity detected {addr} - {e}")
                continue

            if not result["accepted"]:
                # login failed
                symmetric_key = result["symmetric_key"]
                result.pop("symmetric_key")
                self.__server.send_data(connection, result, symmetric_key)
                logging.info(
                    f"{Fore.RED}>>> Refuse connection to {addr} - {result['error']}"
                )
            else:
                # login succesfully
                self.__handle_accepted_client(connection, addr, result["symmetric_key"])

                accepted_clients += 1
                if accepted_clients == self.__config.max_clients:
                    self.__login_handler.is_reached_max_allowed_clients = True
                    self.__init_exit_on_complete_thread()

                logging.info(
                    f"[{str(accepted_clients).zfill(len(str(self.__config.max_clients)))}/{self.__config.max_clients}]: Sending files to {Fore.GREEN}{addr}"
                )
