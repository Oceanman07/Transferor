import os
import sys
import socket
import pickle
import json
import base64
import struct
import time
import logging
import threading

from colorama import Fore, Style

from .rules import ServerRules
from . import aes, rsa
from .utils import read_file, convert_bytes, get_random_challenge_nonce, digest_password_and_nonce
from .elements import Serializer, TypeContent, CHUNK_FOR_LARGE_SIZE, STRUCT_FORMAT, STRUCT_PACKED_LENGTH, LARGE_FILE_SIZE


class ServerConnection:
    def __init__(self, address_and_port, serializer):
        self.__server = self.__init_socket()
        self.__set_socket_options()
        self.__bind(address_and_port)

        self.__serializer = serializer
        self.__private_key, self.__public_key = rsa.generate_keys()

    @property
    def private_key(self):
        return self.__private_key

    @property
    def public_key(self):
        if self.__serializer == Serializer.JSON:
            return self.__public_key.decode()
        return self.__public_key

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

    def send_data(self, connection, data, symmetric_key=None):
        if self.__serializer == Serializer.PICKLE:
            serialized_data = pickle.dumps(data)
        elif self.__serializer == Serializer.JSON:
            serialized_data = json.dumps(data).encode()

        if symmetric_key:
            serialized_data = aes.encrypt(symmetric_key, serialized_data)
        length_prefix = struct.pack(STRUCT_FORMAT, len(serialized_data))

        connection.sendall(length_prefix + serialized_data)

    def recv_data(self, connection):
        length_prefix = connection.recv(STRUCT_PACKED_LENGTH)
        length = struct.unpack(STRUCT_FORMAT, length_prefix)[0]

        data = b""
        while len(data) < length:
            chunk = connection.recv(length - len(data))
            data += chunk
            del chunk

        if self.__serializer == Serializer.PICKLE:
            return pickle.loads(data)
        elif self.__serializer == Serializer.JSON:
            return json.loads(data.decode())

    def close(self):
        self.__server.close()

class LoginRequestHandler:
    def __init__(self, server: ServerConnection, serializer, password):
        self.__server = server
        self.__serializer = serializer
        self.__password = password
        self.__is_reached_max_allowed_clients = False
        self.__nonce = b''

    @property
    def is_reached_max_allowed_clients(self):
        return self.__is_reached_max_allowed_clients

    @is_reached_max_allowed_clients.setter
    def is_reached_max_allowed_clients(self, is_reached):
        self.__is_reached_max_allowed_clients = is_reached

    @property
    def nonce(self):
        if self.__serializer == Serializer.JSON:
            return base64.b64encode(self.__nonce).decode()
        return self.__nonce

    @nonce.setter
    def nonce(self, new_nonce):
        self.__nonce = new_nonce

    def send_public_key_and_challenge_nonce(self, client):
        data = {
            'public_key': self.__server.public_key,
            'nonce': self.nonce
        }
        self.__server.send_data(client, data)

    def __is_valid_token(self, client_auth_token):
        return client_auth_token == digest_password_and_nonce(self.__password, self.__nonce)

    def __decrypt_login_data(self, encrypted_login_data):
        if self.__serializer == Serializer.JSON:
            encrypted_login_data = base64.b64decode(encrypted_login_data)

        serialized_login_data = rsa.decrypt(self.__server.private_key, encrypted_login_data)
        if self.__serializer == Serializer.PICKLE:
            login_data = pickle.loads(serialized_login_data)
        elif self.__serializer == Serializer.JSON:
            login_data = json.loads(serialized_login_data.decode())

        return {
            'auth_token': login_data['auth_token'],
            'symmetric_key': login_data['symmetric_key'] if self.__serializer == Serializer.PICKLE else base64.b64decode(login_data['symmetric_key'])
        }

    def handle_login_request(self, client):
        encrypted_login_data = self.__server.recv_data(client)
        login_data = self.__decrypt_login_data(encrypted_login_data['encrypted_login_data'])

        # default result
        result = {
            'accepted': False,
            'symmetric_key': login_data['symmetric_key']
        }

        # refuse to join <= reaching max allowed clients
        if self.is_reached_max_allowed_clients:
            result['error'] = 'Max clients reached'
            return result

        # refuse to join <= Wrong auth token - hash(password + unique nonce)
        if not self.__is_valid_token(login_data['auth_token']):
            result['error'] = 'Invalid password'
            return result

        result['accepted'] = True
        return result

class DirSyncSender:
    def __init__(self, server: ServerConnection, login_handler: LoginRequestHandler, rules: ServerRules):
        self.__server = server
        self.__login_handler = login_handler
        self.__rules = rules
        self.__connections = []
        self.__sending_files_num, self.__sending_files_size = self.__get_sending_files_info(self.__rules.root_directory)
        self.__connections_dict = {}
        self.__symmetric_keys = {}
        self.__sending_status = {}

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

    def __get_connection_addr(self, client):
        return self.__connections_dict[client]

    def __send_server_info(self, client):
        info = {
            'accepted': True,
            'system': self.__rules.server_system, # sending server system to track the after directory sign
            'root_name': self.__rules.root_directory_name,
            'total_files': self.__sending_files_num,
            'total_size': self.__sending_files_size
        }
        self.__server.send_data(client, info, self.__symmetric_keys[client])

    def __send_small_files(self, client, file_path):
        file_content = read_file(file_path)
        file_size = len(file_content)

        if self.__rules.serializer == Serializer.JSON:
            file_content = base64.b64encode(file_content).decode()

        data = {
            'content_type': TypeContent.FILE,
            'is_large_file': False,
            'file_name': file_path,
            'file_content': file_content,
            'file_size': file_size
        }
        self.__server.send_data(client, data, self.__symmetric_keys[client])

        if self.__rules.is_verbose():
            logging.info(f'>>> Sent {Fore.GREEN}{self.__get_connection_addr(client)}{Fore.RESET} file=[{Style.BRIGHT}{file_path}{Style.RESET_ALL}]: {convert_bytes(file_size)}')

    def __send_large_file(self, client, file_path):
        data = {
            'content_type': TypeContent.FILE,
            'is_large_file': True,
            'done': False,
            'file_name': file_path,
            'file_size': os.path.getsize(file_path),
            'chunk': b"",
            'chunk_size': 0,
        }
        sent_chunk_size = 0
        with open(file_path, 'rb') as f:
            while True:
                chunk = f.read(CHUNK_FOR_LARGE_SIZE)
                if not chunk:
                    break

                data['chunk_size'] = len(chunk)
                if self.__rules.serializer == Serializer.JSON:
                    chunk = base64.b64encode(chunk).decode()

                data['chunk'] = chunk
                self.__server.send_data(client, data, self.__symmetric_keys[client])

                if self.__rules.is_verbose():
                    sent_chunk_size += data['chunk_size']
                    logging.info(f'>>> Sent {Fore.GREEN}{self.__get_connection_addr(client)}{Fore.RESET} chunk=[{Style.BRIGHT}{file_path}{Style.RESET_ALL}]: {convert_bytes(sent_chunk_size)}/{convert_bytes(data["file_size"])}')

        data.pop('chunk')
        data.pop('chunk_size')
        data['done'] = True
        self.__server.send_data(client, data, self.__symmetric_keys[client])

        if self.__rules.is_verbose():
            logging.info(f'>>> Sent {Fore.GREEN}{self.__get_connection_addr(client)}{Fore.RESET} file=[{Style.BRIGHT}{file_path}{Style.RESET_ALL}]: {convert_bytes(data["file_size"])}')

    def __send_directory(self, client, directory_path):
        data = {
            "content_type": TypeContent.DIRECTORY,
            "dir_name": directory_path
        }
        self.__server.send_data(client, data, self.__symmetric_keys[client])

    def __sendall_files(self, client, root_directory):
        for path in os.listdir(root_directory):
            relative_path = os.path.join(root_directory, path)

            if os.path.isfile(relative_path):
                if not self.__rules.is_valid_file(relative_path):
                    continue

                # one-shot for file size <= 5 MB
                if os.path.getsize(relative_path) <= LARGE_FILE_SIZE:
                    self.__send_small_files(client, relative_path)
                else:
                    self.__send_large_file(client, relative_path)

            else:
                if not self.__rules.is_valid_directory(relative_path):
                    continue
                self.__send_directory(client, relative_path)
                self.__sendall_files(client, relative_path)

    def __disconnect(self, client, status=TypeContent.CLOSE_SIGNAL):
        self.__server.send_data(client, {'content_type': status}, self.__symmetric_keys[client])
        client.close()

    def __remove_connection(self, client):
        self.__connections.remove(client)
        self.__connections_dict.pop(client)
        self.__symmetric_keys.pop(client)

    def close(self):
        list(map(self.__disconnect, self.__connections))
        self.__server.close()

    def __handle_sending_files(self, client):
        addr = self.__get_connection_addr(client)
        try:
            self.__sendall_files(client, self.__rules.root_directory)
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
        logging.info(f'>>> Successfully sent files to {Fore.GREEN}{addr}')

    def __init_handle_sending_files_thread(self, client, address):
        thread = threading.Thread(target=self.__handle_sending_files, args=(client,), name=address)
        thread.start()

    def __is_done(self):
        # This method only is only called after reaching the max clients num
        # which means there's no part of the program modifying the SIZE of self.__sending_status
        # so there's no need to use GIL
        return all(list(map(lambda conn: self.__sending_status[conn], self.__connections)))

    def __exit_on_complete(self):
        while True:
            if self.__is_done():
                self.__server.close()
                sys.exit(0)
            time.sleep(1)

    def __init_exit_on_complete_thread(self):
        thread = threading.Thread(target=self.__exit_on_complete)
        thread.start()

    def __show_server_rules(self):
        logging.info(f'PID: {Fore.GREEN}{os.getpid()}')
        logging.info(f'Serialization format: {Fore.GREEN}{self.__rules.serializer}')
        logging.info(f'Sending {Fore.GREEN}{self.__sending_files_num}{Fore.RESET} files in: {Fore.GREEN}{os.getcwd()}')
        logging.info(f'Total size: {Fore.GREEN}{convert_bytes(self.__sending_files_size)}')
        logging.info(f'Password: {Fore.GREEN}{self.__rules.password}')
        logging.info(f'Max clients: {Fore.GREEN}{self.__rules.max_clients}')
        logging.info(f'Max file size: {Fore.GREEN}{convert_bytes(self.__rules.max_allowed_size)}')
        if self.__rules.excluded_directories:
            logging.info(f'Excluded directories: {Fore.GREEN}{self.__rules.excluded_directories}')
        if self.__rules.excluded_files:
            logging.info(f'Excluded files: {Fore.GREEN}{self.__rules.excluded_files}')
        if self.__rules.excluded_file_suffixes:
            logging.info(f'Excluded file suffixes: {Fore.GREEN}{self.__rules.excluded_file_suffixes}')

    def run(self):
        self.__show_server_rules()
        self.__server.start_listening()
        logging.info('>>> Start listening for incoming connections')

        accepted_clients = 0
        while True:
            self.__login_handler.nonce = get_random_challenge_nonce()
            try:
                connection, addr = self.__server.accept_connection()
                self.__login_handler.send_public_key_and_challenge_nonce(connection)
            except (ConnectionAbortedError, OSError):
                # This exception raises when reaching max clients
                # which exits the program when succesfully sent files to all the clients
                # before exiting it closes the server socket
                # so there's no server socket left to wait to accept a new connection
                # ConnectionAbortedError on macOS, OSError on Windows
                return

            try:
                result = self.__login_handler.handle_login_request(connection)
            except struct.error:
                logging.info(f'{Fore.RED}>>> Failed to communicate with {addr} - Probably wrong serialization format')
                continue

            self.__symmetric_keys[connection] = result['symmetric_key']

            if not result['accepted']:
                # login failed -> send failed result to tell client to exit
                result.pop('symmetric_key')
                self.__server.send_data(connection, result, self.__symmetric_keys[connection])
                self.__symmetric_keys.pop(connection)
                logging.info(f'{Fore.RED}>>> Refuse connection to {addr} - {result["error"]}')
            else:
                accepted_clients += 1

                self.__connections.append(connection)
                self.__connections_dict[connection] = addr
                self.__sending_status[connection] = False
                # login succesfully -> send server info to prepare receiving files
                self.__send_server_info(connection)

                logging.info(f'[{str(accepted_clients).zfill(len(str(self.__rules.max_clients)))}/{self.__rules.max_clients}]: Sending files to {Fore.GREEN}{addr}')
                self.__init_handle_sending_files_thread(connection, addr)

                if accepted_clients == self.__rules.max_clients:
                    self.__login_handler.is_reached_max_allowed_clients = True
                    self.__init_exit_on_complete_thread()

