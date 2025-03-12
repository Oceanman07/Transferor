import logging
import socket 
import struct
import pickle
import time

from .elements import TypeContent
from . import rsa
from . import aes


class ClientConnection:
    def __init__(self, hostname, ip):
        self.__init_public_and_private_key()
        self.__connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.__connection.connect((hostname, ip))
        self.__symmetric_key = None

    def __init_public_and_private_key(self):
        rsa.generate_public_and_private_key()

    def __decrypt_symmetric_key(self, encrypted_symmetric_key):
        private_pem_key = rsa.get_private_pem_key()
        private_key = rsa.load_private_key(private_pem_key)
        return rsa.decrypt(private_key, encrypted_symmetric_key)

    def __recv_server_public_key(self):
        public_pem_key = self.recv_data(is_encrypted=False)
        return rsa.load_public_key(public_pem_key)

    def __send_requirements(self, password):
        # First receive the server's public key to protect the password 
        server_public_key = self.__recv_server_public_key()
        data = {
            'encrypted_password': rsa.encrypt(server_public_key, password.encode() if password else b'None'),
            'public_pem_key': rsa.get_public_pem_key()
        }
        self.send_data(data)

    def login(self, password):
        self.__send_requirements(password)

        server_response = self.recv_data(is_encrypted=False)
        if not server_response["accepted"]:
            logging.info(server_response["error"])
            return 
        
        logging.info('>>> Server accepted')
        self.__symmetric_key = self.__decrypt_symmetric_key(server_response['encrypted_symmetric_key'])

    def close(self):
        self.__connection.close()

    def send_data(self, data):
        serialized_data = pickle.dumps(data)
        prefix_length = struct.pack("!I", len(serialized_data))
        self.__connection.sendall(prefix_length + serialized_data)

    def recv_data(self, is_encrypted=True):
        prefix_length = self.__connection.recv(4)
        length = struct.unpack("!I", prefix_length)[0]

        data = b""
        while len(data) < length:
            chunk = self.__connection.recv(length - len(data))
            data += chunk
            del chunk

        if is_encrypted:
            decrypted_data = aes.decrypt(self.__symmetric_key, data)
            return pickle.loads(decrypted_data)
        return pickle.loads(data)


class ServerConnection:
    def __init__(self, hostname, port):
        self.__init_public_and_private_key()
        self.__server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.__set_socket_options()
        self.__server.bind((hostname, port))
        self.__password = None
        self.__connections = []
        self.__connections_dict = {}
        self.__symmetric_key = aes.generate_key()

    def __init_public_and_private_key(self):
        rsa.generate_public_and_private_key()

    def __set_socket_options(self):
        # prevent Address already in use error after server cashing then restarting immediately
        self.__server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    def __send_symmetric_key_to_client(self, connection, client_public_key):
        encrypted_symmetric_key = rsa.encrypt(client_public_key, self.__symmetric_key)
        data = {
            'accepted': True,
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
        self.send_data(connection, public_pem_key, encrypt=False)

    def __check_password(self, password):
        if not self.__password:
            return True
        return password == self.__password

    def accept_connection(self):
        connection, addr = self.__server.accept()
        self.__send_server_pubic_pem_key(connection)
        requirements = self.__recv_requirements(connection)

        if not self.__check_password(requirements['password']):
            self.send_data(connection, {'accepted': False, 'error': 'Invalid password'}, encrypt=False)
            return {
                'accepted': False,
                'address': addr
            }
        
        self.__send_symmetric_key_to_client(connection, requirements['public_key'])
        self.__connections.append(connection)
        self.__connections_dict[connection] = addr
        return {
            'accepted': True,
            'connection': connection,
            'address': addr
        } 

    def set_password(self, password):
        self.__password = password

    def start_listening(self, max_connections):
        self.__server.listen(max_connections)

    def get_connection_addr(self, connection):
        return self.__connections_dict[connection]

    def disconnect(self, connection):
        connection.close()
        self.__connections.remove(connection)
        self.__connections_dict.pop(connection)

    def close(self):
        list(map(lambda connection: self.send_data(connection, TypeContent.CLOSE_SIGNAL), self.__connections))
        list(map(self.disconnect, self.__connections))
        time.sleep(1)
        self.__server.close()

    def send_data(self, connection, data, encrypt=True):
        serialized_data = pickle.dumps(data)
        if encrypt:
            serialized_data = aes.encrypt(self.__symmetric_key, serialized_data)
            
        prefix_length = struct.pack("!I", len(serialized_data))
        connection.sendall(prefix_length + serialized_data)

    def recv_data(self, connection):
        length_prefix = connection.recv(4)
        length = struct.unpack("!I", length_prefix)[0]

        data = b""
        while len(data) < length:
            chunk = connection.recv(length - len(data))
            data += chunk
            del chunk

        return pickle.loads(data)
