import socket 
import struct
import pickle
import time


class ClientConnection:
    def __init__(self, hostname, ip):
        self.__connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.__connection.connect((hostname, ip))

    def close(self):
        self.__connection.close()

    def recv_data(self):
        prefix_length = self.__connection.recv(4)
        length = struct.unpack("!I", prefix_length)[0]
        
        data = b""
        while len(data) < length:
            chunk = self.__connection.recv(length - len(data))
            data += chunk
            del chunk

        return pickle.loads(data)


class ServerConnection:
    def __init__(self, hostname, ip):
        self.__server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.__server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.__server.bind((hostname, ip))
        self.__connections = []

    def start_listening(self, max_connections):
        self.__server.listen(max_connections)

    def accept_connection(self):
        connection, _ = self.__server.accept()
        self.__connections.append(connection)
        return connection

    def disconnect(self, client):
        client.close()
        self.__connections.remove(client)

    def close(self):
        list(map(lambda connection: self.send_data(connection, '__BruhPlzStop__'), self.__connections))
        list(map(self.disconnect, self.__connections))
        time.sleep(1)
        self.__server.close()

    def send_data(self, connection, data):
        serialized_data = pickle.dumps(data)
        prefix_length = struct.pack("!I", len(serialized_data))

        connection.sendall(prefix_length + serialized_data)
