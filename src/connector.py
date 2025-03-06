import socket 
import struct
import pickle
import time

_MAX_BUFFER = 1024 * 1024 * 1024
# 1GB recv and send buffer at the time wont break anything
# just make sure the system use the max allowed size buffer
# its like if the system allows 1GB, then the recv and send process will recv and send 1GB at the time
# if not it will use the max allowed buffer it allows

class ClientConnection:
    def __init__(self, hostname, ip):
        self.__connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.__set_socket_options()
        self.__connection.connect((hostname, ip))

    def __set_socket_options(self):
        # boot the recv process
        self.__connection.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, _MAX_BUFFER)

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
        self.__set_socket_options()
        self.__server.bind((hostname, ip))
        self.__connections = []
        self.__connections_dict = {}

    def __set_socket_options(self):
        # prevent Address already in use error after server cashing then restarting immediately
        self.__server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # boot the sending process
        self.__server.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, _MAX_BUFFER)

    def start_listening(self, max_connections):
        self.__server.listen(max_connections)

    def get_connection_addr(self, connection):
        return self.__connections_dict[connection]

    def accept_connection(self):
        connection, addr = self.__server.accept()
        self.__connections.append(connection)
        self.__connections_dict[connection] = addr
        return connection 

    def disconnect(self, client):
        client.close()
        self.__connections.remove(client)
        self.__connections_dict.pop(client)

    def close(self):
        list(map(lambda connection: self.send_data(connection, '__BruhPlzStop__'), self.__connections))
        list(map(self.disconnect, self.__connections))
        time.sleep(1)
        self.__server.close()

    def send_data(self, connection, data):
        serialized_data = pickle.dumps(data)
        prefix_length = struct.pack("!I", len(serialized_data))
        connection.sendall(prefix_length + serialized_data)
