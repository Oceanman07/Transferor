import os
import struct
import logging

from colorama import Fore, Style

from .connector import ClientConnection
from .elements import TypeContent, AfterDirSign, System
from .utils import write_file


class DirSyncReceiver:
    def __init__(self, connection: ClientConnection):
        self.__connection = connection
        self.__server_system = None
        self.__total_receiving_file_nums = 0

    def __correct_after_directory_sign(self, path):
        # Macos cannot recognize before '\\' is a directory, Windows recognizes '\' is a directory
        return path.replace(AfterDirSign.WINDOWS, AfterDirSign.UNIX) if self.__server_system == System.WINDOWS else path

    def __write_file(self, data):
        file_name = self.__correct_after_directory_sign(data['file_name'])
        file_content = data['file_content']
        try:
            write_file(os.path.join(os.getcwd(), file_name), file_content)
        except OSError:
            # this exception raises when trying to write "Icon\r" (Icon file) from macOS
            pass

    def __make_dir(self, data):
        dir_name = self.__correct_after_directory_sign(data['dir_name'])
        os.makedirs(os.path.join(os.getcwd(), dir_name), exist_ok=True)

    def run(self):
        transfered_file_nums = 0
        while True:
            try:
                data = self.__connection.recv_data()
            except struct.error:
                logging.info(f'{Fore.RED}>>> Lost connection to server')
                return

            if data == TypeContent.CLOSE_SIGNAL:
                break

            elif isinstance(data, dict):
                if data['content_type'] == TypeContent.SERVER_INFO:
                    self.__server_system = data['system']
                    self.__total_receiving_file_nums = data['total_files']

                elif data['content_type'] == TypeContent.FILE:
                    self.__write_file(data)
                    transfered_file_nums += 1
                    logging.info(f'{Fore.CYAN}Transfered [{str(transfered_file_nums).zfill(len(str(self.__total_receiving_file_nums)))}/{self.__total_receiving_file_nums}]{Style.RESET_ALL}     {data["file_name"]}')

                elif data['content_type'] == TypeContent.DIRECTORY:
                    self.__make_dir(data)

