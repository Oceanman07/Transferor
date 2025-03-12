import argparse
import logging

from colorama import Style, Fore

from src.connector import ServerConnection, ClientConnection
from src.server import DirSyncSender, Rules
from src.client import DirSyncReceiver
from src.elements import DEFAULT_PORT, DEFAULT_MAX_CLIENTS, DEFAULT_MAX_SIZE
from src.utils import convert_bytes


def config():
    logging.basicConfig(
        format=f'{Style.BRIGHT}{Fore.BLUE}%(asctime)s{Fore.RESET} %(message)s{Style.RESET_ALL}',
        style='%',
        datefmt="%Y-%m-%d %H:%M:%S",
        level=logging.INFO
    )

def parse_args():
    parser = argparse.ArgumentParser(
        description="The Sender directory is the current directory"
    )
    parser.add_argument('--sender', dest='sender', action='store_true', 
                        help='Run the program in sender mode (server)')
    parser.add_argument('--receiver', dest='receiver', action='store_true', 
                        help='un the program in receiver mode (client)')
    parser.add_argument('--host', dest='hostname', 
                        help='Specify IP address or hostname')
    parser.add_argument('--port', dest='port', type=int, default=DEFAULT_PORT,
                        help=f'Specify the port (default {DEFAULT_PORT})')
    parser.add_argument('-p', '--password', dest='password', default=None,
                        help='Password for verifying (Optional)')
    parser.add_argument('-mc', '--max-clients', dest='max_clients', type=int, default=DEFAULT_MAX_CLIENTS,
                        help=f'Maximum numbers of recievers (default: {DEFAULT_MAX_CLIENTS})')
    parser.add_argument('-ms', '--max-size', dest='max_size', type=int, default=DEFAULT_MAX_SIZE,
                        help=f'Maximum size of each file (default: {convert_bytes(DEFAULT_MAX_SIZE)})')
    parser.add_argument('-ed', '--excluded-dirs', dest='excluded_directories', action='append', default=[],
                        help='Filter out unwanted directories (default: None)')
    parser.add_argument('-ef', '--excluded-files', dest='excluded_files', action='append', default=[],
                        help='Filter out unwanted files (default: None)')
    parser.add_argument('-es', '--excluded-file-suffixes', dest='excluded_file_suffixes', action='append', default=[],
                        help='Filter out unwanted file suffixes (default: None)')
    return parser.parse_args()

def run_sender(args):
    rules = Rules(
        max_clients=args.max_clients,
        max_size=args.max_size,
        excluded_directories=args.excluded_directories,
        excluded_files=args.excluded_files,
        excluded_file_suffixes=args.excluded_file_suffixes
    )
    connection = ServerConnection(args.hostname, args.port)
    if args.password:
        connection.set_password(args.password)
    sender = DirSyncSender(connection, rules)
    try:
        sender.run()
        connection.close()
    except KeyboardInterrupt:
        connection.close()

def run_receiver(args):
    connection = ClientConnection(args.hostname, args.port)
    connection.login(args.password)
    receiver = DirSyncReceiver(connection)
    try:
        receiver.run()
        connection.close()
    except KeyboardInterrupt:
        connection.close()

def main():
    config()
    args = parse_args()

    if args.sender:
        run_sender(args)
    elif args.receiver:
        run_receiver(args)

if __name__ == '__main__':
    main()

