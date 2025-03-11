import argparse
import logging

from colorama import Style, Fore

from src.connector import ServerConnection, ClientConnection
from src.server import Sender, Rules
from src.client import Receiver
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
    parser.add_argument('-m', '--max-clients', dest='max_clients', type=int, default=DEFAULT_MAX_CLIENTS,
                        help=f'Maximum numbers of recievers (default: {DEFAULT_MAX_CLIENTS})')
    parser.add_argument('-l', '--max-size', dest='max_size', type=int, default=DEFAULT_MAX_SIZE,
                        help=f'Maximum size of each file (default: {convert_bytes(DEFAULT_MAX_SIZE)})')
    parser.add_argument('-es', '--excluded-suffixes', dest='excluded_suffixes', default=None, action='append',
                        help='Filter out files ending with (default: None)')
    parser.add_argument('-ep', '--excluded-prefixes', dest='excluded_prefixes', default=None, action='append',
                        help='Filter out files starting with (default: None)')
    return parser.parse_args()

def run_sender(args):
    rules = Rules(
        max_clients=args.max_clients,
        max_size=args.max_size,
        excluded_suffixes=args.excluded_suffixes,
        excluded_prefixes=args.excluded_prefixes
    )
    connection = ServerConnection(args.hostname, args.port)
    if args.password:
        connection.set_password(args.password)
    sender = Sender(connection, rules)
    try:
        sender.run()
        connection.close()
    except KeyboardInterrupt:
        connection.close()

def run_receiver(args):
    connection = ClientConnection(args.hostname, args.port)
    connection.login(args.password)
    receiver = Receiver(connection)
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

