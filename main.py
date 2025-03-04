import argparse
import logging

from colorama import Style, Fore

from src.connector import ServerConnection, ClientConnection
from src.server import Sender, Rules
from src.client import Receiver
from src.elements import DEFAULT_MAX_CLIENTS, DEFAULT_LIMITED_SIZE


def config():
    logging.basicConfig(
        format=f'{Style.BRIGHT}{Fore.BLUE}%(asctime)s{Fore.RESET} %(message)s{Style.RESET_ALL}',
        style='%',
        datefmt="%Y-%m-%d %H:%M:%S",
        level=logging.INFO
    )

def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument('--sender', dest='sender', action='store_true')
    parser.add_argument('--receiver', dest='receiver', action='store_true')
    parser.add_argument('--host', dest='hostname')
    parser.add_argument('--port', dest='port', type=int)
    parser.add_argument('-m', '--max-clients', dest='max_clients', type=int, default=DEFAULT_MAX_CLIENTS)
    parser.add_argument('-l', '--limited-size', dest='limited_size', type=int, default=DEFAULT_LIMITED_SIZE)
    parser.add_argument('-ne', '--not-ends-with', dest='not_ends_with', default='FvckYou')
    return parser.parse_args()

def run_sender(args):
    rules = Rules(
        max_clients=args.max_clients,
        limited_size=args.limited_size,
        not_ends_with=args.not_ends_with
    )
    connection = ServerConnection(args.hostname, args.port)
    sender = Sender(connection, rules)
    try:
        sender.run()
        connection.close()
    except KeyboardInterrupt:
        connection.close()

def run_receiver(args):
    connection = ClientConnection(args.hostname, args.port)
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

