import argparse
import logging

from colorama import Style, Fore

from src.server import DirSyncSender, Rules
from src.client import DirSyncReceiver
from src.elements import DEFAULT_PORT, DEFAULT_MAX_CLIENTS, DEFAULT_MAX_SIZE, Serializator
from src.utils import convert_bytes


def config_logging():
    logging.basicConfig(
        format=f'{Style.BRIGHT}{Fore.BLUE}%(asctime)s{Fore.RESET} %(message)s{Style.RESET_ALL}',
        style='%',
        datefmt="%d-%m-%Y %H:%M:%S",
        level=logging.INFO
    )

def parse_args():
    parser = argparse.ArgumentParser(
        description="The Sender directory is the current directory"
    )
    parser.add_argument('-s', '--sender', dest='sender', action='store_true',
                        help='Run in Sender mode')
    parser.add_argument('-r', '--receiver', dest='receiver', action='store_true',
                        help='Run in Receiver mode')
    parser.add_argument('--host', dest='hostname',
                        help="Specify the Sender's IP address or hostname")
    parser.add_argument('--port', dest='port', type=int, default=DEFAULT_PORT,
                        help=f'Specify the port (default: {DEFAULT_PORT})')
    parser.add_argument('-p', '--password', dest='password', default='None',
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
    parser.add_argument('--new', dest='create_new_directory', action='store_true',
                        help="Create Sender's directory name then saving files, if not files will be saved in current directory")
    parser.add_argument('--serializator', dest='serializator', default=Serializator.PICKLE,
                        help='Serialization type: pickle or json (default: pickle)')
    args = parser.parse_args()
    check_args(args, parser)
    return args

def check_args(args, parser):
    if not args.sender and not args.receiver:
        parser.error('--sender or --receiver is required')
    if args.sender and args.receiver:
        parser.error('run only one mode at the time --sender or --receiver')
    if not args.hostname:
        parser.error('--hostname is required')
    if args.create_new_directory and args.sender:
        parser.error('cannot run Sender mode with --new argument')

def run_sender(args):
    rules = Rules(
        serializator=args.serializator,
        password=args.password,
        max_clients=args.max_clients,
        max_size=args.max_size,
        excluded_directories=args.excluded_directories,
        excluded_files=args.excluded_files,
        excluded_file_suffixes=args.excluded_file_suffixes
    )
    sender = DirSyncSender((args.hostname, args.port), rules)
    try:
        sender.run()
    except KeyboardInterrupt:
        logging.info('KeyboardInterupt received')
        sender.close()

def run_receiver(args):
    receiver = DirSyncReceiver((args.hostname, args.port), serializator=args.serializator, create_new_directory=args.create_new_directory)
    receiver.login(args.password)
    try:
        receiver.run()
    except KeyboardInterrupt:
        logging.info('KeyboardInterupt received')
    finally:
        receiver.close()

def main():
    config_logging()
    args = parse_args()

    # try:
    #     if args.sender:
    #         run_sender(args)
    #     elif args.receiver:
    #         run_receiver(args)
    # except Exception as e:
    #     logging.info(e)

    if args.sender:
        run_sender(args)
    elif args.receiver:
        run_receiver(args)

if __name__ == '__main__':
    main()

