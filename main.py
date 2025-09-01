import logging

from colorama import Style, Fore

from src.parser import parse_args
from src.config import ServerConfig, ClientConfig
from src.server import Server, DirSyncSender, LoginRequestServer
from src.client import Client, DirSyncReceiver, LoginRequestClient


def config_logging():
    logging.basicConfig(
        format=f'{Style.BRIGHT}{Fore.BLUE}%(asctime)s{Style.RESET_ALL} %(message)s{Style.RESET_ALL}',
        style='%',
        datefmt="%H:%M:%S",
        level=logging.INFO
    )

def run_sender(args):
    config = ServerConfig(
        serializer=args.serializer,
        password=args.password,
        max_clients=args.max_clients,
        excluded_directories=args.excluded_directories,
        excluded_files=args.excluded_files,
        excluded_file_suffixes=args.excluded_file_suffixes,
        max_size=args.max_size,
        verbose=args.verbose
    )
    server = Server((args.hostname, args.port), config)
    login_handler = LoginRequestServer(server, config)
    sender = DirSyncSender(server, login_handler, config)
    try:
        sender.run()
    except KeyboardInterrupt:
        logging.info('KeyboardInterupt received')
    finally:
        sender.close()

def run_receiver(args):
    config = ClientConfig(
        serializer=args.serializer,
        password=args.password,
        is_create_new_directory=args.create_new_directory
    )
    client = Client((args.hostname, args.port), config)
    login_handler = LoginRequestClient(client, config)
    receiver = DirSyncReceiver(client, login_handler, config)
    try:
        receiver.run()
    except KeyboardInterrupt:
        logging.info('KeyboardInterupt received')
    finally:
        receiver.close()

def main():
    config_logging()
    args = parse_args()

    try:
        if args.sender:
            run_sender(args)
        elif args.receiver:
            run_receiver(args)
    except Exception as e:
        logging.info(e)

    # if args.sender:
    #     run_sender(args)
    # elif args.receiver:
    #     run_receiver(args)

if __name__ == '__main__':
    main()

