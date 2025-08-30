import logging

from colorama import Style, Fore

from src.parser import parse_args
from src.rules import ServerRules, ClientRules
from src.server import ServerConnection, DirSyncSender, LoginRequestHandler
from src.client import DirSyncReceiver


def config_logging():
    logging.basicConfig(
        format=f'{Style.BRIGHT}{Fore.BLUE}%(asctime)s{Style.RESET_ALL} %(message)s{Style.RESET_ALL}',
        style='%',
        datefmt="%H:%M:%S",
        level=logging.INFO
    )

def run_sender(args):
    rules = ServerRules(
        serializer=args.serializer,
        password=args.password,
        max_clients=args.max_clients,
        excluded_directories=args.excluded_directories,
        excluded_files=args.excluded_files,
        excluded_file_suffixes=args.excluded_file_suffixes,
        max_size=args.max_size,
        verbose=args.verbose
    )
    server = ServerConnection((args.hostname, args.port), rules.serializer)
    login_handler = LoginRequestHandler(server, rules.serializer, rules.password)
    sender = DirSyncSender(server, login_handler, rules)
    try:
        sender.run()
    except KeyboardInterrupt:
        logging.info('\nKeyboardInterupt received')
        sender.close()

def run_receiver(args):
    rules = ClientRules(
        serializer=args.serializer,
        password=args.password,
        is_create_new_directory=args.create_new_directory
    )
    receiver = DirSyncReceiver((args.hostname, args.port), rules)
    try:
        receiver.run()
    except KeyboardInterrupt:
        logging.info('\nKeyboardInterupt received')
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

