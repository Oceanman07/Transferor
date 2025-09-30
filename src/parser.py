import argparse

from .utils import convert_bytes, get_local_ipaddr
from .elements import Serializer, DEFAULT_PORT, DEFAULT_MAX_SIZE, DEFAULT_MAX_CLIENTS


def parse_args():
    parser = argparse.ArgumentParser(
        description="The Sender directory is the current directory"
    )

    parser.add_argument(
        "-s", "--sender", dest="sender", action="store_true", help="Run in Sender mode"
    )

    parser.add_argument(
        "-r",
        "--receiver",
        dest="receiver",
        action="store_true",
        help="Run in Receiver mode",
    )

    parser.add_argument(
        "--host",
        dest="hostname",
        default=get_local_ipaddr(),
        help="Sender address (default: auto-detected)",
    )

    parser.add_argument(
        "--port",
        dest="port",
        type=int,
        default=DEFAULT_PORT,
        help=f"Port number (default: {DEFAULT_PORT})",
    )

    parser.add_argument(
        "-p",
        "--password",
        dest="password",
        default="None",
        help="Password for verifying (default: None)",
    )

    parser.add_argument(
        "-mc",
        "--max-clients",
        dest="max_clients",
        type=int,
        default=DEFAULT_MAX_CLIENTS,
        help=f"Maximum numbers of recievers (default: {DEFAULT_MAX_CLIENTS})",
    )

    parser.add_argument(
        "-ms",
        "--max-size",
        dest="max_size",
        type=int,
        default=DEFAULT_MAX_SIZE,
        help=f"Maximum size of each file (default: {convert_bytes(DEFAULT_MAX_SIZE)})",
    )

    parser.add_argument(
        "-ed",
        "--excluded-dirs",
        dest="excluded_directories",
        action="append",
        default=[],
        help="Filter out unwanted directories (default: None)",
    )

    parser.add_argument(
        "-ef",
        "--excluded-files",
        dest="excluded_files",
        action="append",
        default=[],
        help="Filter out unwanted files (default: None)",
    )

    parser.add_argument(
        "-es",
        "--excluded-file-suffixes",
        dest="excluded_file_suffixes",
        action="append",
        default=[],
        help="Filter out unwanted file suffixes (default: None)",
    )

    parser.add_argument(
        "--new",
        dest="create_new_directory",
        action="store_true",
        help="Create Sender's directory name then saving files, if not files will be saved in current directory",
    )

    parser.add_argument(
        "-sf",
        "--serializer",
        dest="serializer",
        default=Serializer.JSON,
        choices=[Serializer.PICKLE, Serializer.JSON],
        help="Serialization format (default: json)",
    )

    parser.add_argument(
        "-v",
        "--verbose",
        dest="verbose",
        action="store_true",
        help="Enable detailed logging",
    )

    args = parser.parse_args()
    check_args(args, parser)

    return args


def check_args(args, parser):
    if not args.sender and not args.receiver:
        parser.error("--sender or --receiver is required")

    if args.sender and args.receiver:
        parser.error("run only one mode at the time --sender or --receiver")

    if not args.hostname:
        parser.error("--hostname is required")

    if args.create_new_directory and args.sender:
        parser.error("cannot run Sender mode with --new argument")
