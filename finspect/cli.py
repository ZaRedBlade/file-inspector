"""The command line: one verb so far."""

import argparse
import sys

from .reader import InspectError, read_head
from .signatures import identify


def build_parser():
    parser = argparse.ArgumentParser(
        prog="finspect",
        description="Say what a file is, from the bytes it starts with.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    show = commands.add_parser("identify", help="name the format of a file")
    show.add_argument("path", help="file to look at")
    show.add_argument("--all", action="store_true", help="show every signature that matched")
    return parser


def _identify(args):
    try:
        head = read_head(args.path)
    except InspectError as exc:
        print("finspect: %s" % exc, file=sys.stderr)
        return 1

    matches = identify(head.data)

    print(head.path)
    print("  size    %d bytes" % head.size)
    if not matches:
        print("  format  unknown: no signature matched the first %d bytes" % len(head.data))
        return 2

    best = matches[0]
    print("  format  %s" % best.detail)
    print("  magic   %s at offset %d" % (best.signature.magic.hex(), best.offset))
    if args.all:
        for other in matches[1:]:
            print("  also    %s (%s at offset %d)"
                  % (other.detail, other.signature.magic.hex(), other.offset))
    return 0


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.command == "identify":
        return _identify(args)
    return 1
