"""The command line: identify a file, or hash it."""

import argparse
import sys

from .hashing import ALGORITHMS, hash_file
from .metadata import describe_blocks, format_time, human_size, read_metadata
from .strings import extract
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

    digest = commands.add_parser("hash", help="MD5 and SHA256 of a file")
    digest.add_argument("path", help="file to hash")
    digest.add_argument(
        "--algo",
        default=",".join(ALGORITHMS),
        help="comma separated algorithms, default %s" % ",".join(ALGORITHMS),
    )
    info = commands.add_parser("meta", help="what the filesystem says about a file")
    info.add_argument("path", help="file to look at")

    text = commands.add_parser("strings", help="printable runs, with their offsets")
    text.add_argument("path", help="file to read")
    text.add_argument("--min", type=int, default=4, metavar="N",
                      help="shortest run to report, default 4")
    text.add_argument("--encoding", default="both",
                      help="ascii, utf16le or both, default both")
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


def _hash(args):
    algorithms = [name.strip().lower() for name in args.algo.split(",") if name.strip()]
    if not algorithms:
        print("finspect: no algorithm given", file=sys.stderr)
        return 1

    try:
        read, digests = hash_file(args.path, algorithms=algorithms)
    except ValueError as exc:
        print("finspect: %s" % exc, file=sys.stderr)
        return 1
    except InspectError as exc:
        print("finspect: %s" % exc, file=sys.stderr)
        return 1

    print(args.path)
    print("  size    %d bytes" % read)
    for name in algorithms:
        print("  %-7s %s" % (name, digests[name]))
    return 0


def _meta(args):
    try:
        meta = read_metadata(args.path)
    except InspectError as exc:
        print("finspect: %s" % exc, file=sys.stderr)
        return 1

    print(meta.path)
    print("  size    %d bytes (%s)" % (meta.size, human_size(meta.size)))
    print("  on disk %s" % describe_blocks(meta))
    print("  mode    %04o %s" % (meta.permissions, meta.mode_string))
    print("  owner   %s:%s (%d:%d)" % (meta.owner, meta.group, meta.uid, meta.gid))
    print("  inode   %d on device %d, %d link%s"
          % (meta.inode, meta.device, meta.links, "" if meta.links == 1 else "s"))
    print("  mtime   %s" % format_time(meta.mtime))
    print("  atime   %s" % format_time(meta.atime))
    print("  ctime   %s" % format_time(meta.ctime))
    return 0


def _strings(args):
    if args.min < 1:
        print("finspect: --min must be at least 1", file=sys.stderr)
        return 1

    if args.encoding == "both":
        encodings = ("ascii", "utf16le")
    elif args.encoding in ("ascii", "utf16le"):
        encodings = (args.encoding,)
    else:
        print("finspect: unknown encoding: %s" % args.encoding, file=sys.stderr)
        return 1

    try:
        for offset, text in extract(args.path, min_length=args.min, encodings=encodings):
            print("%08x  %s" % (offset, text))
    except ValueError as exc:
        print("finspect: %s" % exc, file=sys.stderr)
        return 1
    except InspectError as exc:
        print("finspect: %s" % exc, file=sys.stderr)
        return 1
    except BrokenPipeError:
        return 0
    return 0


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.command == "identify":
        return _identify(args)
    if args.command == "hash":
        return _hash(args)
    if args.command == "meta":
        return _meta(args)
    if args.command == "strings":
        return _strings(args)
    return 1
