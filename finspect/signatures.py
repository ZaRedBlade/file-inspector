"""The signature table, and matching against it.

A magic number on its own is a guess. Several formats share one (CAFEBABE is a
Java class and a fat Mach-O; RIFF is WAV, AVI and WebP), so the entries that need
it carry a `check` that looks further, and the ones worth explaining carry a
`describe` that reads a field out of the header.
"""

from dataclasses import dataclass
from typing import Callable, Optional

Check = Callable[[bytes], bool]
Describe = Callable[[bytes], str]


@dataclass(frozen=True)
class Signature:
    magic: bytes
    name: str
    ext: str
    kind: str
    offset: int = 0
    check: Optional[Check] = None
    describe: Optional[Describe] = None
    min_size: int = 0


@dataclass(frozen=True)
class Match:
    signature: Signature
    offset: int
    detail: str

    @property
    def name(self):
        return self.signature.name

    @property
    def kind(self):
        return self.signature.kind


def _u16(head, start, order):
    return int.from_bytes(head[start:start + 2], order)


def _u32(head, start, order):
    return int.from_bytes(head[start:start + 4], order)


# ---------------------------------------------------------------- ELF and PE

_ELF_TYPES = {0: "no type", 1: "relocatable", 2: "executable", 3: "shared object", 4: "core dump"}

_ELF_MACHINES = {
    0x02: "SPARC", 0x03: "x86", 0x08: "MIPS", 0x14: "PowerPC", 0x15: "PowerPC64",
    0x16: "S/390", 0x28: "ARM", 0x2A: "SuperH", 0x32: "IA-64", 0x3E: "x86-64",
    0xB7: "AArch64", 0xF3: "RISC-V",
}


def _elf_detail(head):
    if len(head) < 20:
        return "ELF (header cut short)"
    width = {1: "32-bit", 2: "64-bit"}.get(head[4], "unknown width")
    order = "little-endian" if head[5] == 1 else "big-endian" if head[5] == 2 else "unknown byte order"
    if head[5] not in (1, 2):
        return "ELF %s, %s" % (width, order)
    byte_order = "little" if head[5] == 1 else "big"
    e_type = _u16(head, 16, byte_order)
    machine = _u16(head, 18, byte_order)
    return "ELF %s %s %s for %s" % (
        width,
        order,
        _ELF_TYPES.get(e_type, "type %d" % e_type),
        _ELF_MACHINES.get(machine, "machine 0x%x" % machine),
    )


_PE_MACHINES = {0x014C: "x86", 0x8664: "x86-64", 0x01C0: "ARM", 0xAA64: "ARM64", 0x0200: "IA-64"}


def _pe_header_offset(head):
    if len(head) < 0x40:
        return None
    return _u32(head, 0x3C, "little")


def _pe_detail(head):
    offset = _pe_header_offset(head)
    if offset is None:
        return "DOS executable (MZ), header cut short"
    if head[offset:offset + 4] != b"PE\0\0":
        return "DOS executable (MZ) with no PE header where one belongs"
    if offset + 6 > len(head):
        return "PE executable (COFF header past what was read)"
    machine = _u16(head, offset + 4, "little")
    return "PE executable for %s" % _PE_MACHINES.get(machine, "machine 0x%x" % machine)


# ------------------------------------------------------------------ the rest

def _cafebabe_is_java(head):
    # A fat Mach-O header holds a small architecture count where a class file
    # holds its major version, which has been 45 or more since JDK 1.1.
    if len(head) < 8:
        return False
    major = _u16(head, 6, "big")
    return 45 <= major <= 70


def _riff_detail(expected, label):
    def describe(head):
        return label
    return describe


def _debian_package(head):
    return head[8:21] == b"debian-binary"


def _mp3_frame(head):
    return len(head) > 1 and head[0] == 0xFF and (head[1] & 0xE0) == 0xE0


def _dex_detail(head):
    version = head[4:8].strip(b"\0").decode("ascii", "replace")
    return "Android DEX, format %s" % version if version else "Android DEX"


def _rpm_detail(head):
    return "RPM package"


SIGNATURES = [
    # executables and bytecode
    Signature(b"\x7fELF", "ELF", "", "executable", describe=_elf_detail, min_size=20),
    Signature(b"MZ", "DOS/PE executable", "exe", "executable", describe=_pe_detail, min_size=0x40),
    Signature(b"\xfe\xed\xfa\xce", "Mach-O", "", "executable", describe=lambda h: "Mach-O 32-bit, big-endian"),
    Signature(b"\xce\xfa\xed\xfe", "Mach-O", "", "executable", describe=lambda h: "Mach-O 32-bit, little-endian"),
    Signature(b"\xfe\xed\xfa\xcf", "Mach-O", "", "executable", describe=lambda h: "Mach-O 64-bit, big-endian"),
    Signature(b"\xcf\xfa\xed\xfe", "Mach-O", "", "executable", describe=lambda h: "Mach-O 64-bit, little-endian"),
    Signature(b"\xca\xfe\xba\xbe", "Mach-O universal", "", "executable",
              check=lambda h: not _cafebabe_is_java(h),
              describe=lambda h: "Mach-O universal binary, %d architectures" % _u32(h, 4, "big")),
    Signature(b"\xca\xfe\xba\xbe", "Java class", "class", "executable",
              check=_cafebabe_is_java,
              describe=lambda h: "Java class file, version %d.%d" % (_u16(h, 6, "big"), _u16(h, 4, "big"))),
    Signature(b"dex\n", "Android DEX", "dex", "executable", describe=_dex_detail),
    Signature(b"\x00asm", "WebAssembly", "wasm", "executable"),

    # documents and archives
    Signature(b"%PDF", "PDF", "pdf", "document"),
    Signature(b"PK\x03\x04", "ZIP archive", "zip", "archive",
              describe=lambda h: "ZIP archive (DOCX, APK and JAR are ZIPs too)"),
    Signature(b"\x1f\x8b\x08", "gzip", "gz", "archive"),
    Signature(b"BZh", "bzip2", "bz2", "archive"),
    Signature(b"\xfd7zXZ\x00", "xz", "xz", "archive"),
    Signature(b"\x28\xb5\x2f\xfd", "zstd", "zst", "archive"),
    Signature(b"7z\xbc\xaf\x27\x1c", "7-Zip", "7z", "archive"),
    Signature(b"Rar!\x1a\x07", "RAR", "rar", "archive"),
    Signature(b"ustar", "tar", "tar", "archive", offset=257),
    Signature(b"!<arch>\n", "ar archive", "a", "archive",
              check=lambda h: not _debian_package(h),
              describe=lambda h: "ar archive"),
    Signature(b"!<arch>\n", "Debian package", "deb", "archive", check=_debian_package,
              describe=lambda h: "Debian package"),
    Signature(b"070701", "cpio", "cpio", "archive"),
    Signature(b"\xed\xab\xee\xdb", "RPM package", "rpm", "archive", describe=_rpm_detail),

    # images
    Signature(b"\x89PNG\r\n\x1a\n", "PNG image", "png", "image"),
    Signature(b"\xff\xd8\xff", "JPEG image", "jpg", "image"),
    Signature(b"GIF8", "GIF image", "gif", "image"),
    Signature(b"BM", "BMP image", "bmp", "image"),
    Signature(b"II\x2a\x00", "TIFF image", "tif", "image", describe=lambda h: "TIFF, little-endian"),
    Signature(b"MM\x00\x2a", "TIFF image", "tif", "image", describe=lambda h: "TIFF, big-endian"),
    Signature(b"\x00\x00\x01\x00", "ICO icon", "ico", "image"),
    Signature(b"RIFF", "WebP image", "webp", "image",
              check=lambda h: h[8:12] == b"WEBP", describe=_riff_detail(b"WEBP", "WebP image")),

    # audio and video
    Signature(b"RIFF", "WAV audio", "wav", "media", check=lambda h: h[8:12] == b"WAVE"),
    Signature(b"RIFF", "AVI video", "avi", "media", check=lambda h: h[8:12] == b"AVI "),
    Signature(b"OggS", "Ogg container", "ogg", "media"),
    Signature(b"fLaC", "FLAC audio", "flac", "media"),
    Signature(b"ID3", "MP3 audio", "mp3", "media", describe=lambda h: "MP3 audio with an ID3 tag"),
    Signature(b"\xff", "MP3 audio", "mp3", "media", check=_mp3_frame, describe=lambda h: "MP3 audio (frame sync)"),
    Signature(b"ftyp", "MP4 container", "mp4", "media", offset=4),
    Signature(b"\x1aE\xdf\xa3", "Matroska/WebM", "mkv", "media"),

    # filesystems, disks and captures
    Signature(b"CD001", "ISO 9660 filesystem", "iso", "filesystem", offset=0x8001),
    Signature(b"hsqs", "SquashFS filesystem", "squashfs", "filesystem"),
    Signature(b"QFI\xfb", "QCOW disk image", "qcow2", "disk"),
    Signature(b"KDMV", "VMDK disk image", "vmdk", "disk"),
    Signature(b"\xd4\xc3\xb2\xa1", "pcap capture", "pcap", "capture", describe=lambda h: "pcap, microsecond timestamps"),
    Signature(b"\xa1\xb2\xc3\xd4", "pcap capture", "pcap", "capture", describe=lambda h: "pcap, big-endian"),
    Signature(b"\x0a\x0d\x0d\x0a", "pcapng capture", "pcapng", "capture"),

    # data stores and Windows artefacts
    Signature(b"SQLite format 3\x00", "SQLite database", "sqlite", "database"),
    Signature(b"regf", "Windows registry hive", "hive", "artifact"),
    Signature(b"ElfFile\x00", "Windows event log", "evtx", "artifact"),
    Signature(b"L\x00\x00\x00\x01\x14\x02\x00", "Windows shortcut", "lnk", "artifact"),

    # fonts and other binaries
    Signature(b"OTTO", "OpenType font", "otf", "font"),
    Signature(b"ttcf", "TrueType collection", "ttc", "font"),
    Signature(b"\x00\x01\x00\x00", "TrueType font", "ttf", "font"),
    Signature(b"%!PS", "PostScript", "ps", "document"),
    Signature(b"{\\rtf", "RTF document", "rtf", "document"),
]


def identify(head):
    """Return every signature that matched `head`, best first."""
    found = []
    for signature in SIGNATURES:
        end = signature.offset + len(signature.magic)
        if len(head) < end or len(head) < signature.min_size:
            continue
        if head[signature.offset:end] != signature.magic:
            continue
        if signature.check is not None and not signature.check(head):
            continue
        detail = signature.describe(head) if signature.describe else signature.name
        found.append(Match(signature=signature, offset=signature.offset, detail=detail))
    found.sort(key=lambda match: (match.offset, -len(match.signature.magic), match.name))
    return found
