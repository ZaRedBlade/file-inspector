import unittest

from finspect.signatures import identify


def elf64(machine=0x3E, e_type=2):
    head = bytearray(64)
    head[0:4] = b"\x7fELF"
    head[4] = 2          # 64-bit
    head[5] = 1          # little-endian
    head[16:18] = e_type.to_bytes(2, "little")
    head[18:20] = machine.to_bytes(2, "little")
    return bytes(head)


def elf32(machine=0x28):
    head = bytearray(52)
    head[0:4] = b"\x7fELF"
    head[4] = 1
    head[5] = 1
    head[16:18] = (2).to_bytes(2, "little")
    head[18:20] = machine.to_bytes(2, "little")
    return bytes(head)


def pe(machine=0x8664, header_offset=0x80):
    head = bytearray(0x200)
    head[0:2] = b"MZ"
    head[0x3C:0x40] = header_offset.to_bytes(4, "little")
    head[header_offset:header_offset + 4] = b"PE\0\0"
    head[header_offset + 4:header_offset + 6] = machine.to_bytes(2, "little")
    return bytes(head)


def tar():
    return b"\0" * 257 + b"ustar" + b"\0" * 100


class IdentifyTests(unittest.TestCase):
    def names(self, head):
        return [match.name for match in identify(head)]

    def test_png(self):
        self.assertEqual(self.names(b"\x89PNG\r\n\x1a\n" + b"\0" * 32), ["PNG image"])

    def test_pdf(self):
        self.assertEqual(self.names(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"), ["PDF"])

    def test_zip(self):
        self.assertEqual(self.names(b"PK\x03\x04" + b"\0" * 26), ["ZIP archive"])

    def test_gzip(self):
        self.assertEqual(self.names(b"\x1f\x8b\x08\x00" + b"\0" * 8), ["gzip"])

    def test_tar_needs_its_offset(self):
        self.assertEqual(self.names(tar()), ["tar"])
        self.assertEqual(self.names(b"ustar" + b"\0" * 300), [])

    def test_iso9660_sits_past_the_first_block(self):
        head = bytearray(0x8010)
        head[0x8001:0x8006] = b"CD001"
        self.assertEqual(self.names(bytes(head)), ["ISO 9660 filesystem"])

    def test_elf_64(self):
        matches = identify(elf64())
        self.assertEqual(matches[0].detail, "ELF 64-bit little-endian executable for x86-64")
        self.assertEqual(matches[0].kind, "executable")

    def test_elf_32_arm(self):
        self.assertEqual(identify(elf32())[0].detail,
                         "ELF 32-bit little-endian executable for ARM")

    def test_pe(self):
        self.assertEqual(identify(pe())[0].detail, "PE executable for x86-64")

    def test_pe_32(self):
        self.assertEqual(identify(pe(machine=0x014C))[0].detail, "PE executable for x86")

    def test_mz_without_pe_header(self):
        head = bytearray(0x100)
        head[0:2] = b"MZ"
        head[0x3C:0x40] = (0x80).to_bytes(4, "little")
        self.assertEqual(identify(bytes(head))[0].detail,
                         "DOS executable (MZ) with no PE header where one belongs")

    def test_cafebabe_is_told_apart(self):
        java = b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\0" * 16
        self.assertEqual(self.names(java), ["Java class"])
        self.assertEqual(identify(java)[0].detail, "Java class file, version 52.0")

        fat = b"\xca\xfe\xba\xbe\x00\x00\x00\x02" + b"\0" * 16
        self.assertEqual(self.names(fat), ["Mach-O universal"])
        self.assertEqual(identify(fat)[0].detail, "Mach-O universal binary, 2 architectures")

    def test_riff_variants(self):
        wav = b"RIFF" + (1024).to_bytes(4, "little") + b"WAVE" + b"\0" * 16
        webp = b"RIFF" + (1024).to_bytes(4, "little") + b"WEBP" + b"\0" * 16
        avi = b"RIFF" + (1024).to_bytes(4, "little") + b"AVI " + b"\0" * 16
        self.assertEqual(self.names(wav), ["WAV audio"])
        self.assertEqual(self.names(webp), ["WebP image"])
        self.assertEqual(self.names(avi), ["AVI video"])

    def test_mp4_ftyp_at_offset_four(self):
        self.assertEqual(self.names(b"\x00\x00\x00\x20ftypisom" + b"\0" * 8), ["MP4 container"])

    def test_mp3_without_id3(self):
        self.assertEqual(self.names(b"\xff\xfb\x90\x00" + b"\0" * 8), ["MP3 audio"])

    def test_dex(self):
        self.assertEqual(identify(b"dex\n035\0" + b"\0" * 16)[0].detail,
                         "Android DEX, format 035")

    def test_debian_package_wins_over_plain_ar(self):
        deb = b"!<arch>\n" + b"debian-binary   " + b"\0" * 40
        self.assertEqual(self.names(deb), ["Debian package"])
        plain = b"!<arch>\n" + b"someobject.o/   " + b"\0" * 40
        self.assertEqual(self.names(plain), ["ar archive"])

    def test_unknown_bytes(self):
        self.assertEqual(self.names(b"just some text, nothing magic about it"), [])

    def test_short_head_does_not_raise(self):
        for head in (b"", b"\x7f", b"\x7fEL", b"MZ", b"\xca\xfe\xba"):
            self.assertEqual(identify(head), [])

    def test_matches_come_out_in_offset_order(self):
        matches = identify(tar())
        offsets = [match.offset for match in matches]
        self.assertEqual(offsets, sorted(offsets))


if __name__ == "__main__":
    unittest.main()
