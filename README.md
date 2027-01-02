# file-inspector

Say what a file is from the bytes it starts with, before opening it in anything that can
run it.

```
$ python3 -m finspect identify /bin/ls
/bin/ls
  size    138216 bytes
  format  ELF 64-bit little-endian shared object for x86-64
  magic   7f454c46 at offset 0
```

Standard library only, nothing to install. Tested on Python 3.10, the version on the machine this was built on.

## What works so far

`identify` opens a file, reads the first 32 KB, and matches them against 55 signatures.
Where the magic number is not the whole story it reads header fields instead: ELF class,
byte order, object type and machine; the PE machine type at `e_lfanew`; the DEX format
version; the Java class version.

```
$ python3 -m finspect identify notes.txt
notes.txt
  size    6 bytes
  format  unknown: no signature matched the first 6 bytes
```

`hash` reads the whole file once, in 1 MB blocks, and reports MD5 and SHA256. Memory use
does not change with file size.

```
$ python3 -m finspect hash /bin/ls
/bin/ls
  size    138216 bytes
  md5     95f5b7f398fe64a91da476b136356981
  sha256  f32928d242847a04a474f71e23e65e6e35414cd7fc2cf29aaba12e6b39a26442
```

`meta` reports the filesystem's account of a file: size, blocks actually used, mode both
as octal and as `ls -l` prints it, owner, inode, and the three timestamps with their UTC
offsets. A file with holes is called out, because that is the difference between a 8 MB file
and 4 KB of disk.

```
$ python3 -m finspect meta /bin/ls
/bin/ls
  size    138216 bytes (135.0 KiB)
  on disk 139264 bytes
  mode    0755 -rwxr-xr-x
  owner   root:root (0:0)
  inode   3451 on device 65024, 1 link
  mtime   2026-08-25 18:12:51 +0300
  atime   2026-12-31 22:41:05 +0200
  ctime   2026-12-31 22:40:55 +0200
```

`strings` prints printable runs with the offset they start at, ASCII and UTF-16LE in one
pass. Offsets are hex so they line up with a hex editor or a disassembler.

```
$ python3 -m finspect strings /bin/ls --min 10 | head -3
00000318  /lib64/ld-linux-x86-64.so.2
00000f89  __cxa_finalize
00000f98  __libc_start_main
```

It reads in 1 MB blocks, and a run that straddles a block boundary is held back and
rescanned with the next one, so the offset it reports is the offset in the file. A 117 MB
shared object takes about four seconds.

`--algo sha256` takes one algorithm instead of both. Exit codes: 0 done, 2 not identified,
1 could not read the file. It is meant to be called from a script as much as by hand.

## Why the head and not the file

A 4 GB disk image and a 6-byte text file cost the same to identify, because only the first
block is read. The same reason is why a FIFO or a device node is refused instead of opened:
reading one can block forever, and no format hides in the second megabyte that the first
block does not already announce.

## Two hashes, two jobs

MD5 is a name, not a check. Every malware report, vendor lookup and sandbox result is keyed
by it, so it is the fastest way to ask "has anyone seen this file before", and that is what
it is here for. It is also broken: collisions are cheap to produce, so a matching MD5 says
nothing about whether two files are the same. SHA256 is the one to compare against, to
verify a download, or to cite in a writeup.

Neither hash says a file is safe. A file can be malicious with a hash nobody has seen before,
which is the whole reason the next layers exist.

## Timestamps are claims

Everything `meta` prints was said by the filesystem, not by the file. That matters most for
the timestamps. `mtime` can be set to anything with `touch` and rewritten again with a hex
editor on the raw inode, which is exactly what timestomping does to make a dropped file look
old. `ctime` cannot be set by hand, but it records when the inode last changed, not when the
content was written, so an attacker who renames or re-permissions a file updates it. `atime`
is often switched off or relaxed (`relatime`), so a file that shows no read may still have
been read.

The same caution runs through the rest: an owner field is an id the kernel checks, not a
person, and a mode can be anything the last writer chose. Useful facts, none of them proof.

## What a string proves

A string is a lead, not behaviour. `http://` in a binary may sit in code that never runs, in
a dead branch, or in a comment a linker kept; equally, a binary that reaches the network
without ever naming a host is telling you it builds the name at runtime. Strings are where
an investigation starts.

UTF-16LE matters because Windows binaries carry wide strings, and a plain ASCII pass walks
straight past them. This reads both, on one pass, and only on the pair grid: a UTF-16 string
that starts on an odd byte offset is not a string, it is a coincidence.

What strings cannot do is see into a packed file. A binary with no strings and no imports is
not a clean binary, it is usually a compressed one, which is what entropy is for next.

## Where it can be wrong

- ZIP is a container. DOCX, APK, JAR and EPUB are all ZIPs and this says ZIP, which is true
  and not the whole answer. Telling them apart needs the entry names, which are not in the
  head.
- A magic number is a claim, not proof. Truncate a PNG and it still starts with the PNG
  signature.
- A signature that lives deep in the file is only found if it falls inside the first 32 KB.
  ISO 9660 at offset 0x8001 is the furthest one in the table.
- Text files carry no signature, so they come back unknown. That is the honest answer;
  strings and entropy on later days are what will have something to say about them.

## Days

| Day | What lands |
| --- | --- |
| 1 | head reading, signature table, `identify` (done, 30 Dec) |
| 2 | MD5 and SHA256, streamed so file size does not matter (done, 31 Dec) |
| 3 | metadata: timestamps, mode, owner, size on disk (done, 1 Jan) |
| 4 | strings: ASCII and UTF-16LE, minimum length, offsets (done, 2 Jan) |
| 5 | entropy: whole file and per block, to spot packed or encrypted content |
| 6 | one JSON report carrying everything above |
| 7 | error handling pass, README finished, v1.0 |

The dates are the plan, not a promise. A day that slips moves the rest.

## Tests

```
$ python3 -m unittest discover -s tests -t .
Ran 67 tests in 0.49s
OK
```

The CLI tests run the real command and check its exit codes, so a change that breaks the
interface fails the suite rather than the user.
