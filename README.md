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

Python 3.9 and up, standard library only, nothing to install.

## Day 1

This is the first commit of a seven-day build. What works right now: it opens a file, reads
the first 32 KB, and matches them against 55 signatures. Where the magic number is not the
whole story it reads header fields instead: ELF class, byte order, object type and machine;
the PE machine type at `e_lfanew`; the DEX format version; the Java class version.

```
$ python3 -m finspect identify notes.txt
notes.txt
  size    6 bytes
  format  unknown: no signature matched the first 6 bytes
```

Exit codes: 0 identified, 2 not identified, 1 could not read the file. It is meant to be
called from a script as much as by hand.

## Why the head and not the file

A 4 GB disk image and a 6-byte text file cost the same to identify, because only the first
block is read. The same reason is why a FIFO or a device node is refused instead of opened:
reading one can block forever, and no format hides in the second megabyte that the first
block does not already announce.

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
| 2 | MD5 and SHA256, streamed so file size does not matter |
| 3 | metadata: timestamps, mode, owner, size on disk |
| 4 | strings: ASCII and UTF-16LE, minimum length, offsets |
| 5 | entropy: whole file and per block, to spot packed or encrypted content |
| 6 | one JSON report carrying everything above |
| 7 | error handling pass, README finished, v1.0 |

The dates are the plan, not a promise. A day that slips moves the rest.

## Tests

```
$ python3 -m unittest discover -s tests -t .
Ran 31 tests in 0.15s
OK
```

The CLI tests run the real command and check its exit codes, so a change that breaks the
interface fails the suite rather than the user.
