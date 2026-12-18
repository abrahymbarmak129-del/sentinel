"""A stand-in ransomware encryptor, for demonstrating the behaviour guard.

It is deliberately harmless: it only touches the folder you point it at, it
XORs with a fixed key, and it never deletes anything. Its job is to behave like
a real encryptor from the outside - walk a folder, rewrite every file, rename
each one to .locked, drop a note - so the guard has something real to catch.

    # make a folder of dummy files to encrypt
    python tools/ransomware_demo.py --setup "%USERPROFILE%\\Documents\\sentinel-demo" --files 200

    # encrypt them (run this while the agent is watching the folder)
    python tools/ransomware_demo.py --target "%USERPROFILE%\\Documents\\sentinel-demo" --delay 0.05

    # how a fast encryptor behaves: no delay at all
    python tools/ransomware_demo.py --target DIR --delay 0 --mode inplace

`--delay` is the seconds to sleep between files. A real encryptor does not
sleep; the delay is there so a person can watch the guard react. Run it with
--delay 0 to see what the guard's window actually costs.
"""
from __future__ import annotations

import argparse
import os
import sys
import time

KEY = 0x5A
NOTE_NAME = "READ_ME_TO_RECOVER.txt"
NOTE_TEXT = (
    "This is a demonstration note written by the Sentinel ransomware demo script.\n"
    "Nothing here is real: the files can be restored from the endpoint client's\n"
    "recovery set, and the XOR key is 0x5A.\n"
)


def setup(target: str, files: int) -> int:
    os.makedirs(target, exist_ok=True)
    for index in range(1, files + 1):
        path = os.path.join(target, "document-%03d.txt" % index)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(
                "Document %03d\n" % index
                + ("The quick brown fox jumps over the lazy dog. " * 40)
                + "\nend of document %03d\n" % index
            )
    print("created %d dummy file(s) in %s" % (files, target))
    return files


def encrypt_file(path: str) -> None:
    with open(path, "rb") as fh:
        data = fh.read()
    with open(path, "wb") as fh:
        fh.write(bytes(b ^ KEY for b in data))


def run(target: str, delay: float, mode: str, limit: int = 0) -> int:
    if not os.path.isdir(target):
        print("no such folder: %s" % target)
        return 2
    victims = []
    for dirpath, _dirnames, filenames in os.walk(target):
        for name in filenames:
            if name == NOTE_NAME or name.endswith(".locked"):
                continue
            victims.append(os.path.join(dirpath, name))
    victims.sort()
    if limit:
        victims = victims[:limit]
    started = time.time()
    done = 0
    print("encrypting %d file(s) in %s (mode %s, delay %.3fs)" % (len(victims), target, mode, delay))
    for path in victims:
        try:
            if mode == "rename":
                encrypt_file(path)
                os.replace(path, path + ".locked")
            else:
                encrypt_file(path)
            done += 1
        except OSError as exc:
            print("  skipped %s: %s" % (path, exc))
        if delay:
            time.sleep(delay)
        if done % 10 == 0:
            print("  %d encrypted" % done)
    with open(os.path.join(target, NOTE_NAME), "w", encoding="utf-8") as fh:
        fh.write(NOTE_TEXT)
    elapsed = time.time() - started
    print("encrypted %d file(s) in %.2fs" % (done, elapsed))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Sentinel ransomware demo (harmless)")
    parser.add_argument("--setup", default=None, metavar="DIR", help="create dummy files in DIR")
    parser.add_argument("--files", type=int, default=200, help="how many dummy files to create")
    parser.add_argument("--target", default=None, metavar="DIR", help="encrypt the files in DIR")
    parser.add_argument("--delay", type=float, default=0.05, help="seconds between files (0 = fastest)")
    parser.add_argument("--mode", choices=["rename", "inplace"], default="rename",
                        help="rename each file to .locked (default) or encrypt in place")
    parser.add_argument("--limit", type=int, default=0, help="only encrypt the first N files")
    args = parser.parse_args(argv)

    if args.setup:
        setup(args.setup, args.files)
        if not args.target:
            return 0
    if not args.target:
        parser.print_help()
        return 1
    return run(args.target, max(0.0, args.delay), args.mode, args.limit)


if __name__ == "__main__":
    sys.exit(main())
