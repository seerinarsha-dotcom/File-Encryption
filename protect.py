#!/usr/bin/env python3
"""File Protection Utility: encrypt a file with a password and restore it later.

Encrypted file layout:  [16-byte random salt][Fernet token]
"""
import argparse
import base64
import getpass
import hashlib
import os
import sys

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_SIZE = 16
ITERATIONS = 600_000


def derive_key(password: bytes, salt: bytes) -> bytes:
    """Derive a 32-byte key with PBKDF2-HMAC-SHA256 and encode it for Fernet."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(password))


def sha256_of(path: str) -> str:
    """Return the SHA-256 hex digest of a file, read in chunks."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def encrypt_file(in_path: str, out_path: str, password: bytes) -> None:
    with open(in_path, "rb") as f:
        plaintext = f.read()
    salt = os.urandom(SALT_SIZE)
    token = Fernet(derive_key(password, salt)).encrypt(plaintext)
    with open(out_path, "wb") as f:
        f.write(salt + token)


def decrypt_file(in_path: str, out_path: str, password: bytes) -> bool:
    """Return True on success. On a wrong password, nothing is written."""
    with open(in_path, "rb") as f:
        blob = f.read()
    if len(blob) <= SALT_SIZE:
        print("Error: file is too short to be a protected file.", file=sys.stderr)
        return False
    salt, token = blob[:SALT_SIZE], blob[SALT_SIZE:]
    try:
        plaintext = Fernet(derive_key(password, salt)).decrypt(token)
    except InvalidToken:
        print("Error: wrong password, or the file is damaged. No output file was created.",
              file=sys.stderr)
        return False
    # Only reached after successful authentication, so the output is never partial or wrong.
    with open(out_path, "wb") as f:
        f.write(plaintext)
    return True


def get_password(confirm: bool) -> bytes:
    password = getpass.getpass("Password: ")
    if confirm and getpass.getpass("Confirm password: ") != password:
        sys.exit("Error: passwords do not match.")
    if not password:
        sys.exit("Error: password cannot be empty.")
    return password.encode("utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Encrypt or decrypt a file with a password.")
    sub = parser.add_subparsers(dest="command", required=True)

    enc = sub.add_parser("encrypt", help="encrypt a file")
    enc.add_argument("input")
    enc.add_argument("-o", "--output", help="default: INPUT.enc")

    dec = sub.add_parser("decrypt", help="decrypt a file")
    dec.add_argument("input")
    dec.add_argument("-o", "--output", help="default: INPUT with .enc removed, plus .restored")

    args = parser.parse_args()

    if not os.path.isfile(args.input):
        sys.exit(f"Error: input file not found: {args.input}")

    if args.command == "encrypt":
        out = args.output or args.input + ".enc"
        if os.path.abspath(out) == os.path.abspath(args.input):
            sys.exit("Error: output must differ from input.")
        encrypt_file(args.input, out, get_password(confirm=True))
        print(f"Encrypted to {out}")
        return 0

    # decrypt
    if args.output:
        out = args.output
    else:
        base = args.input[:-4] if args.input.endswith(".enc") else args.input
        out = base + ".restored"
    if os.path.abspath(out) == os.path.abspath(args.input):
        sys.exit("Error: output must differ from input.")
    if decrypt_file(args.input, out, get_password(confirm=False)):
        print(f"Decrypted to {out}")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
