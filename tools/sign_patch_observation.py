"""Offline collector helper. Requires cryptography. Keep private keys on the collector."""
import argparse
import base64
import getpass
import hashlib
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def create(private, public, password):
    if any(p.exists() for p in (private, public)) or private.resolve() == public.resolve():
        raise ValueError("Choose two unused paths")
    if len(password) < 12:
        raise ValueError("Use a passphrase of at least 12 characters")
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.BestAvailableEncryption(password.encode()))
    with os.fdopen(os.open(private, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(pem)
    with public.open("xb") as stream:
        stream.write(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo))


def sign(private, observation, password):
    key = serialization.load_pem_private_key(private.read_bytes(), password=password.encode())
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Expected a collector Ed25519 key")
    if observation.stat().st_size > 60000:
        raise ValueError("Input too large")
    raw = observation.read_bytes()
    body = json.loads(raw.decode("utf-16" if raw.startswith(b"\xff\xfe") else "utf-8-sig"))
    if "mapping" in body or not body.get("collected") or not body.get("installed"):
        raise ValueError("Supply the collector result, not the unfilled template")
    if hashlib.sha256(key.public_key().public_bytes_raw()).hexdigest() != body["key_id"]:
        raise ValueError("Incorrect collector key")
    payload = json.dumps(body, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    signature = base64.b64encode(key.sign(payload.encode("ascii"))).decode("ascii")
    return json.dumps(dict(payload=body, signature=signature), allow_nan=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["create", "sign"])
    parser.add_argument("private_key", type=Path)
    parser.add_argument("file", type=Path, help="Public key output for create or observation input for sign")
    args = parser.parse_args()
    password = getpass.getpass("Private key passphrase: ")
    if args.action == "create":
        if getpass.getpass("Repeat passphrase: ") != password:
            parser.error("Passphrases differ")
        create(args.private_key, args.file, password)
    else:
        print(sign(args.private_key, args.file, password))
