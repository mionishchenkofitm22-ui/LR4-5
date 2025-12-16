#!/usr/bin/env python3
from __future__ import annotations

import argparse, os
from pathlib import Path

from crypto_aes import read_container, write_container, decrypt_bytes, IntegrityError, BadFormat
from key_manager import KeyManager, KeyNotFound
from logger_setup import log_event

def flip_one_byte(b: bytes) -> bytes:
    if not b:
        return b
    i = len(b) // 2
    return b[:i] + bytes([b[i] ^ 0x01]) + b[i+1:]

def main():
    p = argparse.ArgumentParser(description="Tamper demo: flip ciphertext/tag/HMAC and verify detection")
    p.add_argument("--file", required=True, help="Encrypted container (.gcm/.cbc)")
    p.add_argument("--label", default="default")
    p.add_argument("--version", type=int, default=None)
    p.add_argument("--tamper", choices=["ciphertext","tag"], default="ciphertext")
    args = p.parse_args()

    kmgr = KeyManager()
    try:
        rec = kmgr.get(args.label, args.version)
    except KeyNotFound:
        raise SystemExit("Key not found. Create it first: python aes_cli.py key new --label default")

    # prompt passphrase
    import getpass
    passphrase = getpass.getpass("Passphrase for key derivation: ")
    enc_key, mac_key = kmgr.derive_key_material(rec, passphrase)

    path = Path(args.file)
    header, ciphertext = read_container(path)

    tampered_header = dict(header)
    tampered_ciphertext = ciphertext

    if args.tamper == "ciphertext":
        tampered_ciphertext = flip_one_byte(ciphertext)
    else:
        # tag for gcm or hmac for cbc
        if header.get("mode") == "gcm":
            tampered_header["tag_b64"] = tampered_header["tag_b64"][:-2] + "AA"
        else:
            tampered_header["hmac_b64"] = tampered_header["hmac_b64"][:-2] + "AA"

    tmp_out = path.with_suffix(path.suffix + ".tampered")
    write_container(tmp_out, tampered_header, tampered_ciphertext)
    print(f"Tampered file written: {tmp_out}")

    # attempt decrypt
    try:
        _ = decrypt_bytes(tampered_header, tampered_ciphertext, enc_key=enc_key, mac_key=mac_key)
        print("UNEXPECTED: tampering was NOT detected (this should not happen).")
        log_event("tamper_not_detected", file=str(path), tampered=str(tmp_out), mode=header.get("mode"))
    except IntegrityError as e:
        print(f"OK: tampering detected via integrity check: {e}")
        log_event("tamper_detected", file=str(path), tampered=str(tmp_out), mode=header.get("mode"), reason="integrity")
    except BadFormat as e:
        print(f"OK: tampering detected via format error: {e}")
        log_event("tamper_detected", file=str(path), tampered=str(tmp_out), mode=header.get("mode"), reason="format")

if __name__ == "__main__":
    main()
