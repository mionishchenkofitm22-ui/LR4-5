#!/usr/bin/env python3
from __future__ import annotations

import argparse, time
from pathlib import Path
import getpass

from key_manager import KeyManager, PolicyError, KeyNotFound
from crypto_aes import encrypt_bytes, decrypt_bytes, write_container, read_container, IntegrityError, BadFormat
from benchmark import run_bench, save_csv, save_md
from logger_setup import log_event

def require_passphrase(arg_pass: str | None) -> str:
    if arg_pass is not None:
        return arg_pass
    return getpass.getpass("Passphrase for key derivation: ")

def cmd_key(args):
    km = KeyManager()
    if args.action == "new":
        km.create(label=args.label, iterations=args.iterations, max_uses=args.max_uses, rotate_after_days=args.rotate_after_days)
        print(f"OK: key created label={args.label}")
        return
    if args.action == "rotate":
        km.rotate(label=args.label, iterations=args.iterations, max_uses=args.max_uses, rotate_after_days=args.rotate_after_days)
        print(f"OK: key rotated label={args.label}")
        return
    if args.action == "list":
        rows = km.list()
        if not rows:
            print("No keys. Create one: python aes_cli.py key new --label default")
            return
        for r in rows:
            print(f"{r.label} v{r.version} key_id={r.key_id} uses={r.uses}/{r.max_uses} iter={r.iterations} created={r.created_at}")
        return
    raise SystemExit("Unknown key action")

def cmd_enc(args):
    km = KeyManager()
    rec = km.get(args.label, args.version)
    # policy check (soft)
    try:
        km.enforce_policy(rec)
    except PolicyError as e:
        if not args.force:
            log_event("policy_block", level="WARN", label=rec.label, version=rec.version, reason=str(e))
            raise SystemExit(f"POLICY: {e}\nRun key rotation: python aes_cli.py key rotate --label {rec.label}\nOr use --force to proceed.")
        log_event("policy_override", level="WARN", label=rec.label, version=rec.version, reason=str(e))

    passphrase = require_passphrase(args.passphrase)
    enc_key, mac_key = km.derive_key_material(rec, passphrase)

    in_path = Path(args.in_path)
    out_path = Path(args.out_path)
    data = in_path.read_bytes()

    aad = args.aad.encode("utf-8") if args.aad else None

    t0 = time.perf_counter()
    header, ct = encrypt_bytes(data, mode=args.mode, enc_key=enc_key, mac_key=mac_key, aad=aad)
    t1 = time.perf_counter()

    # enrich header with key metadata (non-secret)
    header.update({
        "key_label": rec.label,
        "key_version": rec.version,
        "key_id": rec.key_id,
        "kdf": "pbkdf2-sha256",
        "iterations": rec.iterations,
    })

    write_container(out_path, header, ct)
    km.bump_use(rec.label, rec.version)

    log_event("encrypt_ok", label=rec.label, version=rec.version, mode=args.mode, in_path=str(in_path), out_path=str(out_path), bytes=len(data), dur_ms=int((t1-t0)*1000))
    print(f"OK: encrypted {len(data)} bytes -> {out_path} (mode={args.mode}, ms={(t1-t0)*1000:.2f})")

def cmd_dec(args):
    km = KeyManager()
    in_path = Path(args.in_path)
    out_path = Path(args.out_path)
    header, ct = read_container(in_path)

    label = header.get("key_label", args.label)
    version = header.get("key_version", args.version)

    if label is None:
        raise SystemExit("Cannot determine key label. Provide --label.")
    rec = km.get(label, version)

    passphrase = require_passphrase(args.passphrase)
    enc_key, mac_key = km.derive_key_material(rec, passphrase)

    t0 = time.perf_counter()
    try:
        pt = decrypt_bytes(header, ct, enc_key=enc_key, mac_key=mac_key)
    except IntegrityError as e:
        log_event("decrypt_fail", level="ERROR", label=rec.label, version=rec.version, mode=header.get("mode"), in_path=str(in_path), reason="integrity")
        raise SystemExit(f"ERROR: integrity/authentication failed: {e}")
    except BadFormat as e:
        log_event("decrypt_fail", level="ERROR", label=rec.label, version=rec.version, mode=header.get("mode"), in_path=str(in_path), reason="format")
        raise SystemExit(f"ERROR: bad container format/corruption: {e}")
    t1 = time.perf_counter()

    out_path.write_bytes(pt)
    km.bump_use(rec.label, rec.version)

    log_event("decrypt_ok", label=rec.label, version=rec.version, mode=header.get("mode"), in_path=str(in_path), out_path=str(out_path), bytes=len(pt), dur_ms=int((t1-t0)*1000))
    print(f"OK: decrypted {len(pt)} bytes -> {out_path} (mode={header.get('mode')}, ms={(t1-t0)*1000:.2f})")

def cmd_bench(args):
    km = KeyManager()
    rec = km.get(args.label, args.version)
    passphrase = require_passphrase(args.passphrase)
    enc_key, mac_key = km.derive_key_material(rec, passphrase)

    aad = args.aad.encode("utf-8") if args.aad else None
    rows = run_bench(sizes=args.sizes, modes=args.modes, repeat=args.repeat, enc_key=enc_key, mac_key=mac_key, aad=aad)
    csv_path = Path("outputs/bench.csv")
    md_path = Path("outputs/bench.md")
    save_csv(rows, csv_path)
    save_md(rows, md_path)
    print(f"Saved: {csv_path}")
    print(f"Saved: {md_path}")

def build_parser():
    p = argparse.ArgumentParser(prog="aes_cli.py", description="LR 4-5 AES crypto CLI (CBC+HMAC, GCM, PBKDF2 keys)")
    sub = p.add_subparsers(dest="cmd", required=True)

    pk = sub.add_parser("key", help="key management")
    pk_sub = pk.add_subparsers(dest="action", required=True)
    pk_new = pk_sub.add_parser("new", help="create new key version for label")
    pk_new.add_argument("--label", required=True)
    pk_new.add_argument("--iterations", type=int, default=None)
    pk_new.add_argument("--max-uses", dest="max_uses", type=int, default=None)
    pk_new.add_argument("--rotate-after-days", dest="rotate_after_days", type=int, default=None)
    pk_new.set_defaults(func=cmd_key)

    pk_rot = pk_sub.add_parser("rotate", help="rotate key (new version)")
    pk_rot.add_argument("--label", required=True)
    pk_rot.add_argument("--iterations", type=int, default=None)
    pk_rot.add_argument("--max-uses", dest="max_uses", type=int, default=None)
    pk_rot.add_argument("--rotate-after-days", dest="rotate_after_days", type=int, default=None)
    pk_rot.set_defaults(func=cmd_key)

    pk_list = pk_sub.add_parser("list", help="list keys")
    pk_list.set_defaults(func=cmd_key)

    pe = sub.add_parser("enc", help="encrypt file")
    pe.add_argument("--in", dest="in_path", required=True)
    pe.add_argument("--out", dest="out_path", required=True)
    pe.add_argument("--mode", choices=["cbc","gcm"], default="gcm")
    pe.add_argument("--label", required=True)
    pe.add_argument("--version", type=int, default=None)
    pe.add_argument("--passphrase", default=None)
    pe.add_argument("--aad", default=None, help="optional additional authenticated data (string)")
    pe.add_argument("--force", action="store_true", help="override key lifecycle policy warnings")
    pe.set_defaults(func=cmd_enc)

    pd = sub.add_parser("dec", help="decrypt file")
    pd.add_argument("--in", dest="in_path", required=True)
    pd.add_argument("--out", dest="out_path", required=True)
    pd.add_argument("--label", default=None)
    pd.add_argument("--version", type=int, default=None)
    pd.add_argument("--passphrase", default=None)
    pd.set_defaults(func=cmd_dec)

    pb = sub.add_parser("bench", help="benchmark AES modes")
    pb.add_argument("--sizes", nargs="+", default=["1MB","10MB"])
    pb.add_argument("--modes", nargs="+", choices=["cbc","gcm"], default=["cbc","gcm"])
    pb.add_argument("--repeat", type=int, default=3)
    pb.add_argument("--label", required=True)
    pb.add_argument("--version", type=int, default=None)
    pb.add_argument("--passphrase", default=None)
    pb.add_argument("--aad", default=None)
    pb.set_defaults(func=cmd_bench)

    return p

def normalize_defaults(args):
    # Fill defaults from config if not provided
    from config import PBKDF2_ITERATIONS_DEFAULT, MAX_USES_DEFAULT, ROTATE_AFTER_DAYS_DEFAULT
    if getattr(args, "iterations", None) is None:
        args.iterations = PBKDF2_ITERATIONS_DEFAULT
    if getattr(args, "max_uses", None) is None:
        args.max_uses = MAX_USES_DEFAULT
    if getattr(args, "rotate_after_days", None) is None:
        args.rotate_after_days = ROTATE_AFTER_DAYS_DEFAULT

def main():
    p = build_parser()
    args = p.parse_args()
    normalize_defaults(args)
    args.func(args)

if __name__ == "__main__":
    main()
