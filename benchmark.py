from __future__ import annotations

import os, time, tracemalloc
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List

from crypto_aes import encrypt_bytes, decrypt_bytes
from logger_setup import log_event

def parse_size(s: str) -> int:
    s = s.strip().upper()
    if s.endswith("KB"):
        return int(s[:-2]) * 1024
    if s.endswith("MB"):
        return int(s[:-2]) * 1024 * 1024
    if s.endswith("GB"):
        return int(s[:-2]) * 1024 * 1024 * 1024
    if s.endswith("B"):
        return int(s[:-1])
    return int(s)

@dataclass
class BenchRow:
    mode: str
    size_bytes: int
    enc_ms: float
    dec_ms: float
    peak_kb: int

def run_bench(*, sizes: List[str], modes: List[str], repeat: int, enc_key: bytes, mac_key: bytes, aad: bytes | None = None) -> list[BenchRow]:
    rows: list[BenchRow] = []
    for size_str in sizes:
        size = parse_size(size_str)
        data = os.urandom(size)
        for mode in modes:
            for _ in range(repeat):
                tracemalloc.start()
                t0 = time.perf_counter()
                header, ct = encrypt_bytes(data, mode=mode, enc_key=enc_key, mac_key=mac_key, aad=aad)
                t1 = time.perf_counter()
                pt = decrypt_bytes(header, ct, enc_key=enc_key, mac_key=mac_key)
                t2 = time.perf_counter()
                cur, peak = tracemalloc.get_traced_memory()
                tracemalloc.stop()
                assert pt == data
                rows.append(BenchRow(mode=mode, size_bytes=size, enc_ms=(t1-t0)*1000, dec_ms=(t2-t1)*1000, peak_kb=int(peak/1024)))
    log_event("bench_complete", sizes=sizes, modes=modes, repeat=repeat, rows=len(rows))
    return rows

def save_csv(rows: list[BenchRow], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = ["mode,size_bytes,enc_ms,dec_ms,peak_kb"]
    for r in rows:
        lines.append(f"{r.mode},{r.size_bytes},{r.enc_ms:.3f},{r.dec_ms:.3f},{r.peak_kb}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

def save_md(rows: list[BenchRow], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # aggregate by (mode, size) using averages
    from collections import defaultdict
    agg = defaultdict(list)
    for r in rows:
        agg[(r.mode, r.size_bytes)].append(r)
    lines = ["| Mode | Size (bytes) | Enc avg (ms) | Dec avg (ms) | Peak avg (KB) |", "|---|---:|---:|---:|---:|"]
    for (mode, size), lst in sorted(agg.items(), key=lambda x: (x[0][0], x[0][1])):
        enc = sum(x.enc_ms for x in lst) / len(lst)
        dec = sum(x.dec_ms for x in lst) / len(lst)
        peak = sum(x.peak_kb for x in lst) / len(lst)
        lines.append(f"| {mode.upper()} | {size} | {enc:.2f} | {dec:.2f} | {peak:.0f} |")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
