#!/usr/bin/env python3
from __future__ import annotations
import argparse, json
from collections import Counter
from pathlib import Path

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--log", default="logs/aes.jsonl")
    p.add_argument("--top", type=int, default=10)
    args = p.parse_args()

    path = Path(args.log)
    if not path.exists():
        raise SystemExit(f"Log not found: {path}")

    events = Counter()
    levels = Counter()
    last_errors = []

    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        events[rec.get("event","?")] += 1
        levels[rec.get("level","?")] += 1
        if rec.get("level") in ("ERROR","WARN"):
            last_errors.append(rec)
            last_errors = last_errors[-args.top:]

    print("Top events:")
    for k,v in events.most_common(args.top):
        print(f"  {k}: {v}")
    print("\nLevels:")
    for k,v in levels.most_common():
        print(f"  {k}: {v}")
    if last_errors:
        print("\nRecent WARN/ERROR:")
        for rec in last_errors:
            print(json.dumps(rec, ensure_ascii=False))

if __name__ == "__main__":
    main()
