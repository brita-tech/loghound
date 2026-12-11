"""Load honeypot sample metadata (sha256, size, file type) and re-grade malware alerts.

    python -m scripts.load_samples /tmp/samples.tsv

The TSV comes from tools/sync_honeypot.sh, which runs `file -b` on the honeypot
over each file Cowrie captured. Only this metadata travels - the samples
themselves never leave the honeypot.

Lines: <sha256>\\t<size in bytes>\\t<file -b output>. Malformed lines are skipped.
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

import psycopg

SHA256 = re.compile(r"^[0-9a-f]{64}$")


def parse(text: str) -> list[tuple[str, int, str]]:
    rows = []
    for line in text.splitlines():
        parts = line.split("\t", 2)
        if len(parts) != 3 or not SHA256.match(parts[0]) or not parts[1].isdigit():
            continue
        rows.append((parts[0], int(parts[1]), parts[2].strip()[:300] or "unknown"))
    return rows


def main() -> None:
    rows = parse(Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace"))
    with psycopg.connect(os.environ["DATABASE_URL"]) as conn, conn.transaction():
        new = 0
        for sha, size, ftype in rows:
            cur = conn.execute(
                """INSERT INTO malware_samples (sha256, size_bytes, file_type) VALUES (%s, %s, %s)
                   ON CONFLICT (sha256) DO NOTHING""", (sha, size, ftype))
            new += cur.rowcount
        # severity depends on sample types, so re-grade with what we now know
        regraded = conn.execute("SELECT detect_malware_download()").fetchone()[0]
    kinds = {}
    for _, _, ftype in rows:
        k = "executable" if ftype.startswith("ELF") else "script" if "script" in ftype.lower() else "other"
        kinds[k] = kinds.get(k, 0) + 1
    print(f"samples: {len(rows)} on the honeypot ({new} new) - "
          + ", ".join(f"{n} {k}" for k, n in sorted(kinds.items()))
          + f"; malware alerts re-graded (new: {regraded})")


if __name__ == "__main__":
    main()
