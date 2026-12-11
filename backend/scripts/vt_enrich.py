"""Ask VirusTotal what the honeypot's captured files are (hashes only).

    python -m scripts.vt_enrich --limit 12

Spaced out for the free API (4 lookups/minute), so 12 lookups take ~3 minutes.
Does nothing if VIRUSTOTAL_API_KEY isn't set. Afterwards the malware alerts are
re-graded so they carry the family names.
"""
from __future__ import annotations

import argparse
import os

import psycopg
from psycopg.rows import dict_row

from app import virustotal


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--limit", type=int, default=12, help="max lookups this run (default 12, ~3 min)")
    args = ap.parse_args()

    if not virustotal.is_configured():
        print("VirusTotal: off (set VIRUSTOTAL_API_KEY in .env to name the captured malware)")
        return
    with psycopg.connect(os.environ["DATABASE_URL"], row_factory=dict_row) as conn:
        todo = len(virustotal.pending(conn, 10_000))
        print(f"VirusTotal: {todo} sample(s) to look up, checking up to {args.limit} (hashes only)")
        for r in virustotal.enrich(conn, args.limit):
            if "error" in r:
                print(f"  stopped: {r['error']}")
            elif r["found"]:
                print(f"  {r['sha256'][:16]}  {r['malicious']}/{r['total']} engines  {r['label'] or '(no family label)'}")
            else:
                print(f"  {r['sha256'][:16]}  not known to VirusTotal")
        conn.execute("SELECT detect_malware_download()")   # alerts pick up the family names
        conn.commit()


if __name__ == "__main__":
    main()
