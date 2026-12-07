"""Load a log file from disk (for files too big for the web upload).

    python -m scripts.load_file /data/SSH.log --type ssh --year 2017

Same pipeline as the Upload page (parse -> COPY -> detections -> risk refresh),
in one transaction.
"""
from __future__ import annotations

import argparse
import os
import time
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

from app.ingest import ingest_lines


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", type=Path)
    ap.add_argument("--type", choices=["ssh", "web", "honeypot"], required=True)
    ap.add_argument("--year", type=int, help="year of the first line (classic syslog has none)")
    ap.add_argument("--skip-loaded", action="store_true",
                    help="do nothing if a file with this name was already loaded for this source "
                         "(makes daily honeypot syncs safe to re-run)")
    args = ap.parse_args()

    t0 = time.perf_counter()
    with psycopg.connect(os.environ["DATABASE_URL"], row_factory=dict_row) as conn, \
            args.path.open(encoding="utf-8", errors="replace") as f:
        if args.skip_loaded and conn.execute(
            """SELECT 1 FROM ingest_batches b JOIN log_sources s ON s.id = b.source_id
               WHERE b.filename = %s AND s.source_type = %s""", (args.path.name, args.type)
        ).fetchone():
            print(f"{args.path.name}: already loaded, skipping")
            return
        with conn.transaction():
            r = ingest_lines(conn, source_type=args.type, filename=args.path.name, lines=f,
                             user_id=None, start_year=args.year)
    if r["first_event"] is None:
        print(f"{args.path.name}: {r['lines']:,} lines, nothing parseable")
        return
    print(f"{args.path.name}: {r['lines']:,} lines, {r['parsed']:,} parsed into {r['events']:,} events "
          f"({r['first_event']:%Y-%m-%d} -> {r['last_event']:%Y-%m-%d}), loaded in {r['load_ms']:,} ms")
    for d in r["detections"]:
        print(f"  rule {d['rule_slug']:<30} new_alerts={d['new_alerts']:<5} {d['duration_ms']} ms")
    print(f"done in {time.perf_counter() - t0:.1f}s")


if __name__ == "__main__":
    main()
