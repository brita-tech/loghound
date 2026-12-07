"""Load generated demo data into the database.

    python -m scripts.seed                 # only if the events table is empty
    python -m scripts.seed --scale 15      # ~2M+ events, for performance testing
    python -m scripts.seed --force         # add another batch even if data exists
"""
from __future__ import annotations

import argparse
import os
import time

import psycopg
from psycopg.rows import dict_row

from app.ingest import ingest_lines, run_detections
from scripts.generate_logs import generate


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--scale", type=float, default=1.0)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()

    with psycopg.connect(os.environ["DATABASE_URL"], row_factory=dict_row) as conn:
        existing = conn.execute("SELECT count(*) AS n FROM events").fetchone()["n"]
        if existing and not args.force:
            print(f"events table already has {existing:,} rows; use --force to add more")
            return

        t0 = time.perf_counter()
        ssh, web = generate(args.days, args.scale, args.seed)
        print(f"generated {len(ssh):,} ssh + {len(web):,} web lines in {time.perf_counter() - t0:.1f}s")

        for source_type, name, lines in (("ssh", "demo-auth.log", ssh), ("web", "demo-access.log", web)):
            with conn.transaction():
                r = ingest_lines(conn, source_type=source_type, filename=name, lines=lines,
                                 user_id=None, run_rules=False)
            print(f"  {name}: {r['parsed']:,}/{r['lines']:,} parsed, loaded in {r['load_ms']:,} ms")

        with conn.transaction():
            results = run_detections(conn)
        for row in results:
            print(f"  rule {row['rule_slug']:<30} new_alerts={row['new_alerts']:<4} {row['duration_ms']} ms")
        # (autovacuum will ANALYZE the new rows; the app role doesn't own the tables)
        print(f"done in {time.perf_counter() - t0:.1f}s")


if __name__ == "__main__":
    main()
