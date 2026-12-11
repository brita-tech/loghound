"""Look up the busiest attacker IPs on AbuseIPDB (country, ISP, abuse reports).

    python -m scripts.intel_enrich --limit 300

Only IPs never looked up before, busiest first, within the daily budget
(INTEL_DAILY_BUDGET, default 900 of the free 1,000). Does nothing without
ABUSEIPDB_API_KEY.
"""
from __future__ import annotations

import argparse
import os
from collections import Counter

import psycopg
from psycopg.rows import dict_row

from app import threat_intel


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--limit", type=int, default=300, help="max lookups this run (default 300)")
    args = ap.parse_args()

    if not threat_intel.is_configured():
        print("AbuseIPDB: off (set ABUSEIPDB_API_KEY in .env)")
        return
    with psycopg.connect(os.environ["DATABASE_URL"], row_factory=dict_row) as conn:
        room = max(0, threat_intel.settings.intel_daily_budget - threat_intel.checks_today(conn))
        r = threat_intel.enrich_active_ips(conn, min(args.limit, room))
        conn.execute("SELECT refresh_sessions()")
        conn.commit()
    countries = Counter(c["country_code"] or "??" for c in r["checked"])
    top = ", ".join(f"{cc} {n}" for cc, n in countries.most_common(5))
    print(f"AbuseIPDB: looked up {len(r['checked'])} IP(s)" + (f" - {top}" if top else "")
          + f"; {r['checks_today']}/{r['daily_budget']} used today"
          + (f"; stopped: {r['errors'][0]}" if r["errors"] else ""))


if __name__ == "__main__":
    main()
