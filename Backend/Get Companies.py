#!/usr/bin/env python3
"""
Fast Wikidata company/website fetcher (backwards-compatible entrypoint).

By default, delegates to Build_Database.py so running `python "Get Companies.py"` builds
the complete, indexed database (websites + domain/subdomain + allow_list + protected_brands)
in one fast pass without SPARQL timeouts.
"""

from __future__ import annotations

import argparse
import logging
from pathlib import Path
import sys

from Build_Database import DEFAULT_TIMEOUT_SECONDS, DEFAULT_WORKERS, build_database


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(message)s")
    parser = argparse.ArgumentParser(description="Fast Wikidata company/website database builder")
    parser.add_argument("outfile", nargs="?", default="wikidata_websites4.db", help="SQLite destination path")
    parser.add_argument("--max", type=int, default=None, help="Optional max rows per Wikidata type")
    parser.add_argument("--batch", type=int, default=50_000, help="Ignored (kept for CLI compatibility)")
    parser.add_argument("--workers", type=int, default=DEFAULT_WORKERS, help="Concurrent SPARQL workers")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS, help="Per-query timeout in seconds")
    args = parser.parse_args()

    try:
        build_database(Path(args.outfile).expanduser(), workers=args.workers, max_per_type=args.max, timeout=args.timeout)
    except KeyboardInterrupt:
        sys.exit("Interrupted – exiting cleanly.")
