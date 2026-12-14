from __future__ import annotations

import argparse
from pathlib import Path
import sqlite3

from Build_Database import DomainParser, fetch_allow_list_words

DB_FILE = "wikidata_websites4.db"


def populate_allow_list(db_path: Path) -> None:
    print(f"Connecting to {db_path}...")
    words = fetch_allow_list_words()
    print(f"Fetched {len(words):,} allow_list words.")

    with sqlite3.connect(db_path) as conn:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute("CREATE TABLE IF NOT EXISTS allow_list (word TEXT PRIMARY KEY)")
        with conn:
            conn.executemany("INSERT OR IGNORE INTO allow_list (word) VALUES (?)", words)
        conn.execute("PRAGMA journal_mode = DELETE;")

    print(f"Success! Ensured {len(words):,} safe words in 'allow_list'.")


def sync_protected_brands(db_path: Path) -> None:
    print(f"Connecting to {db_path}...")
    parser = DomainParser()
    with sqlite3.connect(db_path) as conn:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS protected_brands (
                sld TEXT PRIMARY KEY,
                sensitivity INTEGER DEFAULT 2
            )
            """
        )

        print("Fetching distinct domains...")
        rows = conn.execute("SELECT DISTINCT domain FROM websites WHERE domain IS NOT NULL AND domain <> ''").fetchall()
        print(f"Processing {len(rows):,} distinct domains...")

        unique_slds = set()
        for (raw_domain,) in rows:
            _, _, sld = parser.parse_url(raw_domain)
            if sld and len(sld) > 3:
                unique_slds.add((sld,))

        print(f"Inserting {len(unique_slds):,} unique brands into protected_brands...")
        with conn:
            conn.executemany("INSERT OR IGNORE INTO protected_brands (sld) VALUES (?)", list(unique_slds))
        conn.execute("PRAGMA journal_mode = DELETE;")
    print("Sync complete.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Populate allow_list and protected_brands tables")
    ap.add_argument("db", nargs="?", default=DB_FILE)
    args = ap.parse_args()
    target = Path(args.db).expanduser()
    populate_allow_list(target)
    sync_protected_brands(target)
