from __future__ import annotations

import argparse
import logging
from pathlib import Path
import sqlite3

from Build_Database import DomainParser

DEFAULT_BATCH = 25_000

SCHEMA_ALTERS = [
    "ALTER TABLE websites ADD COLUMN domain TEXT",
    "ALTER TABLE websites ADD COLUMN subdomain TEXT",
]

UPDATE_SQL = """UPDATE websites SET domain = ?, subdomain = ?
                WHERE item = ? AND website = ?;"""

SELECT_SQL = """SELECT item, website
                FROM   websites
                WHERE  domain IS NULL
                  AND  website IS NOT NULL
                  AND  website <> ''
                LIMIT  ?;"""


def ensure_columns_and_indexes(conn: sqlite3.Connection) -> None:
    cur = conn.cursor()
    cur.execute("PRAGMA table_info(websites);")
    current = {row[1] for row in cur.fetchall()}
    for stmt in SCHEMA_ALTERS:
        col = stmt.split()[5]
        if col not in current:
            logging.info("Adding column %s", col)
            cur.execute(stmt)
            conn.commit()
            current.add(col)


def backfill(conn: sqlite3.Connection, batch: int) -> None:
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA temp_store = MEMORY;")

    parser = DomainParser()
    sel, upd = conn.cursor(), conn.cursor()
    total = 0
    while True:
        sel.execute(SELECT_SQL, (batch,))
        rows = sel.fetchall()
        if not rows:
            break
        data = []
        for item, url in rows:
            dom, sub, _ = parser.parse_url(url)
            data.append((dom, sub, item, url))
        with conn:
            upd.executemany(UPDATE_SQL, data)
        total += len(data)
        logging.info("Updated %d rows (running total %d)", len(data), total)

    conn.execute("CREATE INDEX IF NOT EXISTS idx_websites_domain ON websites(domain);")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_websites_item_label_nocase ON websites(item_label COLLATE NOCASE);")
    conn.commit()
    conn.execute("PRAGMA journal_mode = DELETE;")
    logging.info("✓ Finished – %d rows enriched (indexes verified)", total)


def main(db: Path, batch: int) -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(message)s")
    with sqlite3.connect(db) as conn:
        ensure_columns_and_indexes(conn)
        backfill(conn, batch)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Enrich websites table with domain info")
    ap.add_argument("db", nargs="?", default="wikidata_websites4.db")
    ap.add_argument("--batch", type=int, default=DEFAULT_BATCH)
    args = ap.parse_args()
    main(Path(args.db).expanduser(), args.batch)
