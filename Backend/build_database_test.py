#!/usr/bin/env python3
"""Offline unit and integration tests for Build_Database.py."""

from __future__ import annotations

import contextlib
import gzip
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from unittest import mock

import Build_Database as bdb


class DomainParserTests(unittest.TestCase):
    def setUp(self) -> None:
        self.parser = bdb.DomainParser()

    def test_root_and_www_stripping(self) -> None:
        self.assertEqual(self.parser.parse_url("https://www.intel.com/products"), ("intel.com", None, "intel"))
        self.assertEqual(self.parser.parse_url("http://WWW.PayPal.com/"), ("paypal.com", None, "paypal"))

    def test_multipart_public_suffix_and_subdomains(self) -> None:
        self.assertEqual(
            self.parser.parse_url("https://news.bbc.co.uk/world"),
            ("bbc.co.uk", "news.bbc.co.uk", "bbc"),
        )
        self.assertEqual(
            self.parser.parse_url("https://portal.auth.service.example.org:8443/login?next=/"),
            ("example.org", "portal.auth.service.example.org", "example"),
        )

    def test_schemeless_and_invalid_urls(self) -> None:
        self.assertEqual(self.parser.parse_url("amazon.co.uk/gp/css"), ("amazon.co.uk", None, "amazon"))
        self.assertEqual(self.parser.parse_url(""), ("", None, ""))
        self.assertEqual(self.parser.parse_url("http://localhost:8080/test"), ("", None, ""))


class SparqlGzipCsvTests(unittest.TestCase):
    def test_execute_sparql_csv_decompresses_gzip_and_falls_back_to_qid_label(self) -> None:
        csv_payload = (
            "item,itemLabel,website,type\n"
            "http://www.wikidata.org/entity/Q248,Intel,https://www.intel.com,http://www.wikidata.org/entity/Q4830453\n"
            "http://www.wikidata.org/entity/Q99999,,https://unlabeled.example.com,http://www.wikidata.org/entity/Q783794\n"
        ).encode("utf-8")
        compressed = gzip.compress(csv_payload)

        class MockSparqlHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Encoding", "gzip")
                self.end_headers()
                self.wfile.write(compressed)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = HTTPServer(("127.0.0.1", 0), MockSparqlHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            endpoint = f"http://127.0.0.1:{server.server_port}/sparql"
            with mock.patch.dict(os.environ, {"NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost"}):
                rows = bdb.execute_sparql_csv(endpoint, "SELECT * WHERE {}", timeout=5)
        finally:
            server.shutdown()
            server.server_close()

        self.assertEqual(len(rows), 2)
        self.assertEqual(
            rows[0],
            (
                "http://www.wikidata.org/entity/Q248",
                "Intel",
                "https://www.intel.com",
                "http://www.wikidata.org/entity/Q4830453",
            ),
        )
        # Missing English rdfs:label must fall back to Q-ID ("Q99999")
        self.assertEqual(rows[1][1], "Q99999")


class AtomicSQLiteBuildTests(unittest.TestCase):
    def test_replaces_lfs_pointer_preserves_type_precedence_and_builds_indexes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "wikidata_websites4.db"
            # Write a 134-byte Git LFS pointer as produced by GitHub "Download ZIP"
            db_path.write_text(
                "version https://git-lfs.github.com/spec/v1\n"
                "oid sha256:4e5aead72c9b58fc511883e271ee19f304f127037abeb7f6eb03f082493bbc36\n"
                "size 119283712\n",
                encoding="utf-8",
            )
            self.assertFalse(bdb.is_valid_sqlite_db(db_path))

            fake_sparql_rows = [
                # Duplicate (Q248, https://www.intel.com) under Organisation and Business:
                # Business appears earlier in TYPES than Organisation, so 'Business' must win regardless of arrival order.
                (
                    "http://www.wikidata.org/entity/Q248",
                    "Intel",
                    "https://www.intel.com",
                    "http://www.wikidata.org/entity/Q43229",  # Organisation
                ),
                (
                    "http://www.wikidata.org/entity/Q248",
                    "Intel",
                    "https://www.intel.com",
                    "http://www.wikidata.org/entity/Q4830453",  # Business
                ),
                # Short 3-char SLD ('ibm') should be stored in websites but excluded from protected_brands (len > 3 rule)
                (
                    "http://www.wikidata.org/entity/Q37156",
                    "IBM",
                    "https://news.ibm.com",
                    "http://www.wikidata.org/entity/Q783794",  # Company
                ),
                (
                    "http://www.wikidata.org/entity/Q3884",
                    "Amazon",
                    "https://www.amazon.co.uk/ prime",
                    "http://www.wikidata.org/entity/Q4830453",
                ),
            ]
            fake_allow_words = [("the",), ("and",), ("apple",)]

            with (
                mock.patch.object(bdb, "probe_working_endpoint", return_value=bdb.QLEVER_ENDPOINT),
                mock.patch.object(bdb, "execute_sparql_csv", return_value=fake_sparql_rows),
                mock.patch.object(bdb, "fetch_allow_list_words", return_value=fake_allow_words),
            ):
                bdb.build_database(db_path, workers=2)

            self.assertTrue(bdb.is_valid_sqlite_db(db_path))

            with contextlib.closing(sqlite3.connect(db_path)) as conn:
                cur = conn.cursor()
                intel_row = cur.execute(
                    "SELECT item_label, type_label, domain, subdomain FROM websites WHERE domain = 'intel.com'"
                ).fetchone()
                self.assertEqual(intel_row, ("Intel", "Business", "intel.com", None))

                ibm_row = cur.execute(
                    "SELECT domain, subdomain FROM websites WHERE domain = 'ibm.com'"
                ).fetchone()
                self.assertEqual(ibm_row, ("ibm.com", "news.ibm.com"))

                brands = {r[0] for r in cur.execute("SELECT sld FROM protected_brands").fetchall()}
                self.assertIn("intel", brands)
                self.assertIn("amazon", brands)
                self.assertNotIn("ibm", brands)  # len("ibm") == 3 <= 3

                words = {r[0] for r in cur.execute("SELECT word FROM allow_list").fetchall()}
                self.assertEqual(words, {"the", "and", "apple"})

                indexes = {
                    r[0]
                    for r in cur.execute("SELECT name FROM sqlite_master WHERE type = 'index'").fetchall()
                }
                self.assertIn("idx_websites_domain", indexes)
                self.assertIn("idx_websites_item_label_nocase", indexes)


if __name__ == "__main__":
    unittest.main()
