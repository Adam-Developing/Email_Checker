#!/usr/bin/env python3
"""
Fast unified builder for wikidata_websites4.db.

Replaces the slow 3-script pipeline (Get Companies.py -> Convert Database.py -> Populate Database.py)
with a single concurrent, gzip-compressed, single-pass SQLite build:
  1. Queries Wikidata in parallel batches (using QLever's fast Wikidata SPARQL endpoint first,
     with automatic fallback to official query.wikidata.org without slow SERVICE wikibase:label
     or unnecessary ORDER BY / empty-page queries).
  2. Extracts (domain, subdomain, sld) once in memory (using tldextract if installed, or an
     automatic stdlib Mozilla Public Suffix List parser if not).
  3. Downloads the 10k English allow_list dictionary concurrently.
  4. Writes websites, allow_list, protected_brands, and lookup indexes in one atomic SQLite build,
     safely replacing any 134-byte Git LFS pointer file left by a GitHub ZIP download.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
import gzip
import io
import logging
import os
from pathlib import Path
import sqlite3
import ssl
import sys
import time
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple
import urllib.error
import urllib.parse
import urllib.request

QLEVER_ENDPOINT = ("QLever (qlever.dev)", "https://qlever.dev/api/wikidata")
WIKIDATA_OFFICIAL_ENDPOINT = ("Wikidata Official", "https://query.wikidata.org/sparql")
SPARQL_ENDPOINTS = [QLEVER_ENDPOINT, WIKIDATA_OFFICIAL_ENDPOINT]

WORDLIST_URL = (
    "https://raw.githubusercontent.com/first20hours/google-10000-english/"
    "master/google-10000-english.txt"
)
PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"

USER_AGENT = "EmailChecker-DBBuilder/2.0 (https://github.com/Adam-Developing/Email_Checker)"
DEFAULT_WORKERS = 4
DEFAULT_TIMEOUT_SECONDS = 45
MAX_RETRIES = 3

# Ordered dictionary: earlier types take type_label precedence on duplicate (item, website) pairs.
TYPES: Dict[str, str] = {
    # General & organisational
    "Business": "wd:Q4830453",
    "Company": "wd:Q783794",
    "Public company": "wd:Q891723",
    "Private company": "wd:Q5621421",
    "musical group": "wd:Q215380",
    "Multinational corporation": "wd:Q161726",
    "State‑owned enterprise": "wd:Q270791",
    "Holding company": "wd:Q219577",
    "Conglomerate Category": "wd:Q7050751",
    "Conglomerate": "wd:Q778575",
    "Nonprofit organization": "wd:Q163740",
    "Brand": "wd:Q431289",
    "Organisation": "wd:Q43229",

    # Retail & consumption
    "Shop": "wd:Q213441",
    "Supermarket": "wd:Q180846",
    "Supermarket chain": "wd:Q18043413",
    "Retail chain": "wd:Q507619",
    "E‑commerce company": "wd:Q484847",
    "Mobile application": "wd:Q620615",
    "Loyalty programme": "wd:Q1426546",
    "Shopping mall": "wd:Q31374404",
    "shopping center": "wd:Q11315",
    "Restaurant": "wd:Q11707",
    "Restaurant chain": "wd:Q18534542",
    "Fast-food restaurant chain": "wd:Q18509232",
    "Café": "wd:Q30022",
    "Bar": "wd:Q187456",
    "Pub": "wd:Q212198",

    # Finance & insurance
    "Bank": "wd:Q22687",
    "Investment bank": "wd:Q319845",
    "Insurance company": "wd:Q2143354",
    "Investment company": "wd:Q1752459",

    # Technology & telecoms
    "Technology company": "wd:Q18388277",
    "service on Internet": "wd:Q1668024",
    "software company": "wd:Q1058914",
    "record label": "wd:Q18127",
    "media company": "wd:Q1331793",
    "Telecommunications company": "wd:Q2401749",

    # Manufacturing & industry
    "Automotive manufacturer": "wd:Q786820",
    "Aerospace manufacturer": "wd:Q936518",
    "Pharmaceutical company": "wd:Q19644607",
    "Mining company": "wd:Q2990216",

    # Energy & utilities
    "Energy company": "wd:Q1341478",
    "Oil company": "wd:Q14941854",
    "Electric utility": "wd:Q1326624",

    # Transport & travel
    "Airline": "wd:Q46970",

    # Media & entertainment
    "film production company": "wd:Q1762059",
    "Entertainment company": "wd:Q20739124",
    "broadcaster": "wd:Q15265344",

    # Institutions / misc.
    "Educational institution": "wd:Q2385804",
    "University": "wd:Q3918",
    "School": "wd:Q3914",
    "secondary school": "wd:Q159334",
    "further education college": "wd:Q21822439",
    "Hospital": "wd:Q16917",
    "Museum": "wd:Q33506",
    "Library": "wd:Q7075",
    "Government agency": "wd:Q327333",
    "Political party": "wd:Q7278",
    "Trade union": "wd:Q49780",
    "Website": "wd:Q35127",
    "Social media platform": "wd:Q202833",
    "Online database": "wd:Q7094076",
    "Company register": "wd:Q1394657",
    "Business directory": "wd:Q897682",
    "Yellow Pages": "wd:Q934552",

    # Legal-sector
    "Law firm": "wd:Q613142",
    "Bar Association": "wd:Q1865205",
    "International Bar Association": "wd:Q763532",
    "Legal Bar": "wd:Q17015569",
    "barrister": "wd:Q808967",
}

# Large types get dedicated queries so batches stay well balanced and never blow timeouts.
LARGE_TYPES = {
    "Business",
    "Nonprofit organization",
    "Organisation",
    "musical group",
    "Museum",
}

URI_TO_LABEL: Dict[str, str] = {
    "http://www.wikidata.org/entity/" + qid.split(":", 1)[1]: label
    for label, qid in TYPES.items()
}


# ---------------------------------------------------------------------------
# Fast Domain / SLD Extractor (tldextract with pure-stdlib PSL fallback)
# ---------------------------------------------------------------------------

def _build_stdlib_psl_extractor() -> Callable[[str], Tuple[str, str]]:
    """Fallback domain extractor using Mozilla's Public Suffix List if tldextract is absent."""
    exact_rules: Set[str] = set()
    wildcard_rules: Set[str] = set()
    exception_rules: Set[str] = set()

    try:
        req = urllib.request.Request(PSL_URL, headers={"User-Agent": USER_AGENT})
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        for line in raw.splitlines():
            line = line.strip().lower()
            if not line or line.startswith("//"):
                continue
            rule = line.split()[0]
            try:
                rule_ascii = rule.encode("idna").decode("ascii")
            except Exception:
                rule_ascii = rule
            for variant in {rule, rule_ascii}:
                if variant.startswith("!"):
                    exception_rules.add(variant[1:])
                elif variant.startswith("*."):
                    wildcard_rules.add(variant[2:])
                else:
                    exact_rules.add(variant)
    except Exception as exc:
        logging.warning("Could not download PSL (%s); using heuristic suffix fallback.", exc)

    def split_host(host: str) -> Tuple[str, str, str]:
        labels = [lbl for lbl in host.strip(".").split(".") if lbl]
        if len(labels) < 2:
            return "", "", ""

        suffix_len = 1
        if exact_rules or wildcard_rules:
            for i in range(len(labels)):
                cand = ".".join(labels[i:])
                parent = ".".join(labels[i + 1:])
                if cand in exception_rules:
                    suffix_len = len(labels) - (i + 1)
                    break
                if cand in exact_rules or (parent and parent in wildcard_rules):
                    suffix_len = len(labels) - i
                    break
        else:
            # Minimal common multi-part TLD fallback if offline
            two = ".".join(labels[-2:])
            if len(labels) >= 3 and two in {
                "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
                "co.nz", "co.jp", "ne.jp", "or.jp", "com.br", "com.cn", "org.cn",
                "co.in", "co.za", "com.mx", "com.hk", "com.sg", "com.tw", "co.kr",
            }:
                suffix_len = 2

        if len(labels) <= suffix_len:
            return "", "", ""

        suffix = ".".join(labels[-suffix_len:])
        sld = labels[-(suffix_len + 1)]
        sub = ".".join(labels[: -(suffix_len + 1)])
        return sub, sld, suffix

    return split_host


class DomainParser:
    """Thread-safe/cached URL -> (domain, subdomain, sld) parser."""

    def __init__(self) -> None:
        self._cache: Dict[str, Tuple[str, Optional[str], str]] = {}
        self._tld_extract = None
        self._stdlib_split = None
        try:
            import tldextract  # type: ignore

            # Use tldextract's bundled PSL snapshot directly in memory (zero network fetch or ~/.cache lock delay).
            self._tld_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
        except ImportError:
            logging.info("tldextract not installed; using stdlib Mozilla Public Suffix List parser.")
            self._stdlib_split = _build_stdlib_psl_extractor()

    def parse_url(self, url: str) -> Tuple[str, Optional[str], str]:
        if not url:
            return "", None, ""
        candidate = url.strip()
        if "://" not in candidate:
            candidate = "http://" + candidate
        try:
            host = (urllib.parse.urlsplit(candidate).hostname or "").strip().lower().strip(".")
        except Exception:
            return "", None, ""
        if not host:
            return "", None, ""

        cached = self._cache.get(host)
        if cached is not None:
            return cached

        if self._tld_extract is not None:
            ext = self._tld_extract(host)
            sub, sld, suffix = ext.subdomain, ext.domain, ext.suffix
        else:
            sub, sld, suffix = self._stdlib_split(host)  # type: ignore[misc]

        if not suffix or not sld:
            res: Tuple[str, Optional[str], str] = ("", None, "")
        else:
            reg = f"{sld}.{suffix}"
            sub_val = f"{sub}.{reg}" if sub and sub.lower() != "www" else None
            res = (reg, sub_val, sld)

        self._cache[host] = res
        return res


# ---------------------------------------------------------------------------
# SPARQL Querying with QLever Primary + Official Wikidata Fallback
# ---------------------------------------------------------------------------

def build_sparql_query(
    type_qids: List[str],
    limit: Optional[int] = None,
    offset: Optional[int] = None,
) -> str:
    values_str = " ".join(type_qids)
    pagination = ""
    if limit is not None:
        pagination += f"\nLIMIT {limit}"
    if offset is not None and offset > 0:
        pagination += f"\nOFFSET {offset}"

    return f"""PREFIX wd: <http://www.wikidata.org/entity/>
PREFIX wdt: <http://www.wikidata.org/prop/direct/>
PREFIX p: <http://www.wikidata.org/prop/>
PREFIX ps: <http://www.wikidata.org/prop/statement/>
PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>

SELECT ?item ?itemLabel ?website ?type WHERE {{
  VALUES ?type {{ {values_str} }}
  ?item wdt:P31 ?type ;
        p:P856/ps:P856 ?website .
  OPTIONAL {{
    ?item rdfs:label ?itemLabel .
    FILTER(LANG(?itemLabel) = "en")
  }}
}}{pagination}
"""


def execute_sparql_csv(
    endpoint_url: str,
    query: str,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> List[Tuple[str, str, str, str]]:
    """POST a SPARQL query requesting gzipped CSV and return (item, label, website, type_uri) rows."""
    form_body = urllib.parse.urlencode({"query": query}).encode("utf-8")
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/csv",
        "Accept-Encoding": "gzip",
        "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
    }
    req = urllib.request.Request(endpoint_url, data=form_body, headers=headers, method="POST")
    ctx = ssl.create_default_context()

    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        raw_bytes = resp.read()
        encoding = (resp.headers.get("Content-Encoding") or "").lower()

    if encoding == "gzip" or raw_bytes[:2] == b"\x1f\x8b":
        raw_bytes = gzip.decompress(raw_bytes)

    text_stream = io.StringIO(raw_bytes.decode("utf-8", errors="replace"))
    reader = csv.reader(text_stream)
    header = next(reader, None)
    if not header:
        return []

    rows: List[Tuple[str, str, str, str]] = []
    for record in reader:
        if len(record) < 4:
            continue
        item_uri, item_label, website, type_uri = record[0], record[1], record[2], record[3]
        if not item_uri or not website:
            continue
        if not item_label:
            item_label = item_uri.rsplit("/", 1)[-1]
        rows.append((item_uri, item_label, website, type_uri))
    return rows


def probe_working_endpoint(timeout: int = 12) -> Tuple[str, str]:
    """Select the fastest reachable SPARQL endpoint (QLever first, official Wikidata fallback)."""
    probe_query = build_sparql_query(["wd:Q934552"], limit=5)
    for name, url in SPARQL_ENDPOINTS:
        t0 = time.perf_counter()
        try:
            rows = execute_sparql_csv(url, probe_query, timeout=timeout)
            if rows:
                elapsed_ms = (time.perf_counter() - t0) * 1000
                logging.info("Selected SPARQL endpoint: %s (probe %.0f ms)", name, elapsed_ms)
                return name, url
        except Exception as exc:
            logging.warning("Endpoint probe failed for %s: %s", name, exc)
    return SPARQL_ENDPOINTS[-1]


def make_type_batches(max_small_batch: int = 12) -> List[List[Tuple[str, str]]]:
    """Group small types into multi-type VALUES batches while isolating large types."""
    batches: List[List[Tuple[str, str]]] = []
    small_acc: List[Tuple[str, str]] = []

    for label, qid in TYPES.items():
        if label in LARGE_TYPES:
            batches.append([(label, qid)])
        else:
            small_acc.append((label, qid))
            if len(small_acc) >= max_small_batch:
                batches.append(small_acc)
                small_acc = []
    if small_acc:
        batches.append(small_acc)
    return batches


def fetch_batch_resilient(
    batch: List[Tuple[str, str]],
    primary_url: str,
    max_per_type: Optional[int] = None,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> List[Tuple[str, str, str, str]]:
    """Fetch a batch of types; on timeout/error, split batches or fall back across endpoints."""
    qids = [qid for _, qid in batch]
    limit = max_per_type * len(qids) if max_per_type else None
    query = build_sparql_query(qids, limit=limit)

    # 1. Try primary endpoint first, then fallback endpoints
    candidate_urls = [primary_url] + [u for _, u in SPARQL_ENDPOINTS if u != primary_url]
    last_err: Optional[Exception] = None

    for url in candidate_urls:
        for attempt in range(1, MAX_RETRIES):
            try:
                return execute_sparql_csv(url, query, timeout=timeout)
            except urllib.error.HTTPError as exc:
                last_err = exc
                if exc.code == 429:
                    retry_after = int(exc.headers.get("Retry-After") or (3 * attempt))
                    logging.warning("Rate-limited (429) on %s — waiting %ds", url, retry_after)
                    time.sleep(retry_after)
                    continue
                if len(batch) > 1:
                    break
                wait = 2 * attempt
                logging.warning(
                    "Retry %d for %s on %s (%s) — waiting %ds",
                    attempt, batch[0][0], url, exc, wait,
                )
                time.sleep(wait)
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_err = exc
                if len(batch) > 1:
                    break
                wait = 2 * attempt
                logging.warning(
                    "Retry %d for %s on %s (%s) — waiting %ds",
                    attempt, batch[0][0], url, exc, wait,
                )
                time.sleep(wait)

        # Split multi-type batch into two halves if combined query was too large for this endpoint
        if len(batch) > 1:
            mid = len(batch) // 2
            logging.info("Splitting %d-type batch into %d + %d for resilience...", len(batch), mid, len(batch) - mid)
            left = fetch_batch_resilient(batch[:mid], url, max_per_type=max_per_type, timeout=timeout)
            right = fetch_batch_resilient(batch[mid:], url, max_per_type=max_per_type, timeout=timeout)
            return left + right

    # Final paginated fallback for a single huge type on official Wikidata
    label, qid = batch[0]
    logging.warning("Falling back to paged fetch for %s after %s", label, last_err)
    official_url = SPARQL_ENDPOINTS[-1][1]
    page_size = 40_000
    cap = max_per_type or 400_000
    collected: List[Tuple[str, str, str, str]] = []
    for offset in range(0, cap, page_size):
        paged_q = build_sparql_query([qid], limit=page_size, offset=offset)
        chunk = execute_sparql_csv(official_url, paged_q, timeout=60)
        collected.extend(chunk)
        if len(chunk) < page_size:  # Stop immediately without making an extra empty query!
            break
    return collected


def fetch_allow_list_words() -> List[Tuple[str]]:
    """Download the 10k common English word allow-list."""
    req = urllib.request.Request(WORDLIST_URL, headers={"User-Agent": USER_AGENT})
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=20, context=ctx) as resp:
        content = resp.read().decode("utf-8", errors="replace")

    seen: Set[str] = set()
    words: List[Tuple[str]] = []
    for raw in content.splitlines():
        w = raw.strip().lower()
        if len(w) > 2 and w not in seen:
            seen.add(w)
            words.append((w,))
    return words


# ---------------------------------------------------------------------------
# Unified Single-Pass SQLite Builder
# ---------------------------------------------------------------------------

def is_valid_sqlite_db(db_path: Path, min_bytes: int = 4096) -> bool:
    """Return True only if db_path exists, exceeds min_bytes, and has a valid SQLite3 header."""
    try:
        if not db_path.is_file() or db_path.stat().st_size < min_bytes:
            return False
        with db_path.open("rb") as fh:
            header = fh.read(16)
        return header == b"SQLite format 3\x00"
    except OSError:
        return False


def build_database(
    db_path: Path,
    workers: int = DEFAULT_WORKERS,
    max_per_type: Optional[int] = None,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> None:
    t_start = time.perf_counter()
    db_path = db_path.resolve()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = db_path.with_suffix(db_path.suffix + ".tmp")
    if tmp_path.exists():
        tmp_path.unlink()

    endpoint_name, endpoint_url = probe_working_endpoint()
    batch_results: Dict[int, List[Tuple[str, str, str, str]]] = {}
    allow_words: List[Tuple[str]] = []

    # Fast path: QLever executes all 71 entity types in a single gzipped CSV query in ~3-5s with zero 429s.
    single_shot_succeeded = False
    if endpoint_url == QLEVER_ENDPOINT[1] and max_per_type is None:
        logging.info("Fetching all %d Wikidata entity types in a single bulk query via %s...", len(TYPES), endpoint_name)
        with ThreadPoolExecutor(max_workers=2) as pool:
            allow_future = pool.submit(fetch_allow_list_words)
            all_qids = list(TYPES.values())
            sparql_future = pool.submit(execute_sparql_csv, endpoint_url, build_sparql_query(all_qids), 90)
            try:
                all_rows = sparql_future.result()
                batch_results[0] = all_rows
                batches = [list(TYPES.items())]
                single_shot_succeeded = True
                logging.info("  ✓ Fetched %s total Wikidata rows in one bulk query", f"{len(all_rows):,}")
            except Exception as exc:
                logging.warning("Single-shot bulk query failed (%s); falling back to batched mode...", exc)
            try:
                allow_words = allow_future.result()
                logging.info("  ✓ Fetched %s allow_list dictionary words", f"{len(allow_words):,}")
            except Exception as exc:
                logging.warning("Could not fetch allow_list words (%s); continuing with empty allow_list.", exc)

    if not single_shot_succeeded:
        # Official Wikidata allows up to 5 concurrent connections; QLever prefers <=2 concurrent connections.
        effective_workers = min(workers, 2) if endpoint_url == QLEVER_ENDPOINT[1] else min(workers, 4)
        batches = make_type_batches()
        logging.info(
            "Fetching %d Wikidata entity types across %d batches (%d workers) via %s...",
            len(TYPES), len(batches), effective_workers, endpoint_name,
        )
        with ThreadPoolExecutor(max_workers=max(2, effective_workers + 1)) as pool:
            allow_future = None if allow_words else pool.submit(fetch_allow_list_words)
            future_to_idx = {
                pool.submit(fetch_batch_resilient, batch, endpoint_url, max_per_type, timeout): idx
                for idx, batch in enumerate(batches)
            }

            for fut in as_completed(future_to_idx):
                idx = future_to_idx[fut]
                rows = fut.result()
                batch_results[idx] = rows
                labels_preview = ", ".join(lbl for lbl, _ in batches[idx][:3])
                if len(batches[idx]) > 3:
                    labels_preview += f" (+{len(batches[idx]) - 3} more)"
                logging.info("  ✓ Batch %d/%d (%s): %s rows", idx + 1, len(batches), labels_preview, f"{len(rows):,}")

            if allow_future is not None:
                try:
                    allow_words = allow_future.result()
                    logging.info("  ✓ Fetched %s allow_list dictionary words", f"{len(allow_words):,}")
                except Exception as exc:
                    logging.warning("Could not fetch allow_list words (%s); continuing with empty allow_list.", exc)

    t_fetched = time.perf_counter()
    logging.info("All network fetches completed in %.1fs. Parsing domains & writing SQLite...", t_fetched - t_start)

    # Group fetched rows by type_label so we insert strictly in TYPES precedence order.
    by_type: Dict[str, List[Tuple[str, str, str]]] = {label: [] for label in TYPES}
    for idx in range(len(batches)):
        for item_uri, item_label, website, type_uri in batch_results.get(idx, []):
            t_label = URI_TO_LABEL.get(type_uri)
            if t_label is not None:
                by_type[t_label].append((item_uri, item_label, website))
    batch_results.clear()

    parser = DomainParser()
    seen_pairs: Set[Tuple[str, str]] = set()
    unique_slds: Set[str] = set()

    def iter_enriched_rows() -> Iterable[Tuple[str, str, str, str, str, Optional[str]]]:
        for type_label in TYPES:
            for item_uri, item_label, website in by_type[type_label]:
                key = (item_uri, website)
                if key in seen_pairs:
                    continue
                seen_pairs.add(key)
                domain, subdomain, sld = parser.parse_url(website)
                if sld and len(sld) > 3:
                    unique_slds.add(sld)
                yield (item_uri, item_label, website, type_label, domain, subdomain)

    conn = sqlite3.connect(tmp_path)
    try:
        conn.execute("PRAGMA journal_mode = OFF;")
        conn.execute("PRAGMA synchronous = OFF;")
        conn.execute("PRAGMA temp_store = MEMORY;")
        conn.execute("PRAGMA cache_size = -128000;")

        conn.execute(
            """
            CREATE TABLE websites (
                item TEXT,
                item_label TEXT,
                website TEXT,
                type_label TEXT,
                domain TEXT,
                subdomain TEXT,
                PRIMARY KEY (item, website)
            );
            """
        )
        conn.execute(
            """
            CREATE TABLE allow_list (
                word TEXT PRIMARY KEY
            );
            """
        )
        conn.execute(
            """
            CREATE TABLE protected_brands (
                sld TEXT PRIMARY KEY,
                sensitivity INTEGER DEFAULT 2
            );
            """
        )

        with conn:
            conn.executemany(
                "INSERT OR IGNORE INTO websites "
                "(item, item_label, website, type_label, domain, subdomain) "
                "VALUES (?, ?, ?, ?, ?, ?);",
                iter_enriched_rows(),
            )
            if allow_words:
                conn.executemany(
                    "INSERT OR IGNORE INTO allow_list (word) VALUES (?);",
                    allow_words,
                )
            if unique_slds:
                conn.executemany(
                    "INSERT OR IGNORE INTO protected_brands (sld) VALUES (?);",
                    ((s,) for s in unique_slds),
                )

            conn.execute("CREATE INDEX idx_websites_domain ON websites(domain);")
            conn.execute("CREATE INDEX idx_websites_item_label_nocase ON websites(item_label COLLATE NOCASE);")

        conn.execute("PRAGMA journal_mode = DELETE;")
        conn.execute("PRAGMA synchronous = NORMAL;")
    finally:
        conn.close()

    os.replace(tmp_path, db_path)
    total_elapsed = time.perf_counter() - t_start
    size_mb = db_path.stat().st_size / (1024 * 1024)
    logging.info(
        "✅ Built %s (%.1f MB) in %.1fs — %s websites, %s protected_brands, %s allow_list words.",
        db_path.name,
        size_mb,
        total_elapsed,
        f"{len(seen_pairs):,}",
        f"{len(unique_slds):,}",
        f"{len(allow_words):,}",
    )


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(message)s")
    ap = argparse.ArgumentParser(description="Fast all-in-one builder for wikidata_websites4.db")
    ap.add_argument("outfile", nargs="?", default="wikidata_websites4.db", help="Destination SQLite file")
    ap.add_argument("--workers", type=int, default=DEFAULT_WORKERS, help="Concurrent SPARQL workers (default 4)")
    ap.add_argument("--max", type=int, default=None, help="Optional max rows per Wikidata type")
    ap.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS, help="Per-query timeout in seconds")
    ap.add_argument(
        "--if-needed",
        action="store_true",
        help="Skip regeneration if outfile already exists and is a valid SQLite database (not an LFS pointer)",
    )
    args = ap.parse_args()

    target = Path(args.outfile).expanduser()
    if args.if_needed and is_valid_sqlite_db(target):
        logging.info("%s is already a valid SQLite database; skipping regeneration.", target)
        return

    try:
        build_database(target, workers=args.workers, max_per_type=args.max, timeout=args.timeout)
    except KeyboardInterrupt:
        sys.exit("Interrupted – exiting cleanly.")


if __name__ == "__main__":
    main()
