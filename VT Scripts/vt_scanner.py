#!/usr/bin/env python3
"""
vt_scanner.py — SHA256 + VirusTotal scanner
=============================================
* Calculates SHA-256 for every file in <source_dir>
* Queries VirusTotal v3 API for each hash
* Saves a per-file JSON result to json_dir
* Appends every result as a row in a single Parquet file
* Priority columns (popular_threat_label, threat_categories,
  family_labels, security_vendors_score, community_score,
  detected_vendor_count) are placed first in the Parquet schema
* Dynamic family indicator columns (family_label_<name> = 0/1)
  automatically; existing rows are back-filled with 0 when a new family appears
* Fully configurable via config.yaml
"""

import hashlib
import re
import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq
import requests
import yaml

# ---------------------------------------------------------------------------
#                               Configuration
# ---------------------------------------------------------------------------

def load_config(config_path: str = "config.yaml") -> dict:
    """Load and validate the YAML config file."""
    path = Path(config_path)
    if not path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")
    with open(path, "r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh)
    _validate_config(cfg)
    return cfg


def _validate_config(cfg: dict) -> None:
    """Raise ValueError for missing mandatory keys."""
    required = [
        ("source_dir",),
        ("output", "json_dir"),
        ("output", "parquet_file"),
        ("virustotal", "api_key"),
        ("virustotal", "base_url"),
    ]
    for key_path in required:
        node = cfg
        for k in key_path:
            if not isinstance(node, dict) or k not in node:
                raise ValueError(f"Missing config key: {' -> '.join(key_path)}")
            node = node[k]
    api_key = cfg["virustotal"]["api_key"]
    if not api_key or api_key == "YOUR_VT_API_KEY_HERE":
        raise ValueError("Please set a real VirusTotal API key in config.yaml")


# ---------------------------------------------------------------------------
#                                  Logging
# ---------------------------------------------------------------------------

def setup_logging(cfg: dict) -> logging.Logger:
    """Configure root logger from config and return a named logger."""
    log_cfg = cfg.get("logging", {})
    level_name = log_cfg.get("level", "INFO").upper()
    level = getattr(logging, level_name, logging.INFO)
    log_file = log_cfg.get("log_file", "")
    console = log_cfg.get("console", True)

    handlers: list[logging.Handler] = []
    fmt = logging.Formatter(
        "%(asctime)s  %(levelname)-8s  %(message)s", datefmt="%Y-%m-%d %H:%M:%S"
    )

    if console:
        ch = logging.StreamHandler(sys.stdout)
        ch.setFormatter(fmt)
        handlers.append(ch)

    if log_file:
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setFormatter(fmt)
        handlers.append(fh)

    logging.basicConfig(level=level, handlers=handlers)
    return logging.getLogger("vt_scanner")


# ---------------------------------------------------------------------------
#                               File discovery
# ---------------------------------------------------------------------------

def discover_files(cfg: dict, log: logging.Logger) -> list[Path]:
    """Return a sorted list of file Paths to scan based on config rules."""
    source = Path(cfg["source_dir"])
    if not source.exists():
        raise FileNotFoundError(f"source_dir not found: {source}")
    if not source.is_dir():
        raise NotADirectoryError(f"source_dir is not a directory: {source}")

    scanner_cfg = cfg.get("scanner", {})
    recursive = scanner_cfg.get("recursive", True)
    skip_exts = {e.lower() for e in scanner_cfg.get("skip_extensions", [])}
    skip_hidden = scanner_cfg.get("skip_hidden_files", True)
    max_mb = scanner_cfg.get("max_file_size_mb", 650)
    max_bytes = max_mb * 1024 * 1024

    glob_pattern = "**/*" if recursive else "*"
    candidates = sorted(source.glob(glob_pattern))

    result: list[Path] = []
    skipped = 0
    for p in candidates:
        if not p.is_file():
            continue
        if skip_hidden and p.name.startswith("."):
            log.debug("Skip hidden: %s", p)
            skipped += 1
            continue
        if skip_exts and p.suffix.lower() in skip_exts:
            log.debug("Skip extension: %s", p)
            skipped += 1
            continue
        size = p.stat().st_size
        if size > max_bytes:
            log.warning("Skip (too large, %.1f MB): %s", size / 1024 / 1024, p)
            skipped += 1
            continue
        result.append(p)

    log.info("Discovered %d file(s), skipped %d", len(result), skipped)
    return result


# ---------------------------------------------------------------------------
#                                   SHA256
# ---------------------------------------------------------------------------

def compute_sha256(file_path: Path, chunk_size: int = 8192) -> str:
    """Return the hex SHA-256 digest of a file."""
    h = hashlib.sha256()
    with open(file_path, "rb") as fh:
        while chunk := fh.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
#                               VirusTotal API
# ---------------------------------------------------------------------------

def _vt_get(url: str, api_key: str, timeout: int, log: logging.Logger) -> dict | None:
    """Perform a single GET request to the VT API; return JSON dict or None."""
    headers = {"x-apikey": api_key, "Accept": "application/json"}
    try:
        resp = requests.get(url, headers=headers, timeout=timeout)
        if resp.status_code == 200:
            return resp.json()
        if resp.status_code == 404:
            log.info("Hash not found in VT (404)")
            return None
        if resp.status_code == 429:
            log.warning("VT rate-limit hit (429)")
            return "RATE_LIMITED"
        log.warning("VT returned HTTP %d: %s", resp.status_code, resp.text[:200])
        return None
    except requests.RequestException as exc:
        log.error("VT request error: %s", exc)
        return None


def query_virustotal(sha256: str, cfg: dict, log: logging.Logger) -> dict | None:
    """
    Query VirusTotal for *sha256*.
    Returns the raw VT attributes dict, {"error": "not_found"}, or None on failure.
    Retries on rate-limit up to max_retries times.
    """
    vt_cfg = cfg["virustotal"]
    url = f"{vt_cfg['base_url']}/files/{sha256}"
    api_key = vt_cfg["api_key"]
    timeout = vt_cfg.get("timeout_seconds", 30)
    max_retries = vt_cfg.get("max_retries", 3)
    retry_delay = vt_cfg.get("retry_delay_seconds", 60)

    for attempt in range(1, max_retries + 1):
        log.debug("VT query attempt %d/%d for %s", attempt, max_retries, sha256)
        result = _vt_get(url, api_key, timeout, log)

        if result == "RATE_LIMITED":
            if attempt < max_retries:
                log.info("Waiting %ds before retry …", retry_delay)
                time.sleep(retry_delay)
                continue
            log.error("Exceeded retries after rate-limit. Skipping %s", sha256)
            return None

        return result  # None (404 already handled as None with a log), or dict

    return None


# ---------------------------------------------------------------------------
#                           Family-name helpers
# ---------------------------------------------------------------------------

def _sanitize_family_name(name: str) -> str:
    """Return a safe Parquet column name for a family label, e.g. 'genericKD' -> 'family_label_genericKD'."""
    safe = re.sub(r"[^a-zA-Z0-9]+", "_", name.strip()).strip("_").lower()
    return f"family_label_{safe}"


def get_family_state_path(parquet_path: str) -> str:
    """Return the path of the sidecar JSON that tracks known family column names."""
    return str(Path(parquet_path).with_suffix(".families.json"))


def load_family_state(state_path: str) -> set[str]:
    """Load the set of already-known family column names from the sidecar file."""
    p = Path(state_path)
    if not p.exists():
        return set()
    with open(p, encoding="utf-8") as fh:
        data = json.load(fh)
    return set(data.get("known_families", []))


def save_family_state(state_path: str, known_families: set[str]) -> None:
    """Persist the current set of known family column names."""
    with open(state_path, "w", encoding="utf-8") as fh:
        json.dump({"known_families": sorted(known_families)}, fh, indent=2)


def backfill_new_families(parquet_path : str,
                          new_col_names: list[str],
                          compression  : str,
                          log          : logging.Logger) -> None:
    """
    Add *new_col_names* columns to the existing Parquet file,
    filling every existing row with integer 0.
    No-op if the file does not exist yet or the list is empty.
    """
    if not new_col_names or not Path(parquet_path).exists():
        return
    table = pq.read_table(parquet_path)
    for col in new_col_names:
        if col not in table.schema.names:
            table = table.append_column(
                pa.field(col, pa.int64()),
                pa.array([0] * len(table), type=pa.int64()),
            )
            log.info("New family column added (existing rows → 0): %s", col)
    pq.write_table(table, parquet_path, compression=compression)


# ---------------------------------------------------------------------------
#                       Result extraction / flattening
# ---------------------------------------------------------------------------

def extract_fields(file_path    : Path,
                   sha256       : str,
                   vt_response  : dict | None,
                   cfg          : dict) -> dict[str, Any]:
    """
    Flatten the VT API response into a single-level dict suitable for Parquet.
    Priority columns are always present (even if empty).
    """
    stat = file_path.stat()

    # ---- base fields --------------------------------------------------------------------------------------------------------------------
    row: dict[str, Any] = {
        # ---- priority columns (filled below) --------------------------------
        "popular_threat_label"  : None,
        "threat_categories"     : None,
        "family_labels"         : "unknown",
        "security_vendors_score": None,
        "community_score"       : None,
        "detected_vendor_count" : None,
        # ---- file metadata --------------------------------------------------
        "file_name"         : file_path.name,
        "file_path"         : str(file_path.resolve()),
        "file_size_bytes"   : stat.st_size,
        "file_extension"    : file_path.suffix.lower(),
        "sha256"            : sha256,
        # ---- scan metadata --------------------------------------------------
        "vt_found"                      : False,
        "vt_scan_date"                  : None,
        "total_votes_harmless"          : None,
        "total_votes_malicious"         : None,
        "times_submitted"               : None,
        "last_analysis_stats_harmless"  : None,
        "last_analysis_stats_malicious" : None,
        "last_analysis_stats_suspicious": None,
        "last_analysis_stats_undetected": None,
        "last_analysis_stats_timeout"   : None,
        "type_description"              : None,
        "magic"                         : None,
        "tlsh"                          : None,
        "vhash"                         : None,
        "ssdeep"                        : None,
        "meaningful_name"               : None,
        "tags"                          : None,
    }

    if not vt_response:
        return row

    attrs: dict = vt_response.get("data", {}).get("attributes", {})
    if not attrs:
        return row

    row["vt_found"] = True

    # ---- priority columns ----------------------------------------------------------------------------------------------------------
    # popular_threat_label
    ptc = attrs.get("popular_threat_classification", {})
    if ptc:
        label = ptc.get("suggested_threat_label") or ptc.get("popular_threat_name")
        row["popular_threat_label"] = label

        cats = ptc.get("popular_threat_category", [])
        row["threat_categories"] = (
            ", ".join(c.get("value", "") for c in cats) if cats else None
        )

        names = ptc.get("popular_threat_name", [])
        if isinstance(names, list):
            name_vals = [n.get("value", "") for n in names if n.get("value")]
            # family_labels: always a non-null string
            row["family_labels"] = ", ".join(name_vals) if name_vals else "unknown"

            for name in name_vals:
                row[f"family_label_{name}"] = 1

    # security_vendors_score = malicious detections / total vendors that returned a result
    _stats = attrs.get("last_analysis_stats", {})
    _malicious = _stats.get("malicious", 0) or 0
    _suspicious = _stats.get("suspicious", 0) or 0
    _total_vendors = sum(
        _stats.get(k, 0) or 0
        for k in ("harmless", "malicious", "suspicious", "undetected", "timeout")
    )
    row["security_vendors_score"] = (
        f"{_malicious + _suspicious}/{_total_vendors}" if _total_vendors > 0 else None
    )
    # detected_vendor_count: raw integer count of engines that flagged the file
    row["detected_vendor_count"] = (_malicious + _suspicious) if _total_vendors > 0 else None

    # community_score  (reputation field)
    row["community_score"] = attrs.get("reputation")

    # ---- scan stats ----------------------------------------------------------------------------------------------------------------------
    row["vt_scan_date"]     = attrs.get("last_analysis_date")
    row["times_submitted"]  = attrs.get("times_submitted")
    row["meaningful_name"]  = attrs.get("meaningful_name")
    row["tlsh"]             = attrs.get("tlsh")
    row["vhash"]            = attrs.get("vhash")
    row["ssdeep"]           = attrs.get("ssdeep")
    row["type_description"] = attrs.get("type_description")
    row["magic"]            = attrs.get("magic")

    votes                           = attrs.get("total_votes", {})
    row["total_votes_harmless"]     = votes.get("harmless")
    row["total_votes_malicious"]    = votes.get("malicious")

    stats = attrs.get("last_analysis_stats", {})
    row["last_analysis_stats_harmless"]     = stats.get("harmless")
    row["last_analysis_stats_malicious"]    = stats.get("malicious")
    row["last_analysis_stats_suspicious"]   = stats.get("suspicious")
    row["last_analysis_stats_undetected"]   = stats.get("undetected")
    row["last_analysis_stats_timeout"]      = stats.get("timeout")

    tags = attrs.get("tags", [])
    row["tags"] = ", ".join(tags) if tags else None

    return row


# ---------------------------------------------------------------------------
# JSON output (per-file)
# ---------------------------------------------------------------------------

def save_json(file_path: Path,
             sha256: str,
             vt_response: dict | None,
             row: dict[str, Any],
             json_dir: str,
             log: logging.Logger) -> Path:
    """Save the full VT response + extracted fields as <sha256>.json."""
    out_dir = Path(json_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    payload = {
        "file_name": file_path.name,
        "file_path": str(file_path.resolve()),
        "sha256": sha256,
        "extracted_fields": row,
        "virustotal_raw": vt_response,
    }

    out_path = out_dir / f"{sha256}.json"
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False, default=str)

    log.debug("JSON saved: %s", out_path)
    return out_path


# ---------------------------------------------------------------------------
#                               Parquet output
# ---------------------------------------------------------------------------

def _build_schema(priority_cols: list[str]) -> pa.Schema:
    """
    Return a PyArrow schema that puts priority columns first,
    followed by the remaining columns.
    priority_cols that are int-typed (community_score, detected_vendor_count)
    are given pa.int64(); all others get pa.string().
    """
    _INT_PRIORITY = {"community_score", "detected_vendor_count"}
    priority_fields = [
        pa.field(c, pa.int64() if c in _INT_PRIORITY else pa.string())
        for c in priority_cols
    ]

    other_fields = [pa.field("file_name", pa.string()),
                    pa.field("file_path", pa.string()),
                    pa.field("file_size_bytes", pa.int64()),
                    pa.field("file_extension", pa.string()),
                    pa.field("sha256", pa.string()),
                    pa.field("vt_found", pa.bool_()),
                    pa.field("vt_scan_date", pa.string()),
                    pa.field("total_votes_harmless", pa.int64()),
                    pa.field("total_votes_malicious", pa.int64()),
                    pa.field("times_submitted", pa.int64()),
                    pa.field("last_analysis_stats_harmless", pa.int64()),
                    pa.field("last_analysis_stats_malicious", pa.int64()),
                    pa.field("last_analysis_stats_suspicious", pa.int64()),
                    pa.field("last_analysis_stats_undetected", pa.int64()),
                    pa.field("last_analysis_stats_timeout", pa.int64()),
                    pa.field("type_description", pa.string()),
                    pa.field("magic", pa.string()),
                    pa.field("tlsh", pa.string()),
                    pa.field("vhash", pa.string()),
                    pa.field("ssdeep", pa.string()),
                    pa.field("meaningful_name", pa.string()),
                    pa.field("tags", pa.string()),
                    pa.field("security_vendors_score", pa.string()),  # duplicate — removed below
                    pa.field("community_score", pa.int64()),          # duplicate — removed below
                    pa.field("detected_vendor_count", pa.int64()),    # duplicate — removed below 
                ]

    # Build final schema: priority first, then unique others
    priority_names = set(priority_cols)
    deduped_others = [f for f in other_fields if f.name not in priority_names]

    # community_score is in priority; remove it from others
    return pa.schema(priority_fields + deduped_others)


def append_to_parquet(row: dict[str, Any],
                      parquet_path: str,
                      priority_cols: list[str],
                      cfg: dict,
                      log: logging.Logger) -> None:
    """
    Append a single row dict to the Parquet file.
    Creates the file if it doesn't exist; respects append_mode config.
    """
    parquet_cfg = cfg.get("parquet", {})
    compression = parquet_cfg.get("compression", "snappy")
    append_mode = parquet_cfg.get("append_mode", True)

    out_path = Path(parquet_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    schema = _build_schema(priority_cols)

    # ---- build typed arrays for every fixed-schema column ----------------------------------
    # No pandas involved → no FutureWarning from pyarrow/pandas_compat.py
    arrays: list[pa.Array] = []
    for field in schema:
        val = row.get(field.name)
        if pa.types.is_string(field.type):
            coerced = str(val) if val is not None else None
        elif pa.types.is_int64(field.type):
            try:
                coerced = int(val) if val is not None else None
            except (TypeError, ValueError):
                coerced = None
        elif pa.types.is_boolean(field.type):
            coerced = bool(val) if val is not None else None
        else:
            coerced = val
        arrays.append(pa.array([coerced], type=field.type))

    table = pa.table({f.name: arr for f, arr in zip(schema, arrays)}, schema=schema)

    # ---- append dynamic family indicator columns (int64, 0 or 1) --------------------
    fixed_col_names = set(schema.names)
    for col, val in row.items():
        if col.startswith("family_label_") and col not in fixed_col_names:
            try:
                indicator = int(val) if val is not None else 0
            except (TypeError, ValueError):
                indicator = 0
            table = table.append_column(
                pa.field(col, pa.int64()),
                pa.array([indicator], type=pa.int64()),
            )

    if out_path.exists() and append_mode:
        existing = pq.read_table(str(out_path))

        # Align existing table: add any columns that are in schema but missing
        for field in schema:
            if field.name not in existing.schema.names:
                existing = existing.append_column(
                    field, pa.array([None] * len(existing), type=field.type)
                )

        # Align new table: add any columns present in existing but not in schema
        for field in existing.schema:
            if field.name not in table.schema.names:
                table = table.append_column(
                    field, pa.array([None] * len(table), type=field.type)
                )

        # Re-order both tables to share the same column order before concat
        col_names = [f.name for f in schema] + [
            name for name in existing.schema.names
            if name not in {f.name for f in schema}
        ]
        existing = existing.select(col_names)
        table = table.select(col_names)

        # pa.concat_tables works on all PyArrow versions when schemas match exactly
        combined = pa.concat_tables([existing, table])
        pq.write_table(combined, str(out_path), compression=compression)
    else:
        pq.write_table(table, str(out_path), compression=compression)

    log.debug("Parquet updated: %s", out_path)


# ---------------------------------------------------------------------------
# Progress helpers
# ---------------------------------------------------------------------------

def _fmt(n: int, total: int) -> str:
    return f"[{n}/{total}]"


# ---------------------------------------------------------------------------
# Core Pipeline
# ---------------------------------------------------------------------------

def process_file(file_path: Path,
                 cfg: dict,
                 priority_cols: list[str],
                 log: logging.Logger,
                 index: int,
                 total: int) -> dict[str, Any] | None:
    """
    Pipeline:
    1. Compute SHA256
    2. Query VT
    3. Extract fields
    4. Save JSON
    5. Append to Parquet
    Returns the row dict, or None on critical failure.
    """
    tag = _fmt(index, total)
    log.info("%s Processing: %s", tag, file_path.name)

    # 1. SHA256
    chunk_size = cfg.get("scanner", {}).get("chunk_size_bytes", 8192)
    try:
        sha256 = compute_sha256(file_path, chunk_size)
        log.info("%s SHA256: %s", tag, sha256)
    except OSError as exc:
        log.error("%s Cannot read file %s: %s", tag, file_path, exc)
        return None

    # 2. VirusTotal
    delay = cfg["virustotal"].get("request_delay_seconds", 15)
    vt_response = query_virustotal(sha256, cfg, log)
    if vt_response:
        log.info("%s VT result: found", tag)
    else:
        log.info("%s VT result: not found or error", tag)

    # 3. Extract fixed fields
    row = extract_fields(file_path, sha256, vt_response, cfg)

    # 4. Family-state management ----------------------------------------------------------------------------------
    parquet_path   = cfg["output"]["parquet_file"]
    compression    = cfg.get("parquet", {}).get("compression", "snappy")
    state_path     = get_family_state_path(parquet_path)
    known_families = load_family_state(state_path)

    # Parse the family names returned by VT for this file
    attrs = (vt_response or {}).get("data", {}).get("attributes", {}) if vt_response else {}
    raw_names = attrs.get("popular_threat_classification", {}).get("popular_threat_name", [])
    if not isinstance(raw_names, list):
        raw_names = []
    file_family_cols = {
        _sanitize_family_name(n["value"])
        for n in raw_names if isinstance(n, dict) and n.get("value")
    }

    # Determine truly new families and back-fill existing Parquet rows with 0
    new_families = file_family_cols - known_families
    if new_families:
        log.info("%s New family column(s) detected: %s", tag, sorted(new_families))
        backfill_new_families(parquet_path, sorted(new_families), compression, log)
        known_families |= new_families
        save_family_state(state_path, known_families)

    # Add family indicator columns to the current row:
    #   1 if this file belongs to the family, 0 for every other known family
    for fam_col in known_families:
        row[fam_col] = 1 if fam_col in file_family_cols else 0

    # 5. JSON (includes family indicator columns)
    try:
        json_path = save_json(file_path,
                              sha256,
                              vt_response,
                              row,
                              cfg["output"]["json_dir"],
                              log)
        
        log.info("%s JSON: %s", tag, json_path.name)
    except OSError as exc:
        log.error("%s Failed to write JSON: %s", tag, exc)

    # 6. Parquet
    try:
        append_to_parquet(row, parquet_path, priority_cols, cfg, log)
        log.info("%s Parquet row appended.", tag)
    except Exception as exc:  # noqa: BLE001
        log.error("%s Failed to write Parquet: %s", tag, exc)

    # Polite delay between VT API calls
    log.debug("Sleeping %ds before next request …", delay)
    time.sleep(delay)

    return row


def run_scanner(config_path: str = "config.yaml") -> None:
    """Entry point: load config, discover files, process each one."""
    cfg = load_config(config_path)
    log = setup_logging(cfg)

    log.info("=" * 60)
    log.info("VirusTotal SHA256 Scanner — starting")
    log.info("=" * 60)
    log.info("Source dir  : %s", cfg["source_dir"])
    log.info("JSON dir    : %s", cfg["output"]["json_dir"])
    log.info("Parquet     : %s", cfg["output"]["parquet_file"])

    priority_cols: list[str] = cfg.get("priority_columns", ["popular_threat_label",
                                                            "threat_categories",
                                                            "community_score"])

    files = discover_files(cfg, log)
    if not files:
        log.warning("No files found to process. Exiting.")
        return

    total   = len(files)
    success = 0
    failed  = 0

    for idx, file_path in enumerate(files, start=1):
        result = process_file(file_path, cfg, priority_cols, log, idx, total)
        if result is not None:
            success += 1
        else:
            failed += 1

    log.info("=" * 60)
    log.info("Done. Processed: %d  Success: %d  Failed: %d", total, success, failed)
    log.info("Parquet output : %s", cfg["output"]["parquet_file"])
    log.info("JSON output    : %s", cfg["output"]["json_dir"])
    log.info("=" * 60)


# ---------------------------------------------------------------------------
#             =================   CLI   =================
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(
        description="Compute SHA256 and check VirusTotal for files in a directory."
    )
    parser.add_argument(
        "--config",
        default="config.yaml",
        help="Path to config YAML file (default: config.yaml)",
    )
    args = parser.parse_args()
    run_scanner(config_path=args.config)