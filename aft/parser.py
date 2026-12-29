"""Safe read-only SQLite discovery, WAL temp replay, artifact scanner & extraction pipeline."""

from __future__ import annotations

import atexit
import hashlib
import os
import re
import shlex
import shutil
import sqlite3
import tempfile
import threading
import xml.etree.ElementTree as ET
import zipfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .carver import carve_sqlite_db
from .constants import (
    CONFIDENCE_RANK, CONTENT_PRIORITY, KNOWN_DB_EXTS, NON_TS_COLUMNS,
    SQLITE_MAGIC, detect_app,
)
from .noise import classify_events_noise
from .timestamps import (
    compute_confidence, extract_content_fast, is_ambiguous_epoch,
    is_content_column, is_numeric_type, is_timestamp_column,
    parse_timestamp_ex, probe_timestamps_fast,
)

# ─────────────────────────────────────────────────────────────────────────────
#  TEMP-DIR CLEANUP REGISTRY
# ─────────────────────────────────────────────────────────────────────────────

_TEMP_DIRS: set[str] = set()
_TEMP_LOCK = threading.Lock()


def register_temp_dir(path: str) -> str:
    with _TEMP_LOCK:
        _TEMP_DIRS.add(path)
    return path


def cleanup_temp_dir(path: str | None) -> None:
    if not path:
        return
    with _TEMP_LOCK:
        _TEMP_DIRS.discard(path)
    if os.path.isdir(path):
        shutil.rmtree(path, ignore_errors=True)


def cleanup_all_temp_dirs() -> None:
    with _TEMP_LOCK:
        paths = list(_TEMP_DIRS)
        _TEMP_DIRS.clear()
    for p in paths:
        if os.path.isdir(p):
            shutil.rmtree(p, ignore_errors=True)


atexit.register(cleanup_all_temp_dirs)

# ─────────────────────────────────────────────────────────────────────────────
#  SAFE READ-ONLY SQLITE & WAL HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def compute_file_sha256(path: str, chunk_size: int = 1024 * 1024) -> str | None:
    """Compute SHA-256 hex digest of a file strictly read-only."""
    if not os.path.isfile(path):
        return None
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                blk = f.read(chunk_size)
                if not blk:
                    break
                h.update(blk)
        return h.hexdigest()
    except OSError:
        return None


def compute_folder_manifest_sha256(db_paths: list[str], root: str = "") -> str | None:
    """Compute a deterministic SHA-256 manifest hash across discovered SQLite DBs."""
    if not db_paths:
        return None
    try:
        entries: list[str] = []
        for fp in sorted(set(db_paths)):
            rel = os.path.relpath(fp, root) if root else fp
            sz = os.path.getsize(fp) if os.path.isfile(fp) else 0
            dg = compute_file_sha256(fp) or "ERROR"
            entries.append(f"{rel}|{sz}|{dg}")
        return hashlib.sha256("\n".join(entries).encode("utf-8")).hexdigest()
    except OSError:
        return None


def file_has_sqlite_magic(fp: str) -> bool:
    try:
        with open(fp, "rb") as f:
            return f.read(15) == SQLITE_MAGIC
    except Exception:
        return False


def sqlite_connect_ro(db_path: str, timeout: float = 5.0) -> sqlite3.Connection:
    uri = Path(db_path).resolve().as_uri() + "?mode=ro"
    return sqlite3.connect(uri, uri=True, timeout=timeout)


def _prepare_wal_temp_copy(db_path: str, wal_tmp_root: str) -> str | None:
    wal_path = db_path + "-wal"
    if not (os.path.isfile(wal_path) and os.path.getsize(wal_path) > 0):
        return None
    digest = hashlib.sha1(db_path.encode("utf-8", errors="ignore")).hexdigest()[:16]
    sub = os.path.join(wal_tmp_root, digest)
    os.makedirs(sub, exist_ok=True)
    dst_db = os.path.join(sub, os.path.basename(db_path))
    shutil.copy2(db_path, dst_db)
    shutil.copy2(wal_path, dst_db + "-wal")
    shm_path = db_path + "-shm"
    if os.path.isfile(shm_path):
        shutil.copy2(shm_path, dst_db + "-shm")
    return dst_db


def open_temp_wal_copy(temp_db_path: str, timeout: float = 5.0) -> sqlite3.Connection:
    try:
        conn = sqlite_connect_ro(temp_db_path, timeout=timeout)
        conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchall()
        return conn
    except sqlite3.OperationalError:
        conn = sqlite3.connect(temp_db_path, timeout=timeout)
        conn.execute("PRAGMA query_only = ON")
        return conn


def safe_extract_zip(zip_path: str, dest_dir: str) -> None:
    real_dest = os.path.realpath(dest_dir)
    with zipfile.ZipFile(zip_path, "r") as z:
        for member in z.namelist():
            target = os.path.realpath(os.path.join(dest_dir, member))
            if not (target == real_dest or target.startswith(real_dest + os.sep)):
                raise ValueError(f"Unsafe path in ZIP: {member}")
        z.extractall(dest_dir)


# ─────────────────────────────────────────────────────────────────────────────
#  DATABASE DISCOVERY & PARSER
# ─────────────────────────────────────────────────────────────────────────────

def find_db_files(root: str, progress_cb=None) -> tuple[list[str], list[dict]]:
    definite: list[str] = []
    rejected_ext: list[dict] = []
    candidates: list[str] = []

    for dirpath, _, filenames in os.walk(root):
        for fn in filenames:
            fp = os.path.join(dirpath, fn)
            low = fn.lower()
            if low.endswith(("-wal", "-shm", "-journal")):
                continue
            ext = Path(fn).suffix.lower()
            if ext in KNOWN_DB_EXTS:
                if file_has_sqlite_magic(fp):
                    definite.append(fp)
                else:
                    try:
                        sz = os.path.getsize(fp)
                    except OSError:
                        sz = 0
                    if sz > 0:
                        rejected_ext.append({
                            "db_file": fn,
                            "db_path": fp,
                            "size": sz,
                            "reason": "Non-SQLite header (possibly encrypted / SQLCipher / corrupt)",
                        })
            else:
                candidates.append(fp)

    found: list[str] = list(definite)
    if progress_cb and found:
        progress_cb(len(found))

    magic_workers = min(32, max(8, (os.cpu_count() or 4) * 4))
    completed = 0
    with ThreadPoolExecutor(max_workers=magic_workers) as pool:
        futures = [pool.submit(lambda p: p if file_has_sqlite_magic(p) else None, fp) for fp in candidates]
        for future in as_completed(futures):
            res = future.result()
            if res:
                found.append(res)
            completed += 1
            if progress_cb and completed % 50 == 0:
                progress_cb(len(found))
    if progress_cb:
        progress_cb(len(found))
    return found, rejected_ext


def parse_db(
    db_path: str,
    app_name: str,
    max_rows: int = 0,
    wal_tmp_root: str | None = None,
    replay_wal: bool = True,
) -> tuple[list[dict], dict]:
    events: list[dict] = []
    db_file = os.path.basename(db_path)
    j_path = db_path + "-journal"
    j_size = os.path.getsize(j_path) if os.path.isfile(j_path) else 0
    diag: dict = {
        "db_file": db_file,
        "db_path": db_path,
        "app": app_name,
        "wal_replayed": False,
        "wal_size": 0,
        "journal_present": j_size > 0,
        "journal_size": j_size,
        "freelist_count": 0,
        "page_count": 0,
        "page_size": 0,
        "truncated_tables": [],
        "skipped_tables": [],
        "error": None,
    }

    read_path = db_path
    wal_replayed = False
    if replay_wal and wal_tmp_root:
        try:
            temp_copy = _prepare_wal_temp_copy(db_path, wal_tmp_root)
            if temp_copy:
                read_path = temp_copy
                wal_replayed = True
                diag["wal_replayed"] = True
                diag["wal_size"] = os.path.getsize(db_path + "-wal")
        except Exception as ex:
            diag["error"] = f"WAL copy failed ({ex}); fell back to main DB"

    conn: sqlite3.Connection | None = None
    try:
        conn = open_temp_wal_copy(read_path) if wal_replayed else sqlite_connect_ro(read_path)
        cur = conn.cursor()

        try:
            fl = cur.execute("PRAGMA freelist_count").fetchone()
            pc = cur.execute("PRAGMA page_count").fetchone()
            ps = cur.execute("PRAGMA page_size").fetchone()
            diag["freelist_count"] = int(fl[0]) if fl and fl[0] is not None else 0
            diag["page_count"] = int(pc[0]) if pc and pc[0] is not None else 0
            diag["page_size"] = int(ps[0]) if ps and ps[0] is not None else 0
        except sqlite3.DatabaseError:
            pass

        cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = [r[0] for r in cur.fetchall()]

        for table in tables:
            if table.startswith("sqlite_"):
                continue
            try:
                cur.execute(f'PRAGMA table_info("{table}")')
                col_infos = cur.fetchall()
                if not col_infos:
                    continue

                has_rowid = True
                try:
                    cur.execute(f'SELECT rowid AS __aft_rowid__ FROM "{table}" LIMIT 1')
                except sqlite3.OperationalError:
                    has_rowid = False

                col_offset = 1 if has_rowid else 0
                ts_col_info: list[tuple[int, str, bool]] = []
                content_candidates: list[tuple[int, str]] = []

                for i, ci in enumerate(col_infos):
                    col_name = ci[1]
                    col_type = ci[2] or ""
                    row_idx = i + col_offset
                    if is_content_column(col_name):
                        content_candidates.append((row_idx, col_name))
                    if is_timestamp_column(col_name):
                        ts_col_info.append((row_idx, col_name, True))
                    elif is_numeric_type(col_type) and not NON_TS_COLUMNS.search(col_name):
                        if probe_timestamps_fast(cur, table, col_name):
                            ts_col_info.append((row_idx, col_name, False))

                if not ts_col_info:
                    continue

                ordered_content_indices = [
                    idx for idx, _ in sorted(
                        content_candidates,
                        key=lambda pair: next(
                            (k for k, p in enumerate(CONTENT_PRIORITY) if p in pair[1].lower()),
                            99,
                        ),
                    )
                ]

                select_prefix = "rowid AS __aft_rowid__, *" if has_rowid else "*"
                sql = f'SELECT {select_prefix} FROM "{table}"'
                if max_rows and max_rows > 0:
                    sql += f" LIMIT {int(max_rows) + 1}"
                try:
                    cur.execute(sql)
                    rows = cur.fetchall()
                except sqlite3.OperationalError:
                    # Fallback for invalid UTF-8 strings in corrupt Android DBs
                    conn.text_factory = lambda b: b.decode("utf-8", errors="replace")
                    cur = conn.cursor()
                    cur.execute(sql)
                    rows = cur.fetchall()

                if max_rows and max_rows > 0 and len(rows) > max_rows:
                    rows = rows[:max_rows]
                    diag["truncated_tables"].append({
                        "db_file": db_file,
                        "db_path": db_path,
                        "table": table,
                        "limit": max_rows,
                    })

                rec_state = "WAL" if wal_replayed else "Live"
                for row in rows:
                    row_id = row[0] if has_rowid else None
                    content_str = extract_content_fast(row, ordered_content_indices)
                    for row_idx, col_name, is_name_match in ts_col_info:
                        try:
                            val = row[row_idx]
                            parsed = parse_timestamp_ex(val)
                            if not parsed:
                                continue
                            dt, fmt_name = parsed
                            conf = compute_confidence(fmt_name, is_name_match)
                            raw_s = str(val)
                            if len(raw_s) > 80:
                                raw_s = raw_s[:77] + "…"
                            events.append({
                                "datetime":          dt,
                                "app":               app_name,
                                "db_file":           db_file,
                                "db_path":           db_path,
                                "_read_path":        read_path,
                                "table":             table,
                                "column":            col_name,
                                "ts_format":         fmt_name,
                                "ambiguous_epoch":   is_ambiguous_epoch(val, fmt_name),
                                "confidence":        conf,
                                "record_state":      rec_state,
                                "wal_replayed":      wal_replayed,
                                "recovery_method":   "",
                                "raw_value":         raw_s,
                                "content":           content_str,
                                "_rowid":            row_id,
                                "bookmarked":        False,
                                "noise_tags":        [],
                                "is_noise":          False,
                            })
                        except Exception:
                            continue
            except Exception as tbl_ex:
                if len(diag["skipped_tables"]) < 50:
                    diag["skipped_tables"].append({
                        "db_file": db_file,
                        "db_path": db_path,
                        "table": table,
                        "reason": f"{type(tbl_ex).__name__}: {tbl_ex}",
                    })
                continue
    except Exception as ex:
        diag["error"] = f"{type(ex).__name__}: {ex}"
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    return events, diag


# ─────────────────────────────────────────────────────────────────────────────
#  DEVICE ARTIFACT SCANNER
# ─────────────────────────────────────────────────────────────────────────────

def _parse_ms_ts(v) -> datetime | None:
    try:
        ms = int(v)
        if 1_000_000_000_000 <= ms <= 2_100_000_000_000:
            return datetime.fromtimestamp(ms / 1000, tz=timezone.utc)
    except (TypeError, ValueError):
        pass
    return None


def _parse_artifact_ts(v) -> datetime | None:
    dt = _parse_ms_ts(v)
    if dt:
        return dt
    if isinstance(v, str) and v.strip():
        res = parse_timestamp_ex(v.strip())
        if res and res[0].year >= 2010:
            return res[0]
    return None


def scan_device_artifacts(root: str) -> dict:
    result = {"device_setup_date": None, "sources": [], "packages": {}, "errors": []}
    candidate_dates: list[datetime] = []
    seen_notes: set[tuple[str, str, str]] = set()

    def _note(artifact: str, detail: str, dt: datetime) -> None:
        key = (artifact, detail, dt.strftime("%Y-%m-%d"))
        if key in seen_notes:
            return
        seen_notes.add(key)
        result["sources"].append({"artifact": artifact, "detail": detail, "date": dt})
        candidate_dates.append(dt)

    file_index: dict[str, list[str]] = {}
    dir_index: dict[str, list[str]] = {}
    for dirpath, dirs, files in os.walk(root):
        if dirpath.replace(root, "").count(os.sep) >= 14:
            dirs.clear()
            continue
        for fn in files:
            file_index.setdefault(fn.lower(), []).append(os.path.join(dirpath, fn))
        for dn in dirs:
            dir_index.setdefault(dn.lower(), []).append(os.path.join(dirpath, dn))

    # 1. packages.xml
    for px_path in file_index.get("packages.xml", []):
        try:
            tree = ET.parse(px_path)
            earliest_sys = None
            for pkg in tree.iter("package"):
                name = pkg.get("name", "")
                fit = _parse_ms_ts(pkg.get("firstInstallTime"))
                lut = _parse_ms_ts(pkg.get("lastUpdateTime"))
                if fit:
                    result["packages"].setdefault(name, {})["first_install"] = fit
                if lut:
                    result["packages"].setdefault(name, {})["last_update"] = lut
                code = pkg.get("codePath", "")
                if fit and (code.startswith("/system") or code.startswith("/product")):
                    if earliest_sys is None or fit < earliest_sys:
                        earliest_sys = fit
            if earliest_sys:
                _note("packages.xml", f"Earliest system package install: {earliest_sys.strftime('%Y-%m-%d')}", earliest_sys)
        except Exception as _ex:
            result["errors"].append(f"packages.xml ({px_path}): {type(_ex).__name__}: {_ex}")

    # 2. package-usage-stats/
    for pu_dir in dir_index.get("package-usage-stats", []):
        try:
            for fn in os.listdir(pu_dir):
                if not fn.endswith(".xml"):
                    continue
                try:
                    et = ET.parse(os.path.join(pu_dir, fn))
                    for node in et.iter():
                        for attr in ("beginTime", "endTime", "firstTimeUsed", "lastTimeUsed"):
                            dt = _parse_ms_ts(node.get(attr))
                            if dt:
                                _note("package-usage-stats", f"{fn} / {node.tag}.{attr}: {dt.strftime('%Y-%m-%d')}", dt)
                except Exception:
                    pass
        except Exception:
            pass
        break

    # 3. accounts*.db
    for acct_name in ("accounts.db", "accounts_ce.db", "accounts_de.db"):
        for acct_path in file_index.get(acct_name, []):
            try:
                conn = sqlite_connect_ro(acct_path)
                cur = conn.cursor()
                for tbl in ("accounts_ce", "accounts"):
                    try:
                        cur.execute(
                            f'SELECT name, type, last_password_entry_time_millis_epoch, '
                            f'creation_time FROM "{tbl}" LIMIT 50'
                        )
                        for row in cur.fetchall():
                            for val in row[2:]:
                                dt = _parse_ms_ts(val)
                                if dt:
                                    _note(acct_name, f"Account '{row[1] or '?'} / {row[0] or '?'}': {dt.strftime('%Y-%m-%d')}", dt)
                    except Exception:
                        pass
                conn.close()
            except Exception as _ex:
                result["errors"].append(f"{acct_name}: {type(_ex).__name__}: {_ex}")

    # 4. GMS DBs
    for gms_name in ("dg.db", "herrevad.db", "gass.db", "phenotype.db"):
        for gms_path in file_index.get(gms_name, []):
            if "com.google.android.gms" not in gms_path:
                continue
            try:
                conn = sqlite_connect_ro(gms_path)
                cur = conn.cursor()
                for (tbl,) in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
                    try:
                        cols = [r[1] for r in cur.execute(f'PRAGMA table_info("{tbl}")').fetchall()]
                        ts_cols = [c for c in cols if any(k in c.lower() for k in ("time", "date", "timestamp", "created", "registered"))]
                        for tc in ts_cols[:3]:
                            row = cur.execute(f'SELECT MIN("{tc}") FROM "{tbl}" WHERE "{tc}" IS NOT NULL AND "{tc}" > 0').fetchone()
                            if row and row[0]:
                                dt = _parse_ms_ts(row[0])
                                if dt:
                                    _note("GMS DB", f"{gms_name}/{tbl}.{tc}: {dt.strftime('%Y-%m-%d')}", dt)
                    except Exception:
                        pass
                conn.close()
            except Exception:
                pass

    # 5. WifiConfigStore.xml
    for wifi_path in file_index.get("wificonfigstore.xml", []):
        try:
            et = ET.parse(wifi_path)
            for node in et.iter():
                for attr in ("WallClockTimeMs", "CreationTime", "lastUpdateTime", "wallClockCreationTimeMs"):
                    dt = _parse_artifact_ts(node.get(attr))
                    if dt:
                        _note("WifiConfigStore.xml", f"Network config time: {dt.strftime('%Y-%m-%d')}", dt)
        except Exception as _ex:
            result["errors"].append(f"WifiConfigStore.xml: {type(_ex).__name__}: {_ex}")

    floor_dt = datetime(2010, 1, 1, tzinfo=timezone.utc)
    valid = [d for d in candidate_dates if d >= floor_dt]
    if valid:
        result["device_setup_date"] = min(valid)
    return result


# ─────────────────────────────────────────────────────────────────────────────
#  SHARED PIPELINE (PARSE + CARVE + NOISE CLASSIFY)
# ─────────────────────────────────────────────────────────────────────────────

def event_stable_key(e: dict) -> str:
    state = e.get("record_state", "Live")
    off = e.get("carve_offset", "")
    dt_s = e["datetime"].isoformat() if e.get("datetime") else ""
    return f"{state}|{dt_s}|{e.get('app','')}|{e.get('db_path','')}|{e.get('table','')}|{e.get('column','')}|{e.get('raw_value','')}|{off}"


def run_extraction_pipeline(
    root: str,
    max_rows: int = 0,
    replay_wal: bool = True,
    wal_tmp_root: str | None = None,
    carve_deleted: bool = True,
    carve_max_mb: int = 128,
    carve_raw_fragments: bool = True,
    burst_window_s: int = 60,
    custom_noise_rules: list[dict] | None = None,
    bucket_mode: str = "summary_or_empty",
    stop_check=None,
    status_cb=None,
    db_found_cb=None,
    progress_cb=None,
) -> tuple[list[dict], dict, dict]:
    """
    Returns (deduped_events, device_info, diagnostics_summary).
    `diagnostics_summary` includes `carved_fragments` (timestampless recovered items),
    `carve_stats` (per-DB coverage & secure_delete flags), and `noise_counts`.
    """
    if status_cb:
        status_cb("Calculating device setup time from system artifacts…")
    device_info = scan_device_artifacts(root)
    setup_dt = device_info.get("device_setup_date")
    n_sigs = len(device_info.get("sources", []))
    if status_cb:
        if setup_dt:
            status_cb(f"Artifacts scanned ({n_sigs} signals) — Setup ~{setup_dt.strftime('%Y-%m-%d')} — scanning DBs…")
        else:
            status_cb("No system artifacts found (partial extraction?) — scanning DBs…")

    db_files, rejected_ext = find_db_files(root, progress_cb=db_found_cb)
    total = len(db_files)
    max_workers = min(16, (os.cpu_count() or 4) * 2)

    diagnostics: dict = {
        "total_dbs_scanned": total,
        "encrypted_or_invalid": list(rejected_ext),
        "wal_replayed": [],
        "journal_files": [],
        "freelist_dbs": [],
        "truncated_tables": [],
        "skipped_tables": [],
        "artifact_errors": list(device_info.get("errors", [])),
        "db_files": list(db_files),
        "carve_stats": [],
        "carved_fragments": [],
        "carved_ts_count": 0,
        "carved_frag_count": 0,
        "secure_delete_dbs": [],
        "noise_counts": {},
    }

    if progress_cb:
        progress_cb(0, max(1, total), 0, f"Found {total} DB(s) — parsing with {max_workers} workers…")

    all_events: list[dict] = []
    live_dedup_by_db: dict[str, set[tuple]] = defaultdict(set)
    completed = 0
    lock = threading.Lock()

    def _parse_one(db_path: str):
        nonlocal completed
        if stop_check and stop_check():
            return [], None
        app = detect_app(db_path)
        evs, diag = parse_db(db_path, app, max_rows=max_rows, wal_tmp_root=wal_tmp_root, replay_wal=replay_wal)
        with lock:
            completed += 1
            if progress_cb:
                msg = (
                    f"[{completed}/{total}]  {os.path.basename(db_path)} ({app}) → {len(evs):,} events"
                    + ("  [WAL]" if diag.get("wal_replayed") else "")
                )
                progress_cb(completed, total, len(all_events) + len(evs), msg)
        return evs, diag

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(_parse_one, fp) for fp in db_files]
        for future in as_completed(futures):
            if stop_check and stop_check():
                break
            try:
                evs, diag = future.result()
                all_events.extend(evs)
                for ev in evs:
                    live_dedup_by_db[ev["db_path"]].add(
                        (ev["db_path"], ev["table"], ev["datetime"].isoformat()[:19], (ev["content"] or "")[:80])
                    )
                if diag:
                    if diag.get("error"):
                        diagnostics["encrypted_or_invalid"].append({
                            "db_file": diag["db_file"],
                            "db_path": diag["db_path"],
                            "size": os.path.getsize(diag["db_path"]) if os.path.exists(diag["db_path"]) else 0,
                            "reason": diag["error"],
                        })
                    if diag.get("wal_replayed"):
                        diagnostics["wal_replayed"].append({
                            "db_file": diag["db_file"],
                            "db_path": diag["db_path"],
                            "app": diag["app"],
                            "wal_size": diag["wal_size"],
                        })
                    if diag.get("freelist_count", 0) > 0:
                        diagnostics["freelist_dbs"].append({
                            "db_file": diag["db_file"],
                            "db_path": diag["db_path"],
                            "app": diag["app"],
                            "freelist_count": diag["freelist_count"],
                            "page_count": diag["page_count"],
                            "page_size": diag["page_size"],
                            "free_bytes": diag["freelist_count"] * diag["page_size"],
                        })
                    if diag.get("journal_present"):
                        diagnostics["journal_files"].append({
                            "db_file": diag["db_file"],
                            "db_path": diag["db_path"],
                            "app": diag["app"],
                            "journal_size": diag["journal_size"],
                        })
                    if diag.get("truncated_tables"):
                        diagnostics["truncated_tables"].extend(diag["truncated_tables"])
                    if diag.get("skipped_tables"):
                        diagnostics["skipped_tables"].extend(diag["skipped_tables"])
            except Exception:
                continue

    # Per-DB live timestamp window for tightened nearby-epoch fragment checks
    db_time_ranges: dict[str, tuple[datetime, datetime]] = {}
    for ev in all_events:
        dp = ev["db_path"]
        dt = ev["datetime"]
        if 2010 <= dt.year <= 2030:
            prev = db_time_ranges.get(dp)
            db_time_ranges[dp] = (dt, dt) if prev is None else (min(prev[0], dt), max(prev[1], dt))

    # Phase 2: Deleted Data Carving across valid SQLite DBs
    if carve_deleted and db_files and not (stop_check and stop_check()):
        if status_cb:
            status_cb(f"Carving deleted records across {total} SQLite DB(s)…")
        carve_done = 0
        carve_workers = min(8, max(2, os.cpu_count() or 4))

        def _carve_one(db_path: str):
            nonlocal carve_done
            if stop_check and stop_check():
                return [], [], None
            app = detect_app(db_path)
            c_ts, c_frag, c_stat = carve_sqlite_db(
                db_path, app,
                max_db_mb=carve_max_mb,
                allow_raw_fragments=carve_raw_fragments,
                scan_wal_history=replay_wal,
                live_dedup_keys=live_dedup_by_db.get(db_path),
                db_time_range=db_time_ranges.get(db_path),
            )
            with lock:
                carve_done += 1
                if status_cb and (carve_done == total or carve_done % 5 == 0):
                    status_cb(f"Carving deleted data [{carve_done}/{total}] {os.path.basename(db_path)}…")
            return c_ts, c_frag, c_stat

        with ThreadPoolExecutor(max_workers=carve_workers) as pool:
            futs = [pool.submit(_carve_one, fp) for fp in db_files]
            for fut in as_completed(futs):
                if stop_check and stop_check():
                    break
                try:
                    c_ts, c_frag, c_stat = fut.result()
                    if c_ts:
                        for ev in c_ts:
                            ev.setdefault("noise_tags", [])
                            ev.setdefault("is_noise", False)
                        all_events.extend(c_ts)
                        diagnostics["carved_ts_count"] += len(c_ts)
                    if c_frag:
                        diagnostics["carved_fragments"].extend(c_frag)
                        diagnostics["carved_frag_count"] += len(c_frag)
                    if c_stat:
                        diagnostics["carve_stats"].append(c_stat)
                        if c_stat.get("likely_secure_delete"):
                            diagnostics["secure_delete_dbs"].append(c_stat["db_file"])
                except Exception:
                    continue

    all_events.sort(key=lambda e: e["datetime"])

    # Deduplicate exact duplicates (live & carved kept distinct via record_state + offset)
    seen: set[tuple] = set()
    deduped: list[dict] = []
    for ev in all_events:
        k = (
            ev.get("record_state", "Live"),
            ev["datetime"], ev["app"], ev["db_path"],
            ev["table"], ev["column"], ev["raw_value"],
        )
        if k not in seen:
            seen.add(k)
            deduped.append(ev)

    # Phase 3: Non-destructive Noise Classification & Signal Scoring
    if status_cb:
        status_cb("Classifying noise types…")
    diagnostics["noise_counts"] = classify_events_noise(
        deduped,
        device_setup_date=setup_dt,
        burst_window_s=burst_window_s,
        custom_rules=custom_noise_rules,
        bucket_mode=bucket_mode,
    )

    return deduped, device_info, diagnostics



def carve_single_db(
    db_path: str,
    existing_events: list[dict] | None = None,
    max_db_mb: int = 256,
    allow_raw_fragments: bool = True,
    scan_wal_history: bool = True,
) -> tuple[list[dict], list[dict], dict]:
    """On-demand carving for one selected SQLite DB (used by right-click GUI action)."""
    app = detect_app(db_path)
    dedup_keys: set[tuple] = set()
    d_min = d_max = None
    if existing_events:
        for ev in existing_events:
            if ev.get("db_path") == db_path and ev.get("record_state") != "Deleted":
                dedup_keys.add((db_path, ev["table"], ev["datetime"].isoformat()[:19], (ev.get("content") or "")[:80]))
                dt = ev["datetime"]
                if 2010 <= dt.year <= 2030:
                    d_min = dt if d_min is None else min(d_min, dt)
                    d_max = dt if d_max is None else max(d_max, dt)
    db_range = (d_min, d_max) if (d_min and d_max) else None
    c_ts, c_fr, c_stat = carve_sqlite_db(
        db_path, app,
        max_db_mb=max_db_mb,
        allow_raw_fragments=allow_raw_fragments,
        scan_wal_history=scan_wal_history,
        live_dedup_keys=dedup_keys or None,
        db_time_range=db_range,
    )
    for ev in c_ts:
        ev.setdefault("noise_tags", [])
        ev.setdefault("is_noise", False)
        ev.setdefault("ambiguous_epoch", False)
    return c_ts, c_fr, c_stat


# ─────────────────────────────────────────────────────────────────────────────
#  SEARCH & FILTERING
# ─────────────────────────────────────────────────────────────────────────────

def parse_search_terms(query: str) -> tuple[list[str], list[str]]:
    try:
        tokens = shlex.split(query)
    except ValueError:
        tokens = query.split()
    inc: list[str] = []
    exc: list[str] = []
    for t in tokens:
        tl = t.lower().strip()
        if not tl:
            continue
        if tl.startswith("-") and len(tl) > 1:
            exc.append(tl[1:])
        else:
            inc.append(tl)
    return inc, exc


def event_search_haystack(e: dict) -> str:
    h = e.get("_search")
    if h is None:
        h = " ".join((
            e.get("db_file", ""), e.get("db_path", ""), e.get("table", ""),
            e.get("column", ""), e.get("app", ""), e.get("ts_format", ""),
            e.get("confidence", ""), e.get("record_state", ""),
            e.get("recovery_method", ""), e.get("content", ""),
            e.get("raw_value", ""), str(e.get("datetime", "")),
        )).lower()
        e["_search"] = h
    return h


def filter_events(
    events: list[dict],
    selected_apps: set[str] | None = None,
    excluded_apps: set[str] | None = None,
    excluded_tables: set[str] | None = None,
    dt_from: datetime | None = None,
    dt_to: datetime | None = None,
    content_only: bool = False,
    bookmarks_only: bool = False,
    min_confidence: str = "All",
    state_filter: str = "All",
    hidden_noise_tags: set[str] | frozenset[str] | None = None,
    audit_noise_only: bool = False,
    protect_carved: bool = True,
    search: str = "",
    regex_mode: bool = False,
) -> tuple[list[dict], str | None]:
    """
    Filter events non-destructively.
    If `audit_noise_only` is True and `hidden_noise_tags` is non-empty, returns
    ONLY the events that would have been suppressed by `hidden_noise_tags`!
    """
    filtered = events

    if state_filter and state_filter != "All":
        sf = state_filter.lower()
        if sf in ("deleted", "deleted only", "carved"):
            filtered = [e for e in filtered if e.get("record_state") == "Deleted"]
        elif sf in ("wal", "wal only"):
            filtered = [e for e in filtered if e.get("wal_replayed") or e.get("record_state") == "WAL"]
        elif sf in ("live", "live only"):
            filtered = [e for e in filtered if e.get("record_state", "Live") in ("Live", "WAL")]

    if hidden_noise_tags:
        if audit_noise_only:
            filtered = [
                e for e in filtered
                if not (protect_carved and e.get("record_state") == "Deleted")
                and any(t in hidden_noise_tags for t in e.get("noise_tags", ()))
            ]
        else:
            filtered = [
                e for e in filtered
                if (protect_carved and e.get("record_state") == "Deleted")
                or not any(t in hidden_noise_tags for t in e.get("noise_tags", ()))
            ]
    elif audit_noise_only:
        filtered = []

    min_rank = 1
    mc = (min_confidence or "All").lower()
    if mc in ("high only", "high"):
        min_rank = 3
    elif mc in ("high+med", "medium"):
        min_rank = 2

    if selected_apps:
        filtered = [e for e in filtered if e["app"] in selected_apps]
    if excluded_apps:
        filtered = [e for e in filtered if e["app"] not in excluded_apps]
    if excluded_tables:
        filtered = [
            e for e in filtered
            if e["table"] not in excluded_tables
            and f"{e['db_file']}::{e['table']}" not in excluded_tables
        ]
    if dt_from is not None:
        filtered = [e for e in filtered if e["datetime"] >= dt_from]
    if dt_to is not None:
        filtered = [e for e in filtered if e["datetime"] <= dt_to]
    if content_only:
        filtered = [e for e in filtered if e["content"]]
    if bookmarks_only:
        filtered = [e for e in filtered if e.get("bookmarked")]
    if min_rank > 1:
        filtered = [e for e in filtered if CONFIDENCE_RANK.get(e["confidence"], 1) >= min_rank]

    q = (search or "").strip()
    if q:
        if regex_mode:
            try:
                pat = re.compile(q, re.IGNORECASE)
            except re.error as err:
                return filtered, str(err)
            filtered = [e for e in filtered if pat.search(event_search_haystack(e))]
        else:
            inc, exc = parse_search_terms(q)
            if inc or exc:
                out = []
                for e in filtered:
                    hay = event_search_haystack(e)
                    if inc and not all(t in hay for t in inc):
                        continue
                    if exc and any(t in hay for t in exc):
                        continue
                    out.append(e)
                filtered = out

    return filtered, None
