"""
Pure-Python SQLite 3 Deleted Data Recovery & Carving Engine.

Strictly read-only (binary 'rb'). Implements exact SQLite 3 file format specs:
  • Database header & text encoding (UTF-8 / UTF-16LE / UTF-16BE)
  • Rootpage -> table schema ownership mapping across interior (0x05) & leaf (0x0D) B-trees
  • Freelist trunk/leaf page traversal (intact 0x0D cell recovery + header scan + fragment carve)
  • Live table leaf page freeblock linked list & unallocated gap carving
  • Historical & stale-salt SQLite WAL frame carving
  • Zero-fill / PRAGMA secure_delete=ON detection
  • Raw printable string + adjacent big-endian epoch timestamp fallback carving
  • Byte-offset tracking & formatted forensic hex dump generation

NOTE: Carved remnants are inherently unverified artifacts. Always corroborate
high-stakes findings against the raw database binary in an independent hex viewer.
"""

from __future__ import annotations

import os
import re
import sqlite3
import struct
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from .constants import SQLITE_MAGIC_FULL
from .timestamps import (
    CARVE_MODERN_S_MAX,
    CARVE_MODERN_S_MIN,
    is_content_column,
    is_timestamp_column,
    parse_carved_timestamp,
    parse_timestamp_ex,
)

# ─────────────────────────────────────────────────────────────────────────────
#  LOW-LEVEL SQLITE 3 PRIMITIVES
# ─────────────────────────────────────────────────────────────────────────────

_ENCODING_MAP = {1: "utf-8", 2: "utf-16-le", 3: "utf-16-be"}
_WAL_MAGICS = (0x377F0682, 0x377F0683)

_VALID_TEXT_CTRL = frozenset({9, 10, 13})  # tab, LF, CR
_PRINTABLE_ASCII_RE = re.compile(rb'[ -~]{5,240}')
_PRINTABLE_UTF16LE_RE = re.compile(rb'(?:[ -~]\x00){5,120}')

_FIXED_SERIAL_LEN = {0: 0, 1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8, 7: 8, 8: 0, 9: 0}


def read_varint(buf: bytes, pos: int, end: int | None = None) -> tuple[int, int] | None:
    """Decode SQLite big-endian Huffman varint (1–9 bytes)."""
    if end is None:
        end = len(buf)
    if pos >= end:
        return None
    val = 0
    for i in range(9):
        if pos >= end:
            return None
        b = buf[pos]
        pos += 1
        if i == 8:
            val = (val << 8) | b
            return val, pos
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            return val, pos
    return None


def _serial_len(st: int) -> int | None:
    if st in _FIXED_SERIAL_LEN:
        return _FIXED_SERIAL_LEN[st]
    if st in (10, 11):
        return None  # internal/reserved — invalid in live/deleted table records
    if st >= 12:
        return (st - 12) // 2 if st % 2 == 0 else (st - 13) // 2
    return None


def _is_clean_text(s: str) -> bool:
    if not s:
        return True
    bad = 0
    for ch in s:
        o = ord(ch)
        if o < 32 and o not in _VALID_TEXT_CTRL:
            bad += 1
        elif ch == "\ufffd":
            bad += 1
    return bad == 0


def _has_meaningful_text(s: str) -> bool:
    s = s.strip()
    if len(s) < 3:
        return False
    alnum = sum(1 for c in s if c.isalnum())
    return alnum >= 2 and (alnum / len(s)) >= 0.40


def decode_sqlite_record(
    buf: bytes,
    start: int,
    max_end: int | None = None,
    encoding: str = "utf-8",
    max_cols: int = 80,
) -> tuple[list, int] | None:
    """
    Attempt to decode a SQLite record starting at *start* inside *buf*.
    Returns (list_of_values, total_consumed_bytes) or None.
    """
    end = len(buf) if max_end is None else min(len(buf), max_end)
    if start < 0 or start + 2 > end:
        return None

    hdr_res = read_varint(buf, start, end)
    if not hdr_res:
        return None
    hdr_len, pos = hdr_res
    if hdr_len < 2 or hdr_len > 512 or start + hdr_len > end:
        return None
    hdr_end = start + hdr_len

    serial_types: list[int] = []
    payload_total = 0
    while pos < hdr_end:
        st_res = read_varint(buf, pos, hdr_end)
        if not st_res:
            return None
        st, pos = st_res
        slen = _serial_len(st)
        if slen is None:
            return None
        if slen > 65_536:
            return None
        serial_types.append(st)
        payload_total += slen
        if len(serial_types) > max_cols:
            return None

    if pos != hdr_end or not serial_types:
        return None
    if hdr_end + payload_total > end:
        return None

    values: list = []
    vpos = hdr_end
    text_errors = 0
    for st in serial_types:
        if st == 0:
            values.append(None)
        elif st == 8:
            values.append(0)
        elif st == 9:
            values.append(1)
        elif st in (1, 2, 3, 4, 5, 6):
            nbytes = _FIXED_SERIAL_LEN[st]
            values.append(int.from_bytes(buf[vpos:vpos + nbytes], "big", signed=True))
            vpos += nbytes
        elif st == 7:
            values.append(struct.unpack_from(">d", buf, vpos)[0])
            vpos += 8
        elif st >= 12 and st % 2 == 0:
            blen = (st - 12) // 2
            values.append(buf[vpos:vpos + blen])
            vpos += blen
        else:
            tlen = (st - 13) // 2
            raw_txt = buf[vpos:vpos + tlen]
            vpos += tlen
            try:
                decoded = raw_txt.decode(encoding, errors="strict")
            except UnicodeDecodeError:
                text_errors += 1
                if text_errors > 1 or encoding != "utf-8":
                    return None
                decoded = raw_txt.decode("utf-8", errors="replace")
            if not _is_clean_text(decoded):
                return None
            values.append(decoded)

    # Extra anti-false-positive gate: reject records that are only tiny ints/nulls/blobs
    has_text = any(isinstance(v, str) and _has_meaningful_text(v) for v in values)
    has_ts = any(isinstance(v, (int, float)) and not isinstance(v, bool) and parse_carved_timestamp(v) for v in values)
    if not (has_text or has_ts):
        return None

    return values, (vpos - start)


def format_hex_dump(data: bytes, base_offset: int = 0, max_bytes: int = 256) -> str:
    """Render classic forensic hex + ASCII dump."""
    chunk = data[:max_bytes]
    lines: list[str] = []
    for i in range(0, len(chunk), 16):
        seg = chunk[i:i + 16]
        hex_l = " ".join(f"{b:02X}" for b in seg[:8])
        hex_r = " ".join(f"{b:02X}" for b in seg[8:])
        asc = "".join(chr(b) if 32 <= b <= 126 else "." for b in seg)
        lines.append(f"{base_offset + i:08X}  {hex_l:<23}  {hex_r:<23}  |{asc}|")
    return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────────────
#  SCHEMA LOADING & B-TREE OWNERSHIP MAPPING
# ─────────────────────────────────────────────────────────────────────────────

def _load_schema_info(db_path: str) -> dict[int, dict]:
    """
    Read active table rootpages & column definitions read-only.
    Returns {rootpage: {"table": name, "cols": [col_names], "ts_idx": [...], "content_idx": [...], "ipk_idx": int|None}}.
    """
    schemas: dict[int, dict] = {}
    conn = None
    try:
        uri = Path(db_path).resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=3.0)
        cur = conn.cursor()
        rows = cur.execute(
            "SELECT name, rootpage FROM sqlite_master WHERE type='table' AND rootpage > 0"
        ).fetchall()
        for name, rootpage in rows:
            if not name or name.startswith("sqlite_"):
                continue
            try:
                cols_info = cur.execute(f'PRAGMA table_info("{name}")').fetchall()
            except sqlite3.DatabaseError:
                continue
            if not cols_info:
                continue
            cols = [c[1] for c in cols_info]
            ipk_idx = None
            for idx, c in enumerate(cols_info):
                ctype = (c[2] or "").strip().upper()
                if c[5] == 1 and ctype == "INTEGER":
                    ipk_idx = idx
                    break
            ts_idx = [i for i, cn in enumerate(cols) if is_timestamp_column(cn)]
            content_idx = [i for i, cn in enumerate(cols) if is_content_column(cn)]
            schemas[int(rootpage)] = {
                "table": name,
                "cols": cols,
                "ts_idx": ts_idx,
                "content_idx": content_idx,
                "ipk_idx": ipk_idx,
            }
    except Exception:
        pass
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return schemas


def _read_page(fh, pgno: int, page_size: int) -> bytes | None:
    if pgno < 1:
        return None
    off = (pgno - 1) * page_size
    try:
        fh.seek(off)
        data = fh.read(page_size)
        return data if len(data) == page_size else None
    except OSError:
        return None


def _map_leaf_owners(
    fh,
    schemas: dict[int, dict],
    page_size: int,
    usable_size: int,
    total_pages: int,
) -> dict[int, dict]:
    """Traverse each table's B-tree interior pages to map every 0x0D leaf pgno -> schema."""
    leaf_owners: dict[int, dict] = {}
    for root_pgno, schema in schemas.items():
        if root_pgno < 1 or root_pgno > total_pages:
            continue
        stack = [root_pgno]
        visited: set[int] = set()
        while stack and len(visited) < 20_000:
            pgno = stack.pop()
            if pgno in visited or pgno < 1 or pgno > total_pages:
                continue
            visited.add(pgno)
            page = _read_page(fh, pgno, page_size)
            if not page:
                continue
            hdr_off = 100 if pgno == 1 else 0
            if hdr_off + 8 > usable_size:
                continue
            ptype = page[hdr_off]
            if ptype == 0x0D:
                leaf_owners[pgno] = schema
            elif ptype == 0x05 and hdr_off + 12 <= usable_size:
                cell_count = struct.unpack_from(">H", page, hdr_off + 3)[0]
                right_child = struct.unpack_from(">I", page, hdr_off + 8)[0]
                if 1 <= right_child <= total_pages:
                    stack.append(right_child)
                arr_start = hdr_off + 12
                for i in range(min(cell_count, (usable_size - arr_start) // 2)):
                    ptr = struct.unpack_from(">H", page, arr_start + i * 2)[0]
                    if hdr_off + 12 <= ptr <= usable_size - 4:
                        left_child = struct.unpack_from(">I", page, ptr)[0]
                        if 1 <= left_child <= total_pages:
                            stack.append(left_child)
    return leaf_owners


# ─────────────────────────────────────────────────────────────────────────────
#  TIMESTAMP & CONTENT EXTRACTION FROM CARVED VALUES
# ─────────────────────────────────────────────────────────────────────────────

def _extract_fields_and_summary(
    values: list,
    schema: dict | None,
    rowid: int | None = None,
) -> tuple[dict, str, tuple[datetime, str, str] | None]:
    """
    Map decoded record values -> (fields_dict, readable_content, (dt, fmt, ts_col) | None).
    """
    fields: dict = {}
    if schema and len(values) == len(schema["cols"]):
        for idx, col in enumerate(schema["cols"]):
            val = values[idx]
            if idx == schema["ipk_idx"] and val is None and rowid is not None:
                val = rowid
            if isinstance(val, (bytes, bytearray)):
                fields[col] = f"<BLOB {len(val)}B>"
            else:
                fields[col] = val
    else:
        for idx, val in enumerate(values):
            if isinstance(val, (bytes, bytearray)):
                fields[f"col_{idx}"] = f"<BLOB {len(val)}B>"
            else:
                fields[f"col_{idx}"] = val

    # Pick best timestamp
    best_ts: tuple[datetime, str, str] | None = None
    if schema and len(values) == len(schema["cols"]):
        for idx in schema["ts_idx"]:
            val = values[idx]
            res = parse_timestamp_ex(val)
            if res and 2005 <= res[0].year <= 2035:
                best_ts = (res[0], res[1], schema["cols"][idx])
                break
    if best_ts is None:
        for idx, val in enumerate(values):
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                res = parse_carved_timestamp(val)
                if res:
                    cname = schema["cols"][idx] if (schema and len(values) == len(schema["cols"])) else f"col_{idx}"
                    best_ts = (res[0], res[1], cname)
                    break
            elif isinstance(val, str) and len(val) <= 40:
                res = parse_timestamp_ex(val)
                if res and res[1] == "iso_str" and 2005 <= res[0].year <= 2035:
                    cname = schema["cols"][idx] if (schema and len(values) == len(schema["cols"])) else f"col_{idx}"
                    best_ts = (res[0], res[1], cname)
                    break

    # Build readable content preview
    parts: list[str] = []
    if schema and len(values) == len(schema["cols"]) and schema["content_idx"]:
        for idx in schema["content_idx"]:
            v = values[idx]
            if isinstance(v, str) and v.strip():
                s = v.strip()
                parts.append(s[:220] + ("…" if len(s) > 220 else ""))
                if len(parts) >= 3:
                    break
    if not parts:
        for v in values:
            if isinstance(v, str) and _has_meaningful_text(v):
                s = v.strip()
                parts.append(s[:220] + ("…" if len(s) > 220 else ""))
                if len(parts) >= 3:
                    break
    return fields, "  |  ".join(parts), best_ts


def _scan_nearby_be_timestamp(
    region: bytes,
    anchor_pos: int,
    window: int = 48,
    db_time_range: tuple[datetime, datetime] | None = None,
) -> tuple[datetime, str] | None:
    """
    Search nearby big-endian 8B/6B epoch integers (unix_ms / webkit_us) around a carved text fragment.
    Strictly rejects future timestamps (> now+1d) and, when *db_time_range* is
    available from live rows, requires hits within [min-365d, max+30d] to avoid
    random-byte false positives like year 2031.
    """
    now_s = datetime.now(timezone.utc).timestamp() + 86_400
    lo_s = CARVE_MODERN_S_MIN
    hi_s = min(CARVE_MODERN_S_MAX, now_s)
    if db_time_range is not None:
        d_min, d_max = db_time_range
        lo_s = max(CARVE_MODERN_S_MIN, d_min.timestamp() - 365 * 86_400)
        hi_s = min(hi_s, d_max.timestamp() + 30 * 86_400)
    if hi_s <= lo_s:
        return None

    lo = max(0, anchor_pos - window)
    hi = min(len(region), anchor_pos + window)

    # Prefer 6B/8B unix_ms / webkit_us (much lower collision rate than 4B unix_s)
    for p in range(lo, hi - 7):
        v = int.from_bytes(region[p:p + 8], "big", signed=False)
        if lo_s * 1000 <= v <= hi_s * 1000:
            return datetime.fromtimestamp(v / 1000, tz=timezone.utc), "unix_ms"
        if (11_644_473_600 + lo_s) * 1_000_000 <= v <= (11_644_473_600 + hi_s) * 1_000_000:
            return datetime.fromtimestamp((v - 11_644_473_600_000_000) / 1_000_000, tz=timezone.utc), "webkit_us"
    for p in range(lo, hi - 5):
        v = int.from_bytes(region[p:p + 6], "big", signed=False)
        if lo_s * 1000 <= v <= hi_s * 1000:
            return datetime.fromtimestamp(v / 1000, tz=timezone.utc), "unix_ms"
    # Intentionally skip unaligned 4-byte unix_s sliding scans here: ASCII bytes
    # (0x61..0x7A) and ASCII+zero boundaries (e.g. b"d\x00\x00\x01") collide with
    # 2021-2026 epochs. Real 4B unix_s columns remain fully decoded by structured
    # record and clipped-freeblock carvers.
    return None


def _decode_clipped_freeblock_record(
    buf: bytes,
    start: int,
    max_end: int,
    schema: dict,
    encoding: str = "utf-8",
) -> tuple[list, int] | None:
    """
    SQLite's 4-byte freeblock header (next_fb, fb_size) overwrites the start of a
    deleted cell: payload_len, rowid, record_hdr_len, and sometimes col[0] (and
    rarely col[1]) serial type(s).

    Given a known table *schema*, probe *start* (fb_off + 4) + small byte offsets
    (0..3) assuming the first k serial types (k in 1, 2, 0) were overwritten, read
    the remaining N-k serial-type varints, verify payload lengths fit tightly
    inside *max_end*, and decode all remaining columns.
    """
    cols = schema["cols"]
    n_cols = len(cols)
    if n_cols < 2 or start >= max_end:
        return None

    for shift in (0, 1, 2, 3):
        base = start + shift
        if base + 2 >= max_end:
            continue
        for k in (1, 2, 0):
            n_rem = n_cols - k
            if n_rem < 2:
                continue
            pos = base
            serial_types: list[int] = []
            payload_total = 0
            ok = True
            for _ in range(n_rem):
                st_res = read_varint(buf, pos, max_end)
                if not st_res:
                    ok = False
                    break
                st, pos = st_res
                slen = _serial_len(st)
                if slen is None or slen > 65_536:
                    ok = False
                    break
                serial_types.append(st)
                payload_total += slen
            if not ok:
                continue
            if pos + payload_total > max_end:
                continue
            if (max_end - (pos + payload_total)) > 8:
                continue

            values: list = [None] * k
            vpos = pos
            dec_ok = True
            for st in serial_types:
                if st == 0:
                    values.append(None)
                elif st == 8:
                    values.append(0)
                elif st == 9:
                    values.append(1)
                elif st in (1, 2, 3, 4, 5, 6):
                    nb = _FIXED_SERIAL_LEN[st]
                    values.append(int.from_bytes(buf[vpos:vpos + nb], "big", signed=True))
                    vpos += nb
                elif st == 7:
                    values.append(struct.unpack_from(">d", buf, vpos)[0])
                    vpos += 8
                elif st >= 12 and st % 2 == 0:
                    bl = (st - 12) // 2
                    values.append(buf[vpos:vpos + bl])
                    vpos += bl
                else:
                    tl = (st - 13) // 2
                    raw_txt = buf[vpos:vpos + tl]
                    vpos += tl
                    try:
                        s_val = raw_txt.decode(encoding, errors="strict")
                    except UnicodeDecodeError:
                        dec_ok = False
                        break
                    if not _is_clean_text(s_val):
                        dec_ok = False
                        break
                    values.append(s_val)

            if not dec_ok:
                continue
            has_text = any(isinstance(v, str) and len(v.strip()) >= 3 and _has_meaningful_text(v) for v in values[k:])
            has_ts = any(
                idx >= k and idx < len(values) and parse_carved_timestamp(values[idx]) is not None
                for idx in schema.get("ts_idx", [])
            )
            if not has_ts:
                has_ts = any(isinstance(v, (int, float)) and not isinstance(v, bool) and parse_carved_timestamp(v) for v in values[k:])
            if has_text and has_ts:
                return values, (vpos - start)
    return None


# ─────────────────────────────────────────────────────────────────────────────
#  REGION SCANNERS
# ─────────────────────────────────────────────────────────────────────────────

def _extract_fragments(
    region: bytes,
    region_file_offset: int,
    encoding: str,
    max_frags: int = 20,
    db_time_range: tuple[datetime, datetime] | None = None,
) -> list[dict]:
    """Fallback printable UTF-8 / UTF-16LE fragment carver for damaged cells."""
    out: list[dict] = []
    seen_txt: set[str] = set()
    matches: list[tuple[int, str]] = []

    for m in _PRINTABLE_ASCII_RE.finditer(region):
        try:
            txt = m.group(0).decode("ascii").strip()
        except UnicodeDecodeError:
            continue
        if len(txt) >= 5 and _has_meaningful_text(txt):
            matches.append((m.start(), txt))

    if encoding != "utf-8" or len(matches) < 2:
        for m in _PRINTABLE_UTF16LE_RE.finditer(region):
            try:
                txt = m.group(0).decode("utf-16-le").strip()
            except UnicodeDecodeError:
                continue
            if len(txt) >= 5 and _has_meaningful_text(txt):
                matches.append((m.start(), txt))

    for local_off, txt in matches:
        key = txt.lower()
        if key in seen_txt:
            continue
        seen_txt.add(key)
        ts_hit = _scan_nearby_be_timestamp(region, local_off, db_time_range=db_time_range)
        out.append({
            "local_offset": local_off,
            "file_offset": region_file_offset + local_off,
            "text": txt[:260],
            "ts": ts_hit,
            "hex_bytes": region[max(0, local_off - 16):local_off + 192],
        })
        if len(out) >= max_frags:
            break
    return out


def _schema_match_score(values: list, schema: dict | None, all_schemas: list[dict]) -> tuple[dict | None, int]:
    """Return best matching schema for a carved record."""
    if schema and len(values) == len(schema["cols"]):
        return schema, 2
    if schema and abs(len(values) - len(schema["cols"])) <= 0:
        return schema, 2
    # Try matching across all tables in DB only if column count >= 3 and matches uniquely
    if len(values) >= 3:
        cands = [s for s in all_schemas if len(s["cols"]) == len(values)]
        if len(cands) == 1:
            return cands[0], 1
    return None, 0


def _is_zero_wiped(buf: bytes) -> bool:
    if not buf:
        return True
    non_zeros = len(buf) - buf.count(0)
    return non_zeros < 4


def _scan_region_for_records(
    page_buf: bytes,
    region_start: int,
    region_end: int,
    page_file_offset: int,
    pgno: int,
    method: str,
    encoding: str,
    owner_schema: dict | None,
    all_schemas: list[dict],
    seen_records: set[tuple],
    results_ts: list[dict],
    results_frag: list[dict],
    meta_ctx: dict,
    max_records_left: int,
    max_frags_left: int,
    allow_raw_fragments: bool = True,
    source_file: str | None = None,
    db_time_range: tuple[datetime, datetime] | None = None,
) -> tuple[int, int]:
    """
    Scan bytes [region_start : region_end] inside *page_buf* for intact SQLite records
    first, then fall back to raw printable fragments for uncovered chunks.
    Returns (records_added, frags_added).
    """
    region = page_buf[region_start:region_end]
    if len(region) < 4 or _is_zero_wiped(region):
        return 0, 0

    recs_added = 0
    frags_added = 0
    covered = bytearray(len(region))
    src_name = source_file or meta_ctx["db_file"]
    pos = 0
    rlen = len(region)

    while pos < rlen - 3 and recs_added < max_records_left:
        b = region[pos]
        # Quick reject: valid record header_len is typically 2..127 (or multibyte varint)
        if b < 2 or b == 0xFF:
            pos += 1
            continue

        decoded = decode_sqlite_record(region, pos, max_end=rlen, encoding=encoding)
        if not decoded:
            pos += 1
            continue

        values, consumed = decoded
        # Require at least 2 columns for generic byte-scanning to cut random hits
        if len(values) < 2:
            pos += 1
            continue

        matched_schema, match_quality = _schema_match_score(values, owner_schema, all_schemas)
        # If no owner schema and no unique schema match, require strong evidence (text >= 4 + ts, or >=3 cols with text)
        has_str = any(isinstance(v, str) and len(v.strip()) >= 4 and _has_meaningful_text(v) for v in values)
        fields, content_str, best_ts = _extract_fields_and_summary(values, matched_schema)
        if match_quality == 0:
            if not (has_str and (best_ts is not None or len(values) >= 3)):
                pos += 1
                continue

        dedup_key = (
            matched_schema["table"] if matched_schema else "_carved",
            content_str[:120],
            best_ts[0].isoformat() if best_ts else "",
        )
        if dedup_key not in seen_records:
            seen_records.add(dedup_key)
            file_off = page_file_offset + region_start + pos
            hex_slice = page_buf[max(0, region_start + pos - 16):min(len(page_buf), region_start + pos + 240)]
            table_name = matched_schema["table"] if matched_schema else (
                owner_schema["table"] if owner_schema else "<unmapped>"
            )
            item = {
                "app": meta_ctx["app"],
                "db_file": meta_ctx["db_file"],
                "db_path": meta_ctx["db_path"],
                "carve_source_file": src_name,
                "table": table_name,
                "column": best_ts[2] if best_ts else "(no timestamp)",
                "ts_format": best_ts[1] if best_ts else "none",
                "confidence": "Medium" if (best_ts and matched_schema) else "Low",
                "record_state": "Deleted",
                "wal_replayed": False,
                "recovery_method": method,
                "carve_page": pgno,
                "carve_offset": file_off,
                "carve_hex": format_hex_dump(hex_slice, max(0, file_off - 16)),
                "carved_fields": fields,
                "schema_matched": matched_schema is not None,
                "content": content_str,
                "raw_value": f"0x{file_off:X} (p.{pgno})",
                "bookmarked": False,
            }
            if best_ts:
                item["datetime"] = best_ts[0]
                results_ts.append(item)
            else:
                results_frag.append(item)
            recs_added += 1

        # Mark region covered so fragment scanner doesn't re-emit same text
        for ci in range(pos, min(rlen, pos + consumed)):
            covered[ci] = 1
        pos += max(1, consumed)

    # Raw fragment fallback ONLY on uncovered non-zero spans >= 8 bytes
    if allow_raw_fragments and frags_added < max_frags_left:
        i = 0
        while i < rlen and frags_added < max_frags_left:
            if covered[i]:
                i += 1
                continue
            j = i
            while j < rlen and not covered[j]:
                j += 1
            if j - i >= 8:
                sub = region[i:j]
                if not _is_zero_wiped(sub):
                    frags = _extract_fragments(
                        sub,
                        page_file_offset + region_start + i,
                        encoding=encoding,
                        max_frags=max_frags_left - frags_added,
                        db_time_range=db_time_range,
                    )
                    for fr in frags:
                        ts_info = fr["ts"]
                        dkey = ("_frag", fr["text"][:100], ts_info[0].isoformat() if ts_info else "")
                        if dkey in seen_records:
                            continue
                        seen_records.add(dkey)
                        table_name = owner_schema["table"] if owner_schema else "<freelist/unmapped>"
                        f_item = {
                            "app": meta_ctx["app"],
                            "db_file": meta_ctx["db_file"],
                            "db_path": meta_ctx["db_path"],
                            "carve_source_file": src_name,
                            "table": table_name,
                            "column": "(fragment)" if not ts_info else "(nearby epoch)",
                            "ts_format": ts_info[1] if ts_info else "none",
                            "confidence": "Low",
                            "record_state": "Deleted",
                            "wal_replayed": False,
                            "recovery_method": f"{method}_fragment",
                            "carve_page": pgno,
                            "carve_offset": fr["file_offset"],
                            "carve_hex": format_hex_dump(fr["hex_bytes"], max(0, fr["file_offset"] - 16)),
                            "carved_fields": {"fragment": fr["text"]},
                            "schema_matched": False,
                            "content": fr["text"],
                            "raw_value": f"0x{fr['file_offset']:X} (p.{pgno})",
                            "bookmarked": False,
                        }
                        if ts_info:
                            f_item["datetime"] = ts_info[0]
                            results_ts.append(f_item)
                        else:
                            results_frag.append(f_item)
                        frags_added += 1
            i = j

    return recs_added, frags_added


def _carve_leaf_page_cells(
    page: bytes,
    hdr_off: int,
    usable_size: int,
    page_file_offset: int,
    pgno: int,
    method: str,
    encoding: str,
    owner_schema: dict | None,
    all_schemas: list[dict],
    seen_records: set[tuple],
    results_ts: list[dict],
    results_frag: list[dict],
    meta_ctx: dict,
    max_records_left: int,
    source_file: str | None = None,
) -> int:
    """
    When a freelist leaf page or historical WAL frame still has an intact 0x0D header,
    walk its exact cell pointer array to cleanly recover whole rows!
    """
    if hdr_off + 8 > usable_size or page[hdr_off] != 0x0D:
        return 0
    cell_count = struct.unpack_from(">H", page, hdr_off + 3)[0]
    cell_start = struct.unpack_from(">H", page, hdr_off + 5)[0]
    if cell_start == 0:
        cell_start = 65536
    arr_start = hdr_off + 8
    arr_end = arr_start + cell_count * 2
    if cell_count == 0 or arr_end > cell_start or cell_start > usable_size:
        return 0

    added = 0
    src_name = source_file or meta_ctx["db_file"]
    for i in range(cell_count):
        if added >= max_records_left:
            break
        ptr = struct.unpack_from(">H", page, arr_start + i * 2)[0]
        if ptr < cell_start or ptr + 3 > usable_size:
            continue
        p1 = read_varint(page, ptr, usable_size)
        if not p1:
            continue
        payload_len, next_p = p1
        p2 = read_varint(page, next_p, usable_size)
        if not p2:
            continue
        rowid, rec_start = p2
        rec_end = min(usable_size, rec_start + payload_len)
        dec = decode_sqlite_record(page, rec_start, max_end=rec_end, encoding=encoding)
        if not dec:
            continue
        values, _ = dec
        matched_schema, mq = _schema_match_score(values, owner_schema, all_schemas)
        fields, content_str, best_ts = _extract_fields_and_summary(values, matched_schema, rowid=rowid)
        if not content_str and not best_ts:
            continue
        dkey = (
            matched_schema["table"] if matched_schema else "_freelist_cell",
            content_str[:120],
            best_ts[0].isoformat() if best_ts else "",
        )
        if dkey in seen_records:
            continue
        seen_records.add(dkey)
        file_off = page_file_offset + rec_start
        hex_slice = page[max(0, ptr - 8):min(len(page), ptr + 248)]
        item = {
            "app": meta_ctx["app"],
            "db_file": meta_ctx["db_file"],
            "db_path": meta_ctx["db_path"],
            "carve_source_file": src_name,
            "table": matched_schema["table"] if matched_schema else (
                owner_schema["table"] if owner_schema else "<freelist>"
            ),
            "column": best_ts[2] if best_ts else "(no timestamp)",
            "ts_format": best_ts[1] if best_ts else "none",
            "confidence": "High" if (best_ts and mq == 2) else ("Medium" if best_ts else "Low"),
            "record_state": "Deleted",
            "wal_replayed": False,
            "recovery_method": method,
            "carve_page": pgno,
            "carve_offset": file_off,
            "carve_hex": format_hex_dump(hex_slice, max(0, page_file_offset + ptr - 8)),
            "carved_fields": fields,
            "schema_matched": matched_schema is not None,
            "content": content_str,
            "raw_value": f"0x{file_off:X} (p.{pgno}, rowid={rowid})",
            "_rowid": rowid,
            "bookmarked": False,
        }
        if best_ts:
            item["datetime"] = best_ts[0]
            results_ts.append(item)
        else:
            results_frag.append(item)
        added += 1
    return added


# ─────────────────────────────────────────────────────────────────────────────
#  PUBLIC CARVER ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────

def carve_sqlite_db(
    db_path: str,
    app_name: str,
    max_db_mb: int = 128,
    max_records: int = 4_000,
    max_fragments: int = 1_500,
    allow_raw_fragments: bool = True,
    scan_wal_history: bool = True,
    live_dedup_keys: set[tuple] | None = None,
    db_time_range: tuple[datetime, datetime] | None = None,
) -> tuple[list[dict], list[dict], dict]:
    """
    Carve deleted records & text fragments from a SQLite DB and optional -wal file.
    Opens all source files strictly in read-only binary mode ('rb').

    Returns:
      (timestamped_carved_events, timestampless_fragments, carve_stats)
    """
    db_file = os.path.basename(db_path)
    stats = {
        "db_file": db_file,
        "db_path": db_path,
        "app": app_name,
        "skipped_reason": None,
        "page_size": 0,
        "total_pages": 0,
        "freelist_pages_scanned": 0,
        "zero_wiped_freelist_pages": 0,
        "leaf_pages_scanned": 0,
        "freeblocks_found": 0,
        "zero_wiped_freeblocks": 0,
        "unallocated_bytes_scanned": 0,
        "wal_frames_scanned": 0,
        "wal_stale_frames": 0,
        "carved_records_ts": 0,
        "carved_fragments_nots": 0,
        "likely_secure_delete": False,
        "encoding": "utf-8",
    }

    try:
        file_size = os.path.getsize(db_path)
    except OSError as ex:
        stats["skipped_reason"] = f"Stat failed: {ex}"
        return [], [], stats

    if file_size < 100:
        stats["skipped_reason"] = "File too small (<100 bytes)"
        return [], [], stats

    if max_db_mb > 0 and file_size > max_db_mb * 1024 * 1024:
        stats["skipped_reason"] = f"Skipped (> {max_db_mb} MB cap)"
        return [], [], stats

    results_ts: list[dict] = []
    results_frag: list[dict] = []
    seen_records: set[tuple] = set()
    meta_ctx = {"app": app_name, "db_file": db_file, "db_path": db_path}

    schemas = _load_schema_info(db_path)
    all_schemas = list(schemas.values())

    try:
        with open(db_path, "rb") as fh:
            hdr = fh.read(100)
            if len(hdr) < 100 or hdr[:16] != SQLITE_MAGIC_FULL:
                stats["skipped_reason"] = "Not a valid SQLite 3 header"
                return [], [], stats

            page_size = struct.unpack_from(">H", hdr, 16)[0]
            if page_size == 1:
                page_size = 65536
            if page_size < 512 or page_size > 65536 or (page_size & (page_size - 1)) != 0:
                stats["skipped_reason"] = f"Invalid page size: {page_size}"
                return [], [], stats

            reserved = hdr[20]
            usable_size = max(100, page_size - reserved)
            first_trunk = struct.unpack_from(">I", hdr, 32)[0]
            total_pages = file_size // page_size
            enc_code = struct.unpack_from(">I", hdr, 56)[0]
            encoding = _ENCODING_MAP.get(enc_code, "utf-8")

            stats["page_size"] = page_size
            stats["total_pages"] = total_pages
            stats["encoding"] = encoding

            leaf_owners = _map_leaf_owners(fh, schemas, page_size, usable_size, total_pages)
            freelist_leaf_pgnos: list[int] = []
            visited_trunks: set[int] = set()

            # 1. Walk freelist trunk & leaf pages
            trunk_pgno = first_trunk
            while trunk_pgno and trunk_pgno not in visited_trunks and trunk_pgno <= total_pages:
                visited_trunks.add(trunk_pgno)
                tpage = _read_page(fh, trunk_pgno, page_size)
                if not tpage:
                    break
                next_trunk, leaf_cnt = struct.unpack_from(">II", tpage, 0)
                max_leaves = (usable_size - 8) // 4
                if leaf_cnt > max_leaves:
                    break
                for i in range(leaf_cnt):
                    lpg = struct.unpack_from(">I", tpage, 8 + 4 * i)[0]
                    if 1 <= lpg <= total_pages:
                        freelist_leaf_pgnos.append(lpg)
                # Scan trailing unused bytes in trunk page itself if non-zero
                tail_start = 8 + 4 * leaf_cnt
                if tail_start + 16 < usable_size and len(results_ts) < max_records:
                    _scan_region_for_records(
                        tpage, tail_start, usable_size, (trunk_pgno - 1) * page_size,
                        trunk_pgno, "freelist_trunk", encoding, None, all_schemas,
                        seen_records, results_ts, results_frag, meta_ctx,
                        max_records - len(results_ts), max_fragments - len(results_frag),
                        allow_raw_fragments=allow_raw_fragments, db_time_range=db_time_range,
                    )
                trunk_pgno = next_trunk

            freelist_set = set(freelist_leaf_pgnos)
            for lpg in freelist_leaf_pgnos:
                if len(results_ts) >= max_records and len(results_frag) >= max_fragments:
                    break
                lpage = _read_page(fh, lpg, page_size)
                if not lpage:
                    continue
                stats["freelist_pages_scanned"] += 1
                if _is_zero_wiped(lpage[:usable_size]):
                    stats["zero_wiped_freelist_pages"] += 1
                    continue
                p_off = (lpg - 1) * page_size
                recovered_cells = 0
                if lpage[0] == 0x0D:
                    recovered_cells = _carve_leaf_page_cells(
                        lpage, 0, usable_size, p_off, lpg, "freelist_leaf_cell",
                        encoding, None, all_schemas, seen_records,
                        results_ts, results_frag, meta_ctx,
                        max_records - len(results_ts),
                    )
                    # Also inspect freeblocks & unallocated space inside the freed 0x0D page
                    cell_cnt = struct.unpack_from(">H", lpage, 3)[0]
                    cell_start = struct.unpack_from(">H", lpage, 5)[0] or 65536
                    arr_end = 8 + cell_cnt * 2
                    if arr_end < cell_start <= usable_size:
                        _scan_region_for_records(
                            lpage, arr_end, cell_start, p_off, lpg, "freelist_unallocated",
                            encoding, None, all_schemas, seen_records,
                            results_ts, results_frag, meta_ctx,
                            max_records - len(results_ts), max_fragments - len(results_frag),
                            allow_raw_fragments=allow_raw_fragments, db_time_range=db_time_range,
                        )
                if recovered_cells == 0:
                    _scan_region_for_records(
                        lpage, 0, usable_size, p_off, lpg, "freelist_record",
                        encoding, None, all_schemas, seen_records,
                        results_ts, results_frag, meta_ctx,
                        max_records - len(results_ts), max_fragments - len(results_frag),
                        allow_raw_fragments=allow_raw_fragments, db_time_range=db_time_range,
                    )

            # 2. Walk live 0x0D table leaf pages for freeblocks & unallocated gaps
            for pgno in range(1, total_pages + 1):
                if pgno in freelist_set or pgno in visited_trunks:
                    continue
                if len(results_ts) >= max_records and len(results_frag) >= max_fragments:
                    break
                page = _read_page(fh, pgno, page_size)
                if not page:
                    continue
                hdr_off = 100 if pgno == 1 else 0
                if hdr_off + 8 > usable_size or page[hdr_off] != 0x0D:
                    continue

                stats["leaf_pages_scanned"] += 1
                owner = leaf_owners.get(pgno)
                p_off = (pgno - 1) * page_size

                first_fb = struct.unpack_from(">H", page, hdr_off + 1)[0]
                cell_cnt = struct.unpack_from(">H", page, hdr_off + 3)[0]
                cell_start = struct.unpack_from(">H", page, hdr_off + 5)[0]
                if cell_start == 0:
                    cell_start = 65536
                arr_end = hdr_off + 8 + cell_count_safe(cell_cnt, usable_size, hdr_off) * 2
                if arr_end > usable_size or cell_start > usable_size or arr_end > cell_start:
                    continue

                # 2A. Unallocated gap between cell pointer array and cell content area
                # Note: Most leaf pages hold large virgin zero padding followed by a small
                # deleted cell near cell_start — never skip the gap based on overall zero %!
                unalloc_len = cell_start - arr_end
                if unalloc_len >= 8:
                    gap = page[arr_end:cell_start]
                    if any(gap):
                        # Trim leading virgin zero padding so small remnants aren't misclassified as zero-wiped
                        lead_nz = len(gap) - len(gap.lstrip(b"\x00"))
                        trail_nz = len(gap.rstrip(b"\x00"))
                        if trail_nz - lead_nz >= 6:
                            scan_s = arr_end + max(0, lead_nz - 2)
                            scan_e = arr_end + min(unalloc_len, trail_nz + 2)
                            stats["unallocated_bytes_scanned"] += (scan_e - scan_s)
                            _scan_region_for_records(
                                page, scan_s, scan_e, p_off, pgno, "btree_unallocated",
                                encoding, owner, all_schemas, seen_records,
                                results_ts, results_frag, meta_ctx,
                                max_records - len(results_ts), max_fragments - len(results_frag),
                                allow_raw_fragments=allow_raw_fragments, db_time_range=db_time_range,
                            )

                # 2B. Freeblock linked list
                fb_off = first_fb
                seen_fb: set[int] = set()
                while fb_off and fb_off not in seen_fb and cell_start <= fb_off <= usable_size - 4:
                    seen_fb.add(fb_off)
                    next_fb, fb_size = struct.unpack_from(">HH", page, fb_off)
                    if fb_size < 4 or fb_off + fb_size > usable_size:
                        break
                    stats["freeblocks_found"] += 1
                    fb_data = page[fb_off + 4:fb_off + fb_size]
                    if _is_zero_wiped(fb_data):
                        stats["zero_wiped_freeblocks"] += 1
                    elif len(fb_data) >= 6:
                        fb_recs_before = len(results_ts) + len(results_frag)
                        clipped_hit = False
                        cand_schemas = [owner] if owner is not None else all_schemas
                        for cs in cand_schemas:
                            if cs is None or len(results_ts) >= max_records:
                                continue
                            dec_clip = _decode_clipped_freeblock_record(
                                page, fb_off + 4, fb_off + fb_size, cs, encoding=encoding
                            )
                            if dec_clip is not None:
                                vals, _cons = dec_clip
                                fields, content_str, best_ts = _extract_fields_and_summary(vals, cs)
                                if content_str or best_ts:
                                    dkey = (cs["table"], content_str[:120], best_ts[0].isoformat() if best_ts else "")
                                    if dkey not in seen_records:
                                        seen_records.add(dkey)
                                        file_off = p_off + fb_off + 4
                                        hex_slice = page[max(0, fb_off - 8):min(len(page), fb_off + fb_size + 16)]
                                        item = {
                                            "app": meta_ctx["app"],
                                            "db_file": meta_ctx["db_file"],
                                            "db_path": meta_ctx["db_path"],
                                            "carve_source_file": meta_ctx["db_file"],
                                            "table": cs["table"],
                                            "column": best_ts[2] if best_ts else "(no timestamp)",
                                            "ts_format": best_ts[1] if best_ts else "none",
                                            "confidence": "Medium" if best_ts else "Low",
                                            "record_state": "Deleted",
                                            "wal_replayed": False,
                                            "recovery_method": "btree_freeblock_clipped",
                                            "carve_page": pgno,
                                            "carve_offset": file_off,
                                            "carve_hex": format_hex_dump(hex_slice, max(0, p_off + fb_off - 8)),
                                            "carved_fields": fields,
                                            "schema_matched": True,
                                            "content": content_str,
                                            "raw_value": f"0x{file_off:X} (p.{pgno}, fb={fb_size}B)",
                                            "bookmarked": False,
                                        }
                                        if best_ts:
                                            item["datetime"] = best_ts[0]
                                            results_ts.append(item)
                                        else:
                                            results_frag.append(item)
                                    clipped_hit = True
                                    break
                        if not clipped_hit and (len(results_ts) + len(results_frag)) == fb_recs_before:
                            _scan_region_for_records(
                                page, fb_off + 4, fb_off + fb_size, p_off, pgno, "btree_freeblock",
                                encoding, owner, all_schemas, seen_records,
                                results_ts, results_frag, meta_ctx,
                                max_records - len(results_ts), max_fragments - len(results_frag),
                                allow_raw_fragments=allow_raw_fragments,
                                db_time_range=db_time_range,
                            )
                    fb_off = next_fb

            # 3. Inspect historical / superseded SQLite WAL frames
            wal_path = db_path + "-wal"
            if scan_wal_history and os.path.isfile(wal_path) and os.path.getsize(wal_path) > 32:
                _carve_wal_history(
                    wal_path, page_size, usable_size, encoding, leaf_owners, all_schemas,
                    seen_records, results_ts, results_frag, meta_ctx, stats,
                    max_records, max_fragments, allow_raw_fragments,
                )

    except Exception as ex:
        stats["skipped_reason"] = f"{type(ex).__name__}: {ex}"

    # Remove carved records that duplicate currently live rows
    if live_dedup_keys:
        results_ts = [
            ev for ev in results_ts
            if (ev["db_path"], ev["table"], ev["datetime"].isoformat()[:19], (ev["content"] or "")[:80])
            not in live_dedup_keys
        ]

    # Zero-wipe / secure_delete heuristic
    fl_total = stats["freelist_pages_scanned"]
    fb_total = stats["freeblocks_found"]
    if (fl_total >= 1 and stats["zero_wiped_freelist_pages"] / fl_total >= 0.90) or (
        fb_total >= 3 and stats["zero_wiped_freeblocks"] / fb_total >= 0.90
    ):
        stats["likely_secure_delete"] = True

    stats["carved_records_ts"] = len(results_ts)
    stats["carved_fragments_nots"] = len(results_frag)
    return results_ts, results_frag, stats


def cell_count_safe(cell_cnt: int, usable_size: int, hdr_off: int) -> int:
    max_cells = max(0, (usable_size - hdr_off - 8) // 2)
    return min(cell_cnt, max_cells)


def _carve_wal_history(
    wal_path: str,
    db_page_size: int,
    usable_size: int,
    encoding: str,
    leaf_owners: dict[int, dict],
    all_schemas: list[dict],
    seen_records: set[tuple],
    results_ts: list[dict],
    results_frag: list[dict],
    meta_ctx: dict,
    stats: dict,
    max_records: int,
    max_fragments: int,
    allow_raw_fragments: bool,
) -> None:
    wal_name = os.path.basename(wal_path)
    try:
        wsz = os.path.getsize(wal_path)
        if wsz > 64 * 1024 * 1024:
            return
        with open(wal_path, "rb") as wf:
            whdr = wf.read(32)
            if len(whdr) < 32:
                return
            magic = struct.unpack_from(">I", whdr, 0)[0]
            if magic not in _WAL_MAGICS:
                return
            wal_pgsz = struct.unpack_from(">I", whdr, 8)[0]
            if wal_pgsz != db_page_size:
                return
            hdr_salt1, hdr_salt2 = struct.unpack_from(">II", whdr, 16)

            stride = 24 + wal_pgsz
            n_frames = (wsz - 32) // stride
            if n_frames <= 0:
                return

            # First pass: index last valid current-salt frame per pgno
            frame_meta: list[tuple[int, int, bool]] = []  # (frame_idx, pgno, is_current_salt)
            latest_for_pgno: dict[int, int] = {}
            for fi in range(n_frames):
                wf.seek(32 + fi * stride)
                fhdr = wf.read(24)
                if len(fhdr) < 24:
                    break
                pgno, _commit, s1, s2 = struct.unpack_from(">IIII", fhdr, 0)
                is_cur = (s1 == hdr_salt1 and s2 == hdr_salt2)
                frame_meta.append((fi, pgno, is_cur))
                if is_cur:
                    latest_for_pgno[pgno] = fi

            # Second pass: inspect superseded frames & stale-salt frames for old/deleted rows
            for fi, pgno, is_cur in frame_meta:
                if len(results_ts) >= max_records and len(results_frag) >= max_fragments:
                    break
                is_superseded = is_cur and latest_for_pgno.get(pgno) != fi
                is_stale = not is_cur
                if not (is_superseded or is_stale):
                    continue

                stats["wal_frames_scanned"] += 1
                if is_stale:
                    stats["wal_stale_frames"] += 1

                frame_data_off = 32 + fi * stride + 24
                wf.seek(frame_data_off)
                page = wf.read(wal_pgsz)
                if len(page) != wal_pgsz:
                    continue
                hdr_off = 100 if pgno == 1 else 0
                if hdr_off + 8 > usable_size or page[hdr_off] != 0x0D:
                    continue
                method = "wal_historical_frame" if is_superseded else "wal_stale_frame"
                owner = leaf_owners.get(pgno)
                _carve_leaf_page_cells(
                    page, hdr_off, usable_size, frame_data_off, pgno, method,
                    encoding, owner, all_schemas, seen_records,
                    results_ts, results_frag, meta_ctx,
                    max_records - len(results_ts), source_file=wal_name,
                )
    except Exception:
        return
