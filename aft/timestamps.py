"""Timestamp decoding, epoch classification, confidence grading, and column probing."""

from __future__ import annotations

import json
import re
import sqlite3
from collections import defaultdict
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

from .constants import (
    APPLE_MS_MAX, APPLE_MS_MIN, APPLE_OFFSET_S, APPLE_S_MAX, APPLE_S_MIN,
    CONTENT_COLUMNS, DIVIDED_EPOCH_FORMATS, FILETIME_MAX, FILETIME_MIN,
    FILETIME_OFFSET, JDN_MAX, JDN_MIN, JDN_UNIX_EPOCH, NON_TS_COLUMNS,
    TS_COLUMNS, UNIX_DAY_MAX, UNIX_DAY_MIN_STRICT, UNIX_HR_MAX,
    UNIX_HR_MIN_STRICT, UNIX_MIN_MAX, UNIX_MIN_MIN_STRICT, UNIX_MS_MAX,
    UNIX_MS_MIN, UNIX_NS_MAX, UNIX_NS_MIN, UNIX_S_MAX, UNIX_S_MIN,
    UNIX_US_MAX, UNIX_US_MIN, WEBKIT_MAX, WEBKIT_MIN, WEBKIT_OFFSET_US,
    YEAR_MAX, YEAR_MIN,
)

_ISO_FMTS = [
    "%Y-%m-%d %H:%M:%S",    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%dT%H:%M:%SZ",   "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S.%fZ",
    "%Y/%m/%d %H:%M:%S",    "%Y/%m/%d %H:%M",
    "%d/%m/%Y %H:%M:%S",    "%d-%m-%Y %H:%M:%S",
    "%m/%d/%Y %H:%M:%S",    "%Y-%m-%d",
    "%d %b %Y %H:%M:%S",
    "%a, %d %b %Y %H:%M:%S %z",
    "%a %b %d %H:%M:%S %Z %Y",
]
_TZ_STRIP = re.compile(r'\s*[+-]\d{2}:?\d{2}$')

_EPOCH_RANGES: list[tuple[str, int, int]] = [
    ("unix_ns",   UNIX_NS_MIN,         UNIX_NS_MAX),
    ("filetime",  FILETIME_MIN,        FILETIME_MAX),
    ("webkit_us", WEBKIT_MIN,          WEBKIT_MAX),
    ("unix_us",   UNIX_US_MIN,         UNIX_US_MAX),
    ("apple_ms",  APPLE_MS_MIN,        APPLE_MS_MAX),
    ("unix_ms",   UNIX_MS_MIN,         UNIX_MS_MAX),
    ("apple_s",   APPLE_S_MIN,         APPLE_S_MAX),
    ("unix_s",    UNIX_S_MIN,          UNIX_S_MAX),
    ("unix_min",  UNIX_MIN_MIN_STRICT, UNIX_MIN_MAX),
    ("unix_hr",   UNIX_HR_MIN_STRICT,  UNIX_HR_MAX),
    ("unix_day",  UNIX_DAY_MIN_STRICT, UNIX_DAY_MAX),
]

# Tight modern-epoch ranges used when carving ambiguous raw integers (2010–2032)
CARVE_MODERN_S_MIN = 1_262_304_000   # 2010-01-01
CARVE_MODERN_S_MAX = 1_956_528_000   # 2032-01-01


def _ok(dt: datetime) -> datetime | None:
    return dt if YEAR_MIN <= dt.year <= YEAR_MAX else None


def _unix(v: float) -> datetime | None:
    try:
        return _ok(datetime.fromtimestamp(v, tz=timezone.utc))
    except (OSError, OverflowError, ValueError):
        return None


def epoch_format_of(v: float | int) -> str | None:
    for name, lo, hi in _EPOCH_RANGES:
        if lo <= v <= hi:
            return name
    return None


def parse_timestamp_ex(value) -> tuple[datetime, str] | None:
    """Parse Android SQLite timestamp encodings -> (utc_datetime, format_name) | None."""
    if value is None or isinstance(value, (bool, bytes, bytearray, memoryview)):
        return None

    if isinstance(value, str):
        s = value.strip()
        if not s or len(s) > 64:
            return None
        s_no_tz = _TZ_STRIP.sub("", s).strip()
        for fmt in _ISO_FMTS:
            for cand in (s, s_no_tz):
                try:
                    dt = datetime.strptime(cand, fmt)
                    if YEAR_MIN <= dt.year <= YEAR_MAX:
                        utc_dt = (
                            dt.replace(tzinfo=timezone.utc)
                            if dt.tzinfo is None
                            else dt.astimezone(timezone.utc)
                        )
                        return utc_dt, "iso_str"
                except ValueError:
                    continue
        try:
            value = float(s) if ("." in s or "e" in s.lower()) else int(s)
        except (ValueError, TypeError):
            return None

    if isinstance(value, float):
        if JDN_MIN <= value <= JDN_MAX:
            dt = _unix((value - JDN_UNIX_EPOCH) * 86_400)
            if dt:
                return dt, "julian_day"
        if UNIX_S_MIN <= value <= UNIX_S_MAX:
            dt = _unix(value)
            if dt:
                return dt, "unix_s"
        if value >= UNIX_MS_MIN:
            return parse_timestamp_ex(int(value))
        return None

    try:
        v = int(value)
    except (TypeError, ValueError):
        return None

    if v < UNIX_DAY_MIN_STRICT:
        return None

    if UNIX_DAY_MIN_STRICT <= v <= UNIX_DAY_MAX:
        dt = _unix(v * 86_400)
        if dt:
            return dt, "unix_day"
    if UNIX_HR_MIN_STRICT <= v <= UNIX_HR_MAX:
        dt = _unix(v * 3_600)
        if dt:
            return dt, "unix_hr"
    if UNIX_MIN_MIN_STRICT <= v <= UNIX_MIN_MAX:
        dt = _unix(v * 60)
        if dt:
            return dt, "unix_min"

    if v < UNIX_S_MIN:
        return None

    if UNIX_NS_MIN <= v <= UNIX_NS_MAX:
        dt = _unix(v / 1_000_000_000)
        if dt:
            return dt, "unix_ns"
    if FILETIME_MIN <= v <= FILETIME_MAX:
        dt = _unix((v - FILETIME_OFFSET) / 10_000_000)
        if dt:
            return dt, "filetime"
    if WEBKIT_MIN <= v <= WEBKIT_MAX:
        dt = _unix((v - WEBKIT_OFFSET_US) / 1_000_000)
        if dt:
            return dt, "webkit_us"
    if UNIX_US_MIN <= v <= UNIX_US_MAX:
        dt = _unix(v / 1_000_000)
        if dt:
            return dt, "unix_us"
    # On Android, Unix ms/s MUST take priority over Apple CoreData ms/s
    # to avoid colliding sentinel dates (e.g. 2000-01-01 unix_ms -> 2031 apple_ms).
    if UNIX_MS_MIN <= v <= UNIX_MS_MAX:
        dt = _unix(v / 1_000)
        if dt:
            return dt, "unix_ms"
    if APPLE_MS_MIN <= v <= APPLE_MS_MAX:
        dt = _unix(v / 1_000 + APPLE_OFFSET_S)
        if dt:
            return dt, "apple_ms"
    if UNIX_S_MIN <= v <= UNIX_S_MAX:
        dt = _unix(v)
        if dt:
            return dt, "unix_s"
    if APPLE_S_MIN <= v <= APPLE_S_MAX:
        dt = _unix(v + APPLE_OFFSET_S)
        if dt:
            return dt, "apple_s"

    return None


def parse_timestamp(value) -> datetime | None:
    res = parse_timestamp_ex(value)
    return res[0] if res else None


def parse_carved_timestamp(value) -> tuple[datetime, str] | None:
    """Stricter timestamp parser for unmapped carved records (suppresses small counters)."""
    res = parse_timestamp_ex(value)
    if not res:
        return None
    dt, fmt = res
    if fmt in DIVIDED_EPOCH_FORMATS:
        return None
    if fmt in ("unix_s", "apple_s") and not (CARVE_MODERN_S_MIN <= dt.timestamp() <= CARVE_MODERN_S_MAX):
        return None
    if dt.year < 2010 or dt.year > 2032:
        return None
    return dt, fmt


def compute_confidence(fmt_name: str, is_name_match: bool) -> str:
    is_divided = fmt_name in DIVIDED_EPOCH_FORMATS
    if is_name_match:
        return "Medium" if is_divided else "High"
    return "Low" if is_divided else "Medium"


def is_timestamp_column(name: str) -> bool:
    if NON_TS_COLUMNS.search(name):
        return False
    return bool(TS_COLUMNS.search(name))


def is_content_column(name: str) -> bool:
    return bool(CONTENT_COLUMNS.search(name))


def is_numeric_type(col_type: str) -> bool:
    t = (col_type or "").upper().strip()
    if not t:
        return True
    return any(
        k in t
        for k in ("INT", "REAL", "NUMERIC", "FLOAT", "DOUBLE", "DECIMAL", "NUMBER", "LONG", "BIG")
    )


def probe_timestamps_fast(cur: sqlite3.Cursor, table: str, col: str) -> bool:
    """MIN/MAX screen + 120-row distribution check (>=80% same epoch family)."""
    try:
        cur.execute(
            f'SELECT MIN("{col}"), MAX("{col}") FROM "{table}" WHERE "{col}" IS NOT NULL'
        )
        row = cur.fetchone()
        if not row or row[0] is None or row[1] is None:
            return False
        min_val, max_val = row[0], row[1]
        if isinstance(min_val, (bytes, bytearray, memoryview)) or isinstance(
            max_val, (bytes, bytearray, memoryview)
        ):
            return False
        try:
            min_num = float(min_val) if "." in str(min_val) else int(min_val)
            max_num = float(max_val) if "." in str(max_val) else int(max_val)
        except (ValueError, TypeError):
            return False
        if max_num < UNIX_DAY_MIN_STRICT:
            return False

        candidate_fmts = [
            name for name, lo, hi in _EPOCH_RANGES if lo <= min_num <= hi and lo <= max_num <= hi
        ]
        if not candidate_fmts:
            return False

        cur.execute(f'SELECT "{col}" FROM "{table}" WHERE "{col}" IS NOT NULL LIMIT 120')
        raw_samples = [r[0] for r in cur.fetchall()]
        if not raw_samples:
            return False

        num_samples: list[float] = []
        fmt_counts: dict[str, int] = defaultdict(int)
        for v in raw_samples:
            if isinstance(v, (bool, bytes, bytearray, memoryview)):
                continue
            try:
                nv = float(v) if "." in str(v) else int(v)
            except (ValueError, TypeError):
                continue
            num_samples.append(nv)
            f = epoch_format_of(nv)
            if f:
                fmt_counts[f] += 1

        if not num_samples or not fmt_counts:
            return False
        top_fmt, top_cnt = max(fmt_counts.items(), key=lambda kv: kv[1])
        if top_cnt / len(num_samples) < 0.80:
            return False

        if top_fmt in DIVIDED_EPOCH_FORMATS:
            if any(abs(x - round(x)) > 1e-6 for x in num_samples):
                return False
            uniq = sorted(set(int(round(x)) for x in num_samples))
            if len(num_samples) >= 10 and len(uniq) == 1:
                return False
            if len(uniq) >= 5 and all(uniq[i + 1] - uniq[i] == 1 for i in range(len(uniq) - 1)):
                return False
        return True
    except Exception:
        return False


def summarize_json_snippet(text: str, max_len: int = 240) -> str | None:
    s = text.strip()
    if not s or len(s) < 4 or s[0] not in "{[" or len(s) > 32768:
        return None
    try:
        obj = json.loads(s)
    except (ValueError, TypeError):
        return None
    pairs: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (str, int, float, bool)) and str(v).strip():
                vs = str(v).strip()
                if len(vs) > 80:
                    vs = vs[:77] + "…"
                pairs.append(f"{k}={vs}")
            if len(pairs) >= 4:
                break
    elif isinstance(obj, list):
        for item in obj[:4]:
            if isinstance(item, (str, int, float, bool)) and str(item).strip():
                vs = str(item).strip()
                if len(vs) > 60:
                    vs = vs[:57] + "…"
                pairs.append(vs)
    if not pairs:
        return None
    out = ", ".join(pairs)
    return out[:max_len] + ("…" if len(out) > max_len else "")


def annotate_search_url(s: str) -> str:
    """Append concise search query hint if string is a URL with q=/query=/p=."""
    if not s.startswith(("http://", "https://")) or "?" not in s:
        return s
    try:
        qs = parse_qs(urlparse(s).query)
        for key in ("q", "query", "search", "search_query", "p", "keyword"):
            vals = qs.get(key)
            if vals and vals[0].strip():
                return f"{s}  [query: {vals[0][:80]}]"
    except Exception:
        pass
    return s


def extract_content_fast(row, ordered_content_indices: list[int]) -> str:
    if not ordered_content_indices:
        return ""
    parts: list[str] = []
    for idx in ordered_content_indices:
        try:
            v = row[idx]
            if v is None or isinstance(v, (bytes, bytearray, memoryview)):
                continue
            s = str(v).strip()
            if not s or s.lower() in ("null", "none", "0", ""):
                continue
            try:
                float(s)
                continue
            except ValueError:
                pass
            if s[0] in "{[":
                js = summarize_json_snippet(s)
                if js:
                    s = js
            elif s.startswith(("http://", "https://")):
                s = annotate_search_url(s)
            if len(s) > 300:
                s = s[:297] + "…"
            parts.append(s)
            if len(parts) >= 4:
                break
        except Exception:
            continue
    return "  |  ".join(parts)


def parse_date_in_tz(s: str, tz: timezone, is_end: bool = False) -> datetime | None:
    s = (s or "").strip()
    if not s:
        return None
    for fmt, has_time in (
        ("%Y-%m-%d %H:%M:%S", True),
        ("%Y-%m-%d %H:%M", True),
        ("%Y-%m-%dT%H:%M:%S", True),
        ("%Y-%m-%d", False),
    ):
        try:
            dt = datetime.strptime(s, fmt)
            if not has_time and is_end:
                dt = dt.replace(hour=23, minute=59, second=59, microsecond=999999)
            return dt.replace(tzinfo=tz).astimezone(timezone.utc)
        except ValueError:
            continue
    return None


def is_ambiguous_epoch(value, fmt_name: str) -> bool:
    """
    Return True if a numeric timestamp value falls inside overlapping epoch windows
    (e.g., Unix seconds vs. Apple CoreData seconds, or Unix ms vs. Apple ms).
    """
    if fmt_name not in ("unix_s", "apple_s", "unix_ms", "apple_ms"):
        return False
    if value is None or isinstance(value, (bool, bytes, bytearray, memoryview)):
        return False
    try:
        v = int(float(value)) if isinstance(value, str) else int(value)
    except (TypeError, ValueError):
        return False
    if fmt_name in ("unix_s", "apple_s"):
        return (UNIX_S_MIN <= v <= UNIX_S_MAX) and (APPLE_S_MIN <= v <= APPLE_S_MAX)
    return (UNIX_MS_MIN <= v <= UNIX_MS_MAX) and (APPLE_MS_MIN <= v <= APPLE_MS_MAX)
