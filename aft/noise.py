"""Non-destructive 14-type Android forensic noise classifier & custom rule engine."""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from .constants import EXPIRY_COL_RE

# ─────────────────────────────────────────────────────────────────────────────
#  NOISE CATEGORY METADATA (14 distinct forensic noise types)
# ─────────────────────────────────────────────────────────────────────────────

NOISE_CATEGORIES: list[dict[str, str]] = [
    {
        "id": "system_telemetry",
        "label": "Telemetry & Analytics",
        "short": "tel",
        "desc": "Crashlytics, Firebase, Clearcut, metrics, perf counters, ad/measurement SDK logs.",
    },
    {
        "id": "cache_temp",
        "label": "Cache & Temp Data",
        "short": "cch",
        "desc": "Thumbnails, disk caches, Glide/Picasso/ExoPlayer/OkHttp/WebView caches & queues.",
    },
    {
        "id": "sync_metadata",
        "label": "Sync / Schema Metadata",
        "short": "meta",
        "desc": "android_metadata, room_master, WorkManager specs, flags, migrations, tokens & prefs.",
    },
    {
        "id": "background_os",
        "label": "Background OS / GMS Churn",
        "short": "os",
        "desc": "Routine Play Services, SystemUI, JobScheduler, battery/radio/wifi/sensor polling.",
    },
    {
        "id": "near_duplicate",
        "label": "Duplicates & Bursts",
        "short": "dup",
        "desc": "Mirrored same-row timestamps or identical content bursts within configured window.",
    },
    {
        "id": "default_epoch",
        "label": "Sentinel / Default Epochs",
        "short": "def",
        "desc": "Zero/floor placeholder dates (e.g. 1990/2000/2001/2009-01-01 00:00:00 UTC).",
    },
    {
        "id": "future_expiry",
        "label": "Future / Expiry / TTL Dates",
        "short": "exp",
        "desc": "Timestamps > now+1d or expiry/TTL/next-run scheduling columns polluting timelines.",
    },
    {
        "id": "metadata_columns",
        "label": "Metadata / Companion Cols",
        "short": "col",
        "desc": "Non-actionable companion columns (votes_last_seen, synced_at, last_checked, token_expiry).",
    },
    {
        "id": "exact_hour_bucket",
        "label": "Rounded Hour/Day Buckets",
        "short": "bkt",
        "desc": "Exact *:00:00.000 bucket ticks from summary, historic_buckets, aggregate, or empty rows.",
    },
    {
        "id": "auto_hash_blobs",
        "label": "Hash / UUID / Token Blobs",
        "short": "tok",
        "desc": "Content consisting exclusively of hex hashes, UUIDs, base64 tokens or punctuation.",
    },
    {
        "id": "low_confidence",
        "label": "Low-Confidence Heuristics",
        "short": "low",
        "desc": "Unverified heuristic columns with divided epochs (unix_day / unix_hr / unix_min).",
    },
    {
        "id": "empty_content",
        "label": "Empty Content Rows",
        "short": "emp",
        "desc": "Events with no extracted human-readable message, URL, query, name or title text.",
    },
    {
        "id": "pre_setup",
        "label": "Pre-Setup / Inherited Dates",
        "short": "pre",
        "desc": "Events earlier than estimated device setup date (cloud backups, ROM build times).",
    },
    {
        "id": "custom_noise",
        "label": "Custom Noise Rules",
        "short": "usr",
        "desc": "Matches user-defined path/table substrings or content regexes.",
    },
]

NOISE_META_BY_ID: dict[str, dict[str, str]] = {c["id"]: c for c in NOISE_CATEGORIES}
ALL_NOISE_IDS: list[str] = [c["id"] for c in NOISE_CATEGORIES]

NOISE_PRESETS: dict[str, frozenset[str]] = {
    "All (Raw)": frozenset(),
    "Light": frozenset({
        "cache_temp",
        "sync_metadata",
        "default_epoch",
        "near_duplicate",
    }),
    "Triage": frozenset({
        "system_telemetry",
        "cache_temp",
        "sync_metadata",
        "default_epoch",
        "future_expiry",
        "metadata_columns",
        "exact_hour_bucket",
        "near_duplicate",
        "auto_hash_blobs",
    }),
    "Strict": frozenset({
        "system_telemetry",
        "cache_temp",
        "sync_metadata",
        "background_os",
        "default_epoch",
        "future_expiry",
        "metadata_columns",
        "exact_hour_bucket",
        "near_duplicate",
        "auto_hash_blobs",
        "low_confidence",
        "empty_content",
        "pre_setup",
        "custom_noise",
    }),
}

CLI_PRESET_MAP = {
    "all": "All (Raw)",
    "light": "Light",
    "triage": "Triage",
    "strict": "Strict",
}

# ─────────────────────────────────────────────────────────────────────────────
#  DETECTION PATTERNS
# ─────────────────────────────────────────────────────────────────────────────

_TELEMETRY_RE = re.compile(
    r'(firebase|measurement|app_measurement|gmp_app|clearcut|crashlytics|'
    r'analytics|telemetry|metrics?|perfetto|westworld|adservices|play_log|'
    r'playlog|flurry|mixpanel|amplitude|appsflyer|adjust_sdk|sentry|datadog|'
    r'newrelic|bugreport|traced|diagnostics?|heartbeat|beacon|impression|'
    r'herrevad|phenotype|gass|client_analytics|event_log|events_log|stat_counter|'
    r'fcm_metrics|logging_db|perf_stats|crash_report|anr_log|watchdog|historic_buckets?|abnormalreset|logging|sync_stats|\w*_aggregate\w*|\w*_summary\w*|\w*_buckets?)',
    re.IGNORECASE,
)

_CACHE_RE = re.compile(
    r'(cache|thumbnail|thumb_db|thumbs?|prefetch|preload|temp_db|tmp_|'
    r'exo_?player|glide|picasso|fresco|okhttp|simple_cache|code_cache|'
    r'gpu_cache|shader_cache|disk_cache|http_cache|image_cache|media_cache|'
    r'blob_meta|favicons?|icon_cache|offline_buffer|preload_queue|'
    r'pending_upload|retry_queue|sync_queue|spool|stash|scratch|draft_cache|'
    r'web_?cache|font_cache|asset_cache)',
    re.IGNORECASE,
)

_SYNC_META_RE = re.compile(
    r'(^|[_\-\./\\])(android_metadata|room_master_table|sqlite_sequence|sqlite_stat\d*|'
    r'schema_version|db_version|migrations?|flyway|room_table_modification|'
    r'workspec|workname|worktag|workprogress|dependency|systemidinfo|'
    r'preference|preferences|prefs|shared_prefs|config|settings_meta|'
    r'remote_config|feature_flags?|experiments?|ab_test|flags?|'
    r'sync_state|sync_status|sync_meta|checkpoint|properties|props|'
    r'push_token|fcm_token|gcm_token|device_token|instance_id|cursor_meta|'
    r'meta(data)?|manifest|keystore_meta|journal_meta|kv_store|keystore|work_spec|phenotype|sync_stats|logging_meta)($|[_\-\./\\])',
    re.IGNORECASE,
)

_BG_OS_PATH_RE = re.compile(
    r'(com\.google\.android\.gms|com\.google\.android\.gsf|com\.android\.vending|'
    r'com\.android\.systemui|com\.google\.android\.apps\.turbo|'
    r'com\.google\.android\.partnersetup|com\.android\.providers\.downloads|'
    r'com\.google\.android\.configupdater|com\.google\.android\.setupwizard|'
    r'com\.android\.cellbroadcast|com\.android\.carrier|'
    r'androidx\.work|workmanager|jobscheduler|alarm_manager|'
    r'batterystats|battery_stats|power_stats|thermal_stats|procstats|'
    r'netstats|wifi_scan|cell_tower|gnss_sv|sensor_log|usage_stats_idle|'
    r'checkin|icing|mobstore|mdi_sync|scheduler|background_sync)',
    re.IGNORECASE,
)

# High-value GMS/system tables that should NOT be tagged as background_os noise
_BG_OS_WHITELIST_RE = re.compile(
    r'(location|geofence|place|semantic|visit|activity_segment|timeline|'
    r'search|history|bookmark|sms|mms|call_log|contacts|account|wifi_config|'
    r'download|notification|clipboard|photo|media)',
    re.IGNORECASE,
)

_SENTINEL_DATES = frozenset({
    (1970, 1, 1), (1980, 1, 1), (1990, 1, 1), (2000, 1, 1),
    (2001, 1, 1), (2005, 1, 1), (2009, 1, 1), (2010, 1, 1),
    (2030, 1, 1), (2035, 1, 1),
})

_UUID_RE = re.compile(
    r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    re.IGNORECASE,
)
_HEX_TOKEN_RE = re.compile(r'^(0x)?[0-9a-f]{16,}$', re.IGNORECASE)
_B64_TOKEN_RE = re.compile(r'^[A-Za-z0-9+/=_-]{24,}$')
_PUNCT_ONLY_RE = re.compile(r'^[\s\d\W_]+$')
_BOILERPLATE_KV_RE = re.compile(
    r'^[A-Za-z][A-Za-z0-9_\s\-]{1,28}\s*[:=]\s*(0|1|true|false|null|none|ok|n/?a|empty|idle)$',
    re.IGNORECASE,
)
_COMPANION_META_COL_RE = re.compile(
    r'(^|_)(votes_last_seen|last_checked|synced_at|last_synced|schema_version_time|'
    r'token_expiry|last_polled|refresh_at|next_sync|next_poll|next_run|next_attempt|'
    r'retry_at|checked_at|etag_time|cache_time|valid_until|ttl|last_verified|'
    r'server_synced_at|migration_time)(_|$)',
    re.IGNORECASE,
)
_BUCKET_TBL_RE = re.compile(
    r'(bucket|aggregate|summary|rollup|histogram|stats?|hourly|daily|periodic|metric)',
    re.IGNORECASE,
)
_TRIVIAL_TOKENS = frozenset({"true", "false", "null", "none", "ok", "n/a", "na", "{}", "[]", "default", "unknown"})

_COLUMN_PRIORITY = re.compile(
    r'(sent|receiv|deliver|capture|taken|call|visit|msg_time|message|created|start|event)',
    re.IGNORECASE,
)


def _is_machine_token(part: str) -> bool:
    s = part.strip()
    if not s:
        return True
    low = s.lower()
    if low in _TRIVIAL_TOKENS or len(s) <= 2:
        return True
    if _UUID_RE.match(s) or _HEX_TOKEN_RE.match(s) or _PUNCT_ONLY_RE.match(s) or _BOILERPLATE_KV_RE.match(s):
        return True
    # Pure long base64-like opaque blob with no spaces and mixed chars/digits
    if " " not in s and len(s) >= 24 and _B64_TOKEN_RE.match(s):
        has_upper = any(c.isupper() for c in s)
        has_lower = any(c.islower() for c in s)
        has_digit = any(c.isdigit() for c in s)
        if (has_upper and has_lower and has_digit) or s.endswith("="):
            return True
    return False


def _is_all_machine_content(content: str) -> bool:
    if not content or not content.strip():
        return False
    parts = [p.strip() for p in content.split("  |  ") if p.strip()]
    if not parts:
        return False
    return all(_is_machine_token(p) for p in parts)


def _compile_custom_rules(custom_rules: list[dict] | None) -> list[tuple[str, str, re.Pattern | str]]:
    """
    Each rule dict: {"kind": "path"|"table"|"content_regex"|"app", "pattern": str}
    Returns compiled list for fast evaluation.
    """
    compiled = []
    if not custom_rules:
        return compiled
    for r in custom_rules:
        if not isinstance(r, dict):
            continue
        kind = str(r.get("kind", "table")).lower().strip()
        pat = str(r.get("pattern", "")).strip()
        if not pat:
            continue
        if kind == "content_regex":
            try:
                compiled.append((kind, pat, re.compile(pat, re.IGNORECASE)))
            except re.error:
                continue
        else:
            compiled.append((kind, pat, pat.lower()))
    return compiled


def classify_events_noise(
    events: list[dict],
    device_setup_date: datetime | None = None,
    reference_now: datetime | None = None,
    burst_window_s: int = 60,
    custom_rules: list[dict] | None = None,
    bucket_mode: str = "summary_or_empty",
) -> dict[str, int]:
    """
    Classify every event in *events* in-place with:
      - e["noise_tags"]: list[str]
      - e["is_noise"]: bool (True if >=1 structural noise tag triggered)

    Returns dict of noise_tag -> total event count across *events*.
    """
    now_utc = reference_now or datetime.now(timezone.utc)
    future_cutoff = now_utc + timedelta(days=1)
    compiled_custom = _compile_custom_rules(custom_rules)

    counts: dict[str, int] = {cid: 0 for cid in ALL_NOISE_IDS}

    # Pass 1: per-event independent tags
    # Track same-row identical timestamp groups for duplicate detection
    same_row_groups: dict[tuple, list[dict]] = defaultdict(list)

    for e in events:
        tags: list[str] = []
        dt: datetime = e["datetime"]
        db_file = e.get("db_file", "")
        db_path = e.get("db_path", "")
        table = e.get("table", "")
        col = e.get("column", "")
        app = e.get("app", "")
        content = (e.get("content") or "").strip()
        path_tbl = f"{db_path}::{table}"
        is_carved = e.get("record_state") == "Deleted"

        # 1. Telemetry & Analytics
        if _TELEMETRY_RE.search(path_tbl):
            tags.append("system_telemetry")

        # 2. Cache & Temp
        if _CACHE_RE.search(path_tbl):
            tags.append("cache_temp")

        # 3. Sync / Schema Metadata
        if _SYNC_META_RE.search(table) or _SYNC_META_RE.search(db_file):
            tags.append("sync_metadata")

        # 4. Background OS / GMS Churn (preserve high-value forensic tables)
        if _BG_OS_PATH_RE.search(db_path) and not _BG_OS_WHITELIST_RE.search(f"{db_file} {table}"):
            tags.append("background_os")

        # 5. Sentinel / Default Epochs
        if (dt.year, dt.month, dt.day) in _SENTINEL_DATES and dt.hour == 0 and dt.minute == 0 and dt.second == 0:
            tags.append("default_epoch")
        elif dt.year <= 1995 and not is_carved:
            tags.append("default_epoch")

        # 6. Future / Expiry / TTL Dates
        if dt > future_cutoff or (EXPIRY_COL_RE.search(col) and dt >= now_utc - timedelta(days=1)):
            tags.append("future_expiry")

        # 6B. Non-actionable Metadata / Companion Columns (votes_last_seen, synced_at, last_checked)
        if not is_carved and _COMPANION_META_COL_RE.search(col):
            tags.append("metadata_columns")

        # 6C. Exact top-of-hour / day bucket ticks (*:00:00.000)
        if not is_carved and dt.minute == 0 and dt.second == 0 and dt.microsecond == 0:
            if _BUCKET_TBL_RE.search(f"{db_file} {table}") or not content or bucket_mode == "all_exact_hour":
                tags.append("exact_hour_bucket")

        # 7. Auto Hash / UUID / Token Blobs
        if content and _is_all_machine_content(content):
            tags.append("auto_hash_blobs")

        # 8. Low confidence
        if e.get("confidence") == "Low":
            tags.append("low_confidence")

        # 9. Empty content
        if not content:
            tags.append("empty_content")

        # 10. Pre-setup date
        if device_setup_date is not None and dt < device_setup_date:
            tags.append("pre_setup")

        # 11. Custom noise rules
        if compiled_custom:
            low_path = db_path.lower()
            low_tbl = f"{db_file}::{table}".lower()
            low_app = app.lower()
            matched_custom = False
            for kind, _raw, matcher in compiled_custom:
                if kind == "path" and matcher in low_path:
                    matched_custom = True
                elif kind == "table" and (matcher in table.lower() or matcher in low_tbl):
                    matched_custom = True
                elif kind == "app" and matcher in low_app:
                    matched_custom = True
                elif kind == "content_regex" and content and matcher.search(content):
                    matched_custom = True
                if matched_custom:
                    tags.append("custom_noise")
                    break

        e["noise_tags"] = tags

        # Record same-row timestamp group (only live/WAL rows with known rowid)
        rowid = e.get("_rowid")
        if rowid is not None and not is_carved:
            rk = (db_path, table, rowid, int(dt.timestamp()))
            same_row_groups[rk].append(e)

    # Pass 2A: same-row mirrored timestamp duplicates (e.g. created_at == updated_at == ts)
    for grp in same_row_groups.values():
        if len(grp) <= 1:
            continue
        # Keep the single best column as primary (High conf > priority col name > alpha)
        grp.sort(
            key=lambda ev: (
                0 if ev.get("confidence") == "High" else (1 if ev.get("confidence") == "Medium" else 2),
                0 if _COLUMN_PRIORITY.search(ev.get("column", "")) else 1,
                ev.get("column", ""),
            )
        )
        for dup in grp[1:]:
            if "near_duplicate" not in dup["noise_tags"]:
                dup["noise_tags"].append("near_duplicate")

    # Pass 2B: burst near-duplicates (same app + db_file + table + content within burst_window_s)
    if burst_window_s > 0:
        last_seen: dict[tuple, datetime] = {}
        # Process chronologically so earliest occurrence is kept
        ordered = sorted(events, key=lambda ev: ev["datetime"])
        for e in ordered:
            if e.get("record_state") == "Deleted":
                continue
            if "near_duplicate" in e["noise_tags"]:
                continue
            content = (e.get("content") or "").strip()
            if not content:
                continue
            ck = (e.get("app", ""), e.get("db_file", ""), e.get("table", ""), content[:160])
            dt = e["datetime"]
            prev_dt = last_seen.get(ck)
            if prev_dt is not None and (dt - prev_dt).total_seconds() <= burst_window_s:
                e["noise_tags"].append("near_duplicate")
            else:
                last_seen[ck] = dt

    # Pass 3: count noise tags and mark structural noise
    _STRUCTURAL = frozenset({
        "system_telemetry", "cache_temp", "sync_metadata", "background_os",
        "default_epoch", "future_expiry", "metadata_columns", "exact_hour_bucket",
        "auto_hash_blobs", "near_duplicate", "custom_noise",
    })
    for e in events:
        tags = e["noise_tags"]
        for t in tags:
            counts[t] = counts.get(t, 0) + 1
        e["is_noise"] = any(t in _STRUCTURAL for t in tags)

    return counts


def short_noise_badge(tags: list[str], max_show: int = 3) -> str:
    if not tags:
        return ""
    shorts = [NOISE_META_BY_ID[t]["short"] for t in tags if t in NOISE_META_BY_ID]
    if len(shorts) > max_show:
        return ",".join(shorts[:max_show]) + f"+{len(shorts) - max_show}"
    return ",".join(shorts)
