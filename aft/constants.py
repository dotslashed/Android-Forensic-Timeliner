"""Shared forensic constants, regexes, app mappings, timezones, and UI themes."""

from __future__ import annotations

import re
from datetime import timedelta, timezone

# ─────────────────────────────────────────────────────────────────────────────
#  TIMESTAMP RANGES
# ─────────────────────────────────────────────────────────────────────────────

YEAR_MIN = 1990
YEAR_MAX = 2035

UNIX_S_MIN = 631_152_000          # 1990-01-01
UNIX_S_MAX = 2_051_222_400        # 2035-01-01
UNIX_MS_MIN = UNIX_S_MIN * 1_000
UNIX_MS_MAX = UNIX_S_MAX * 1_000
UNIX_US_MIN = UNIX_S_MIN * 1_000_000
UNIX_US_MAX = UNIX_S_MAX * 1_000_000
UNIX_NS_MIN = UNIX_S_MIN * 1_000_000_000
UNIX_NS_MAX = UNIX_S_MAX * 1_000_000_000

WEBKIT_OFFSET_US = 11_644_473_600_000_000
WEBKIT_MIN = WEBKIT_OFFSET_US + UNIX_S_MIN * 1_000_000
WEBKIT_MAX = WEBKIT_OFFSET_US + UNIX_S_MAX * 1_000_000

FILETIME_OFFSET = 116_444_736_000_000_000
FILETIME_MIN = FILETIME_OFFSET + UNIX_S_MIN * 10_000_000
FILETIME_MAX = FILETIME_OFFSET + UNIX_S_MAX * 10_000_000

APPLE_OFFSET_S = 978_307_200
APPLE_S_MIN = max(UNIX_S_MIN - APPLE_OFFSET_S, 126_230_400)  # 2005-01-01
APPLE_S_MAX = UNIX_S_MAX - APPLE_OFFSET_S
APPLE_MS_MIN = max(APPLE_S_MIN * 1_000, 126_230_400_000)
APPLE_MS_MAX = APPLE_S_MAX * 1_000

JDN_UNIX_EPOCH = 2_440_587.5
JDN_MIN = JDN_UNIX_EPOCH + UNIX_S_MIN / 86_400
JDN_MAX = JDN_UNIX_EPOCH + UNIX_S_MAX / 86_400

_DIVIDED_EPOCH_FLOOR_S = 946_684_800  # 2000-01-01 00:00:00 UTC
UNIX_MIN_MIN_STRICT = _DIVIDED_EPOCH_FLOOR_S // 60       # 15_778_080
UNIX_MIN_MAX = UNIX_S_MAX // 60                          # 34_187_040
UNIX_HR_MIN_STRICT = _DIVIDED_EPOCH_FLOOR_S // 3_600     # 262_980
UNIX_HR_MAX = UNIX_S_MAX // 3_600                        # 569_784
UNIX_DAY_MIN_STRICT = _DIVIDED_EPOCH_FLOOR_S // 86_400   # 10_957
UNIX_DAY_MAX = UNIX_S_MAX // 86_400                      # 23_741

DIVIDED_EPOCH_FORMATS = frozenset({"unix_min", "unix_hr", "unix_day"})
CONFIDENCE_RANK = {"High": 3, "Medium": 2, "Low": 1}

SQLITE_MAGIC = b"SQLite format 3"
SQLITE_MAGIC_FULL = b"SQLite format 3\x00"
KNOWN_DB_EXTS = (".db", ".sqlite", ".sqlite3", ".db3", ".sdb")

# ─────────────────────────────────────────────────────────────────────────────
#  COLUMN PATTERNS
# ─────────────────────────────────────────────────────────────────────────────

TS_COLUMNS = re.compile(
    r'(^|[_\-])(time(stamp)?|date(time)?|created?(_at|_on)?|modif(ied|y)(_at)?|'
    r'updated?(_at)?|sent(_at)?|receiv(ed|e)(_at)?|deliver(ed|y)(_at)?|'
    r'last[_\-]?(visit|access|seen|used|active|online|read|msg|message)|'
    r'first[_\-]?(visit|seen|access)|'
    r'added?(_at)?|deleted?(_at)?|read(_at)?|played?(_at)?|viewed?(_at)?|'
    r'synced?(_at)?|expir(es?|ed|y|ation)(_at)?|changed?(_at)?|'
    r'pinned?(_at)?|archived?(_at)?|joined?(_at)?|left(_at)?|'
    r'logged?(_at|_in|_out)?|started?(_at)?|ended?(_at)?|'
    r'posted?(_at)?|publi(shed|c)(_at)?|edit(ed)?(_at)?|'
    r'scheduled?(_at)?|reminded?(_at)?|notif(ied|y)(_at)?|'
    r'call(ed)?(_at)?|install(ed)?(_at)?|launch(ed)?(_at)?|open(ed)?(_at)?|'
    r'date[_\-]?(taken|added|modified|expires?)|'
    r'capture[_\-]?time|taken[_\-]?at|'
    r'msg[_\-]?time|chat[_\-]?time|receipt[_\-]?(server[_\-]?)?timestamp|'
    r'receipt[_\-]?device[_\-]?timestamp|server[_\-]?timestamp|'
    r'event[_\-]?(time|date)|session[_\-]?(start|end|time)|'
    r'boot[_\-]?time|wakeup[_\-]?time|measured[_\-]?at|recorded[_\-]?at|'
    r'access[_\-]?(time|date)|'
    r'due[_\-]?(date|at)|alarm[_\-]?time|'
    r'birth(day|date)|connected[_\-]?at|disconnected[_\-]?at|'
    r'ts|tms|epoch|millis|micros|nanos|unix)($|[_\-])',
    re.IGNORECASE,
)

CONTENT_COLUMNS = re.compile(
    r'(^|[_\-])(body|text|message|msg|content|data|subject|title|'
    r'description|desc|note|memo|summary|snippet|preview|'
    r'address|number|name|contact|sender|recipient|from|to|'
    r'url|uri|link|path|filename|file|query|search|'
    r'value|detail|info|extra|payload|raw|caption|comment|display_name|phone)($|[_\-])',
    re.IGNORECASE,
)

NON_TS_COLUMNS = re.compile(
    r'(^|[_\-])(id|_id|rowid|size|count|num|number|version|code|flag|'
    r'status|state|type|kind|mode|level|rank|order|index|seq|sequence|'
    r'duration|length|width|height|rating|score|price|amount|'
    r'weight|age|priority|permission|uid|gid|pid|tid|port|'
    r'color|colour|alpha|hash|checksum|crc|magic|offset|position|'
    r'retry|attempt|error|errno|result|response|percent|ratio|'
    r'latitude|longitude|accuracy|altitude|bearing|speed|'
    r'byte|bit|char|word|block|page|sector|cluster|'
    r'max|min|avg|sum|total|limit|quota|capacity|'
    r'answered|missed|ring|rang|'
    r'is_[a-z]|has_[a-z]|can_[a-z]|should_[a-z]|'
    r'bool|boolean|enabled|disabled|visible|hidden|'
    r'active|deleted|archived|blocked|banned|verified|'
    r'sort|importance|confidence|probability|'
    r'times[_\-]contacted|access[_\-]count|session[_\-]?(id|count)|'
    r'event[_\-]?(id|count|type)|alarm[_\-]?(id|count)|'
    r'birth[_\-]?(year|place|country)|capture[_\-]?(id|count)|'
    r'msg[_\-]?(id|count|type)|chat[_\-]?(id|count|type))($|[_\-])',
    re.IGNORECASE,
)

EXPIRY_COL_RE = re.compile(
    r'(expir|valid[_\-]?until|ttl|next[_\-]?(run|attempt|sync|retry|poll|refresh|fetch)|'
    r'retry[_\-]?at|backoff|due[_\-]?date|max[_\-]?age|refresh[_\-]?after|scheduled)',
    re.IGNORECASE,
)

CONTENT_PRIORITY = [
    "body", "text", "message", "msg", "caption", "subject", "content",
    "comment", "note", "memo", "title", "url", "query", "address",
    "number", "phone", "display_name", "name", "data",
]

# ─────────────────────────────────────────────────────────────────────────────
#  APP PATTERNS & COLORS
# ─────────────────────────────────────────────────────────────────────────────

APP_PATTERNS = {
    "WhatsApp":      ["whatsapp", "com.whatsapp"],
    "Telegram":      ["telegram", "org.telegram"],
    "Signal":        ["signal", "org.thoughtcrime"],
    "Instagram":     ["instagram", "com.instagram"],
    "Facebook":      ["facebook", "com.facebook"],
    "Messenger":     ["com.facebook.orca", "messenger"],
    "Twitter/X":     ["twitter", "com.twitter", "com.x.android"],
    "Gmail":         ["gmail", "com.google.android.gm"],
    "Chrome":        ["chrome", "com.android.chrome", "com.google.chrome"],
    "Firefox":       ["firefox", "org.mozilla.firefox", "org.mozilla.fenix"],
    "Brave":         ["com.brave.browser"],
    "Contacts":      ["contacts", "com.android.providers.contacts"],
    "SMS/MMS":       ["mmssms", "telephony", "com.android.providers.telephony"],
    "Calendar":      ["calendar", "com.android.providers.calendar"],
    "Media/Gallery": ["media", "external.db", "internal.db", "gallery"],
    "Browser":       ["browser", "com.android.browser", "webviewbrowser"],
    "Downloads":     ["downloads", "com.android.providers.downloads"],
    "Settings":      ["settings", "com.android.providers.settings"],
    "Maps":          ["maps", "com.google.android.apps.maps"],
    "YouTube":       ["youtube", "com.google.android.youtube"],
    "Snapchat":      ["snapchat", "com.snapchat"],
    "TikTok":        ["tiktok", "com.zhiliaoapp", "musical.ly"],
    "Viber":         ["viber", "com.viber"],
    "Line":          ["line", "jp.naver.line"],
    "WeChat":        ["wechat", "com.tencent.mm"],
    "Discord":       ["discord", "com.discord"],
    "LinkedIn":      ["linkedin", "com.linkedin"],
    "Skype":         ["skype", "com.skype"],
    "Email":         ["email", "com.android.email", "com.mail"],
    "Notes":         ["notes", "memo", "com.samsung.notes", "com.google.android.keep"],
    "Call Log":      ["calllog", "call_log", "dialer"],
    "Keyboard":      ["keyboard", "latinime", "swiftkey", "gboard"],
    "Clipboard":     ["clipboard"],
    "Location":      ["location", "gps", "gnss"],
    "Battery":       ["battery", "health"],
    "Spotify":       ["spotify", "com.spotify"],
    "Uber":          ["uber", "com.ubercab"],
    "Amazon":        ["amazon", "com.amazon"],
    "Netflix":       ["netflix", "com.netflix"],
    "PayPal":        ["paypal", "com.paypal"],
    "Zoom":          ["zoom", "us.zoom"],
    "Teams":         ["teams", "com.microsoft.teams"],
    "Google Play":   ["com.android.vending", "playstore"],
    "GMS / Services":["com.google.android.gms", "com.google.android.gsf"],
    "SystemUI":      ["com.android.systemui"],
}

USER_FACING_APPS = frozenset({
    "WhatsApp", "Telegram", "Signal", "Instagram", "Facebook", "Messenger",
    "Twitter/X", "Gmail", "Chrome", "Firefox", "Brave", "Contacts", "SMS/MMS",
    "Calendar", "Browser", "Maps", "YouTube", "Snapchat", "TikTok", "Viber",
    "Line", "WeChat", "Discord", "LinkedIn", "Skype", "Email", "Notes",
    "Call Log", "Clipboard", "Location", "Spotify", "Uber", "Amazon",
    "Netflix", "PayPal", "Zoom", "Teams",
})

APP_COLORS = {
    "WhatsApp": "#22C55E", "Telegram": "#38BDF8", "Signal": "#60A5FA",
    "Instagram": "#F43F5E", "Facebook": "#3B82F6", "Messenger": "#818CF8",
    "Twitter/X": "#0EA5E9", "Gmail": "#EF4444", "Chrome": "#F59E0B",
    "Firefox": "#FB923C", "Brave": "#EA580C", "Contacts": "#10B981",
    "SMS/MMS": "#F97316", "Calendar": "#6366F1", "Media/Gallery": "#C084FC",
    "Browser": "#FB7185", "Downloads": "#94A3B8", "Settings": "#64748B",
    "Maps": "#06B6D4", "YouTube": "#DC2626", "Snapchat": "#EAB308",
    "TikTok": "#EC4899", "Viber": "#8B5CF6", "Line": "#4ADE80",
    "WeChat": "#16A34A", "Discord": "#7C3AED", "LinkedIn": "#0284C7",
    "Skype": "#38BDF8", "Email": "#D97706", "Notes": "#FACC15",
    "Keyboard": "#2DD4BF", "Clipboard": "#A8A29E", "Location": "#F87171",
    "Battery": "#84CC16", "Call Log": "#F472B6", "Spotify": "#1DB954",
    "Uber": "#A1A1AA", "Amazon": "#F59E0B", "Netflix": "#E11D48",
    "PayPal": "#0284C7", "Zoom": "#3B82F6", "Teams": "#818CF8",
    "Google Play": "#14B8A6", "GMS / Services": "#71717A", "SystemUI": "#6B7280",
    "Unknown": "#94A3B8",
}

TZ_OPTIONS = {
    "UTC+0  (UTC)":   timezone.utc,
    "UTC+5:30 (IST)": timezone(timedelta(hours=5, minutes=30)),
    "UTC+1  (CET)":   timezone(timedelta(hours=1)),
    "UTC+2  (EET)":   timezone(timedelta(hours=2)),
    "UTC+3  (MSK)":   timezone(timedelta(hours=3)),
    "UTC+4  (GST)":   timezone(timedelta(hours=4)),
    "UTC+6  (BST)":   timezone(timedelta(hours=6)),
    "UTC+7  (ICT)":   timezone(timedelta(hours=7)),
    "UTC+8  (CST)":   timezone(timedelta(hours=8)),
    "UTC+9  (JST)":   timezone(timedelta(hours=9)),
    "UTC+10 (AEST)":  timezone(timedelta(hours=10)),
    "UTC-5  (EST)":   timezone(timedelta(hours=-5)),
    "UTC-6  (CST)":   timezone(timedelta(hours=-6)),
    "UTC-7  (MST)":   timezone(timedelta(hours=-7)),
    "UTC-8  (PST)":   timezone(timedelta(hours=-8)),
}

ROW_CAP_OPTIONS = {
    "All rows": 0,
    "100k / tbl": 100_000,
    "50k / tbl":  50_000,
    "10k / tbl":  10_000,
}

# ─────────────────────────────────────────────────────────────────────────────
#  PROFESSIONAL UI THEMES (Dark & Light)
# ─────────────────────────────────────────────────────────────────────────────

THEMES: dict[str, dict[str, str]] = {
    "Dark": {
        "BG":          "#1E1F22",
        "BG2":         "#25272C",
        "BG3":         "#2B2D32",
        "BG_HOVER":    "#373A42",
        "ACCENT":      "#4E8EE9",
        "ACCENT2":     "#57A773",
        "ACCENT3":     "#8E7CE6",
        "WARN":        "#CF5B61",
        "AMBER":       "#C9953B",
        "TEXT":        "#DFE1E5",
        "TEXT2":       "#9AA0A8",
        "BORDER":      "#40444C",
        "SEL_BG":      "#2E436E",
        "SEL_FG":      "#FFFFFF",
        "EVEN_BG":     "#1A1B1F",
        "ODD_BG":      "#202227",
        "DEL_EVEN":    "#311E22",
        "DEL_ODD":     "#3A2328",
        "DEL_FG":      "#ECA0A5",
        "DEL_SWATCH":  "#C95A62",
        "WAL_EVEN":    "#192B2E",
        "WAL_ODD":     "#1E3337",
        "WAL_FG":      "#82C6CE",
        "WAL_SWATCH":  "#3D99A3",
        "NOISE_BG":    "#2C261B",
        "NOISE_FG":    "#C2AF88",
        "NOISE_SWATCH":"#B58D3D",
        "LOW_FG":      "#7E8693",
        "LOW_SWATCH":  "#6C7480",
        "LIVE_SWATCH": "#3A3F47",
        "CHIP_BG":     "#26364D",
        "CHIP_FG":     "#8BB8F2",
        "BRUSH_BG":    "#4E8EE9",
        "TIP_BG":      "#141518",
        "TIP_FG":      "#E6E8EC",
        "HEAD_ACT":    "#383C45",
        "HDR_BAR":     "#16171A",
        "HDR_FG":      "#ECEEF2",
        "HDR_DIM":     "#9AA0A8",
        "HDR_LINE":    "#3F444D",
        "HDR_PILL_BG": "#22242A",
        "EXPORT_CSV":  "#DFE1E5",
        "EXPORT_JSON": "#DFE1E5",
        "EXPORT_HTML": "#DFE1E5",
        "CHART_BTN":   "#DFE1E5",
        "CARVE_ACC":   "#E07076",
        "NOISE_ACC":   "#D49F43",
        "KPI_CARD":    "#22242A",
        "GRID_LINE":   "#5B6473",
        "VER_BG":      "#2E436E",
        "VER_FG":      "#DCE8FA",
        "BTN_TXT":     "#D8DCE2",
        "BTN_PRI_BG":  "#2A3B55",
        "BTN_PRI_FG":  "#DCE8FA",
        "BTN_PRI_BD":  "#44628D",
    },
    "Light": {
        "BG":          "#ECEEF1",
        "BG2":         "#FFFFFF",
        "BG3":         "#F4F5F7",
        "BG_HOVER":    "#E1E4E9",
        "ACCENT":      "#1D5FB8",
        "ACCENT2":     "#1E7A46",
        "ACCENT3":     "#5B46C6",
        "WARN":        "#B4232C",
        "AMBER":       "#9A6700",
        "TEXT":        "#1F2328",
        "TEXT2":       "#57606A",
        "BORDER":      "#C0C7D0",
        "SEL_BG":      "#CFE2FB",
        "SEL_FG":      "#0F172A",
        "EVEN_BG":     "#FFFFFF",
        "ODD_BG":      "#F5F7FA",
        "DEL_EVEN":    "#FBEAEA",
        "DEL_ODD":     "#F4DADA",
        "DEL_FG":      "#8F1D24",
        "DEL_SWATCH":  "#C94A52",
        "WAL_EVEN":    "#E6F3F5",
        "WAL_ODD":     "#D8ECEF",
        "WAL_FG":      "#0F5C66",
        "WAL_SWATCH":  "#2B8590",
        "NOISE_BG":    "#FAF3E0",
        "NOISE_FG":    "#6E561C",
        "NOISE_SWATCH":"#C4932E",
        "LOW_FG":      "#6A737D",
        "LOW_SWATCH":  "#959DA5",
        "LIVE_SWATCH": "#E6E9EE",
        "CHIP_BG":     "#DDE8F7",
        "CHIP_FG":     "#174C94",
        "BRUSH_BG":    "#1D5FB8",
        "TIP_BG":      "#1F2328",
        "TIP_FG":      "#F6F8FA",
        "HEAD_ACT":    "#E2E6EC",
        "HDR_BAR":     "#E1E5EB",
        "HDR_FG":      "#1F2328",
        "HDR_DIM":     "#4F5863",
        "HDR_LINE":    "#B8C0CC",
        "HDR_PILL_BG": "#F5F6F8",
        "EXPORT_CSV":  "#1F2328",
        "EXPORT_JSON": "#1F2328",
        "EXPORT_HTML": "#1F2328",
        "CHART_BTN":   "#1F2328",
        "CARVE_ACC":   "#B4232C",
        "NOISE_ACC":   "#8F5F00",
        "KPI_CARD":    "#FFFFFF",
        "GRID_LINE":   "#7A8696",
        "VER_BG":      "#1D5FB8",
        "VER_FG":      "#FFFFFF",
        "BTN_TXT":     "#1F2328",
        "BTN_PRI_BG":  "#E3ECF9",
        "BTN_PRI_FG":  "#164A91",
        "BTN_PRI_BD":  "#9DBCE6",
    },
}

_PKG_RE = re.compile(
    r'[/\\]([a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*)+)[/\\]'
)


def detect_app(path_str: str) -> str:
    low = path_str.lower()
    for app, patterns in APP_PATTERNS.items():
        for p in patterns:
            if p in low:
                return app
    matches = _PKG_RE.findall(path_str)
    if matches:
        return max(matches, key=len)
    return "Unknown"


def tz_short_label(tz_key: str) -> str:
    if "(" in tz_key and ")" in tz_key:
        return tz_key.split("(")[-1].rstrip(")").strip()
    return tz_key


def resolve_tz_arg(tz_str: str) -> tuple[str, timezone]:
    """Parse CLI timezone string like 'UTC', 'IST', 'EET', '+05:30', '-04:00'."""
    s = (tz_str or "UTC").strip()
    up = s.upper()
    for label, tz in TZ_OPTIONS.items():
        if up == label.upper() or up == tz_short_label(label).upper():
            return label, tz
    m = re.match(r'^([+-])(\d{1,2}):?(\d{2})?$', s)
    if m:
        sign = 1 if m.group(1) == "+" else -1
        hh = int(m.group(2))
        mm = int(m.group(3) or "0")
        tz = timezone(timedelta(hours=sign * hh, minutes=sign * mm))
        return f"UTC{m.group(1)}{hh:02d}:{mm:02d} ({s})", tz
    return "UTC+0  (UTC)", timezone.utc


def fmt_ms(dt, tz: timezone = timezone.utc) -> str:
    return dt.astimezone(tz).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
