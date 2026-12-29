"""Professional Dark/Light Tkinter/ttk GUI for Android Forensic Timeline Builder."""

from __future__ import annotations

import calendar
import ctypes
import json
import os
import queue
import sqlite3
import sys
import tempfile
import threading
import time
import traceback
import zipfile
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from . import __version__
from .constants import (
    APP_COLORS, CONFIDENCE_RANK, ROW_CAP_OPTIONS, THEMES, TZ_OPTIONS,
    fmt_ms, tz_short_label,
)
from .exporters import (
    export_carved_csv, export_carved_json, export_diagnostics_json,
    export_events_csv, export_events_json, export_html_report,
)
from .noise import (
    ALL_NOISE_IDS, NOISE_CATEGORIES, NOISE_META_BY_ID, NOISE_PRESETS,
    classify_events_noise, short_noise_badge,
)
from .parser import (
    carve_single_db, cleanup_temp_dir, compute_file_sha256, compute_folder_manifest_sha256,
    event_stable_key, filter_events, open_temp_wal_copy,
    register_temp_dir, run_extraction_pipeline, safe_extract_zip,
    sqlite_connect_ro,
)
from .timestamps import parse_date_in_tz


def launch_gui(initial_path: str | None = None) -> int:
    if sys.platform == "win32":
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass

    import tkinter as tk
    import tkinter.font as tkfont
    from tkinter import filedialog, messagebox, ttk

    def _pick_font(root: tk.Misc, preferred: tuple[str, ...], fallback: str) -> str:
        try:
            fams = set(tkfont.families(root))
        except Exception:
            fams = set()
        for f in preferred:
            if f in fams:
                return f
        return fallback

    def _bind_mousewheel(widget: tk.Widget, canvas: tk.Canvas) -> None:
        def _on_wheel(e):
            if e.num == 4:
                canvas.yview_scroll(-2, "units")
            elif e.num == 5:
                canvas.yview_scroll(2, "units")
            elif e.delta:
                step = -1 if e.delta > 0 else 1
                canvas.yview_scroll(step * max(1, abs(int(e.delta / 120))), "units")

        def _enter(_):
            canvas.bind_all("<MouseWheel>", _on_wheel)
            canvas.bind_all("<Button-4>", _on_wheel)
            canvas.bind_all("<Button-5>", _on_wheel)

        def _leave(_):
            canvas.unbind_all("<MouseWheel>")
            canvas.unbind_all("<Button-4>")
            canvas.unbind_all("<Button-5>")

        widget.bind("<Enter>", _enter, add="+")
        widget.bind("<Leave>", _leave, add="+")

    class _HoverTooltip:
        def __init__(self, widget: tk.Widget, text_fn, theme_getter):
            self.widget = widget
            self.text_fn = text_fn
            self.theme_getter = theme_getter
            self._win: tk.Toplevel | None = None
            self._after_id: str | None = None
            widget.bind("<Enter>", self._schedule, add="+")
            widget.bind("<Leave>", self._hide, add="+")
            widget.bind("<ButtonPress>", self._hide, add="+")

        def _schedule(self, _=None):
            self._cancel()
            self._after_id = self.widget.after(300, self._show)

        def _cancel(self):
            if self._after_id:
                try:
                    self.widget.after_cancel(self._after_id)
                except Exception:
                    pass
                self._after_id = None

        def _show(self):
            txt = self.text_fn() if callable(self.text_fn) else self.text_fn
            if not txt:
                return
            t = self.theme_getter()
            try:
                x = self.widget.winfo_rootx() + 14
                y = self.widget.winfo_rooty() + self.widget.winfo_height() + 4
            except Exception:
                return
            win = tk.Toplevel(self.widget)
            win.wm_overrideredirect(True)
            win.wm_geometry(f"+{x}+{y}")
            lbl = tk.Label(
                win, text=txt, justify="left",
                bg=t["TIP_BG"], fg=t["TIP_FG"], padx=9, pady=5,
                font=(self.widget.winfo_toplevel()._ui_font, 8),
                highlightthickness=1, highlightbackground=t["ACCENT"],
            )
            lbl.pack()
            self._win = win

        def _hide(self, _=None):
            self._cancel()
            if self._win is not None:
                try:
                    self._win.destroy()
                except Exception:
                    pass
                self._win = None

    # 8 focused default columns + 5 optional under Columns ▾ (no ★ column).
    # Internal trailing "_pad" spacer column keeps the rightmost real column's
    # right border draggable past the viewport edge with smooth horizontal scroll.
    ALL_COLUMNS = [
        ("datetime",    "Timestamp",      190, True),
        ("state",       "State",           54, True),
        ("app",         "App",            124, True),
        ("db_file",     "Database",       154, True),
        ("table",       "Table",          122, True),
        ("column",      "Column",         116, True),
        ("confidence",  "Conf.",           64, True),
        ("content",     "Content / Text", 480, True),
        ("noise",       "Noise",           78, False),
        ("ts_format",   "Format",          78, False),
        ("recovery",    "Recovery",       136, False),
        ("source_path", "Source Path",    250, False),
        ("raw_value",   "Raw Value",      130, False),
    ]
    _PAD_COL = "_pad"

    class AndroidTimelineApp(tk.Tk):
        def __init__(self):
            super().__init__()
            self._mono = _pick_font(
                self,
                ("Cascadia Mono", "Consolas", "SF Mono", "Menlo", "DejaVu Sans Mono", "Liberation Mono"),
                "TkFixedFont",
            )
            self._ui_font = _pick_font(
                self,
                ("Segoe UI", "Inter", "SF Pro Text", "Ubuntu", "Cantarell", "DejaVu Sans"),
                "TkDefaultFont",
            )
            self._theme_name = "Dark"
            self.T = dict(THEMES[self._theme_name])
            self._theme_var = tk.StringVar(value=self._theme_name)
            self._theme_btns: dict[str, tk.Button] = {}
            self._legend_swatches: list[tuple[tk.Frame, str]] = []

            # DPI & font-metric measurement so columns never clip on 125%/150% Windows displays
            try:
                self._dpi_scale = max(1.0, float(self.winfo_fpixels("1i")) / 96.0)
            except Exception:
                self._dpi_scale = 1.0
            self._mono_font_obj = tkfont.Font(family=self._mono, size=9)
            self._ui_font_obj = tkfont.Font(family=self._ui_font, size=8)
            self._row_height = max(22, self._mono_font_obj.metrics("linespace") + 6)
            self._heading_h_est = max(24, self._ui_font_obj.metrics("linespace") + 12)

            self.title(f"Android Forensic Timeline Builder  v{__version__}")
            self.geometry("1420x860")
            self.minsize(1060, 620)
            self.configure(bg=self.T["BG"])

            # Core data state
            self.events: list[dict] = []
            self.filtered_events: list[dict] = []
            self.device_info: dict = {}
            self.diagnostics: dict = self._empty_diagnostics()
            self.case_meta: dict = {"source_path": "", "sha256": "", "notes": ""}

            self.tmp_dir: str | None = None
            self.wal_tmp_dir: str | None = None
            self._last_source_path: str | None = None
            self._last_mode: str = "folder"  # "zip" | "folder" | "file"

            # Filtering & noise state
            self.active_apps: set[str] = set()
            self.selected_apps: set[str] = set()
            self.excluded_apps: set[str] = set()
            self.excluded_tables: set[str] = set()
            self.hidden_noise_tags: set[str] = set()
            self.custom_noise_rules: list[dict] = []
            self.burst_window_s = 60
            self.bucket_mode = "summary_or_empty"
            self._ui_queue: queue.Queue = queue.Queue()
            self._page_size_var = tk.StringVar(value="5,000")
            self._current_page = 0
            self._total_pages = 1
            self._page_info_var = tk.StringVar(value="Page 1 / 1")

            self.noise_preset_var = tk.StringVar(value="All (Raw)")
            self.audit_noise_var = tk.BooleanVar(value=False)
            self.protect_carved_var = tk.BooleanVar(value=True)
            self.show_col_lines_var = tk.BooleanVar(value=True)
            self.carve_raw_frags_var = tk.BooleanVar(value=True)
            self._date_bar_visible = False
            self._chip_bar_visible = False
            self._sash_initialized = False
            self._col_line_frames: list[tk.Frame] = []
            self._col_lines_after_id: str | None = None
            self.state_filter_var = tk.StringVar(value="All")
            self.search_var = tk.StringVar()
            self.app_sidebar_filter_var = tk.StringVar()
            self.regex_var = tk.BooleanVar(value=False)
            self.content_only_var = tk.BooleanVar(value=False)
            self.min_conf_var = tk.StringVar(value="All")
            self.row_cap_var = tk.StringVar(value="All rows")
            self.replay_wal_var = tk.BooleanVar(value=True)
            self.carve_deleted_var = tk.BooleanVar(value=True)
            self.date_from_var = tk.StringVar()
            self.date_to_var = tk.StringVar()
            self.tz_var = tk.StringVar(value="UTC+0  (UTC)")
            self._app_btn_var = tk.StringVar(value="All")
            self._from_lbl_var = tk.StringVar(value="From (UTC):")
            self._to_lbl_var = tk.StringVar(value="To (UTC):")
            self._source_pill_var = tk.StringVar(value="No source loaded")
            self._status_var = tk.StringVar(value="Ready — open a ZIP, SQLite DB, or extraction folder to begin")
            self._count_var = tk.StringVar(value="0 events")
            self._elapsed_var = tk.StringVar(value="")
            self._health_btn_var = tk.StringVar(value="🩺 Health")
            self._recovery_btn_var = tk.StringVar(value="☠ Recovery")
            self._noise_btn_var = tk.StringVar(value="🧹 Noise")
            self._dates_btn_var = tk.StringVar(value="▸ Dates (UTC)")
            self._progress_var = tk.DoubleVar(value=0)

            self.col_visible: dict[str, tk.BooleanVar] = {
                cid: tk.BooleanVar(value=vis) for cid, _, _, vis in ALL_COLUMNS
            }
            self.sort_col = "datetime"
            self.sort_asc = True
            self.loading = False
            self._stop_flag = False
            self._search_after_id: str | None = None
            self._sidebar_after_id: str | None = None
            self._populate_after_id: str | None = None
            self._timer_after_id: str | None = None
            self._parse_start_time: float | None = None
            self._parse_phase_start: float | None = None
            self._item_to_event: dict[str, dict] = {}
            self._event_to_item: dict[int, str] = {}
            self._themed_refs: list[tuple[tk.Widget, str]] = []
            self._hover_btns: list[tuple[tk.Button, str]] = []
            self._kpi_widgets: dict[str, dict] = {}

            self._setup_styles()
            self._build_ui()
            self._bind_shortcuts()
            self._poll_ui_queue()

            if initial_path and os.path.exists(initial_path):
                mode = (
                    "zip" if os.path.isfile(initial_path) and zipfile.is_zipfile(initial_path)
                    else ("file" if os.path.isfile(initial_path) else "folder")
                )
                self.after(150, lambda: self._start_parse(initial_path, mode=mode))

        @staticmethod
        def _empty_diagnostics() -> dict:
            return {
                "total_dbs_scanned": 0,
                "encrypted_or_invalid": [],
                "wal_replayed": [],
                "journal_files": [],
                "freelist_dbs": [],
                "truncated_tables": [],
                "skipped_tables": [],
                "artifact_errors": [],
                "db_files": [],
                "carve_stats": [],
                "carved_fragments": [],
                "carved_ts_count": 0,
                "carved_frag_count": 0,
                "secure_delete_dbs": [],
                "noise_counts": {},
            }

        # ── Theme & Styling ───────────────────────────────────────────────────

        def _reg(self, widget: tk.Widget, role: str):
            self._themed_refs.append((widget, role))
            return widget

        def _setup_styles(self):
            t = self.T
            s = ttk.Style(self)
            s.theme_use("clam")
            s.configure(
                ".", background=t["BG"], foreground=t["TEXT"],
                fieldbackground=t["BG2"], bordercolor=t["BORDER"],
                troughcolor=t["BG2"], selectbackground=t["ACCENT"], selectforeground="#FFFFFF",
            )
            s.configure(
                "Treeview", background=t["EVEN_BG"], foreground=t["TEXT"],
                fieldbackground=t["EVEN_BG"], rowheight=self._row_height, borderwidth=0, relief="flat",
                font=(self._mono, 9),
            )
            s.configure(
                "Treeview.Heading", background=t["BG3"], foreground=t["ACCENT"],
                font=(self._ui_font, 8, "bold"), relief="groove", borderwidth=1,
                bordercolor=t["GRID_LINE"], lightcolor=t["GRID_LINE"], darkcolor=t["GRID_LINE"],
                padding=(5, 4),
            )
            s.map(
                "Treeview",
                background=[("selected", t["SEL_BG"])],
                foreground=[("selected", t["SEL_FG"])],
            )
            s.map(
                "Treeview.Heading",
                background=[("active", t["HEAD_ACT"]), ("pressed", t["BORDER"])],
            )
            for sb in ("Vertical.TScrollbar", "Horizontal.TScrollbar"):
                s.configure(
                    sb, background=t["BG3"], troughcolor=t["BG2"],
                    bordercolor=t["BG2"], arrowcolor=t["TEXT2"], width=12,
                )
            s.configure(
                "TCombobox", fieldbackground=t["BG2"], background=t["BG3"],
                foreground=t["TEXT"], bordercolor=t["BORDER"], arrowcolor=t["ACCENT"],
            )
            s.map(
                "TCombobox",
                fieldbackground=[("readonly", t["BG2"])],
                foreground=[("readonly", t["TEXT"])],
                selectbackground=[("readonly", t["BG2"])],
                selectforeground=[("readonly", t["TEXT"])],
            )
            s.configure("TProgressbar", troughcolor=t["BG3"], background=t["ACCENT2"], borderwidth=0)
            s.configure("TNotebook", background=t["BG3"], borderwidth=0)
            s.configure(
                "TNotebook.Tab", background=t["BG2"], foreground=t["TEXT2"],
                padding=(10, 4), font=(self._ui_font, 8, "bold"), borderwidth=0,
            )
            s.map(
                "TNotebook.Tab",
                background=[("selected", t["BG3"])],
                foreground=[("selected", t["ACCENT"])],
            )

        def _on_theme_select(self, _=None):
            name = self._theme_var.get()
            if name in THEMES and name != self._theme_name:
                self._theme_name = name
                self.T = dict(THEMES[name])
                self._apply_theme()

        def _cycle_theme(self):
            self._set_theme("Light" if self._theme_name == "Dark" else "Dark")

        def _btn_fg(self, role: str) -> str:
            t = self.T
            return {
                "btn_primary": t["BTN_PRI_FG"],
                "btn_accent":  t["BTN_TXT"],
                "btn_ok":      t["ACCENT2"],
                "btn_warn":    t["WARN"],
                "btn_carve":   t["CARVE_ACC"],
                "btn_noise":   t["NOISE_ACC"],
                "btn_csv":     t["BTN_TXT"],
                "btn_json":    t["BTN_TXT"],
                "btn_html":    t["BTN_TXT"],
                "btn_chart":   t["BTN_TXT"],
                "btn_violet":  t["BTN_TXT"],
                "btn_subtle":  t["TEXT2"],
                "btn_neutral": t["BTN_TXT"],
            }.get(role, t["BTN_TXT"])

        def _set_theme(self, name: str):
            if name in THEMES and name != self._theme_name:
                self._theme_name = name
                self._theme_var.set(name)
                self.T = dict(THEMES[name])
                self._apply_theme()

        def _style_theme_toggle(self):
            t = self.T
            for name, btn in self._theme_btns.items():
                active = (name == self._theme_name)
                btn.config(
                    bg=t["ACCENT"] if active else t["HDR_PILL_BG"],
                    fg="#FFFFFF" if active else t["HDR_DIM"],
                    activebackground=t["ACCENT"] if active else t["BG_HOVER"],
                    activeforeground="#FFFFFF" if active else t["HDR_FG"],
                )

        def _style_legend_swatches(self):
            t = self.T
            for sw, key in self._legend_swatches:
                try:
                    sw.config(bg=t[key], highlightbackground=t["GRID_LINE"])
                except tk.TclError:
                    pass

        def _apply_theme(self):
            t = self.T
            self.configure(bg=t["BG"])
            self._setup_styles()
            for w, role in list(self._themed_refs):
                try:
                    if not w.winfo_exists():
                        continue
                    if role == "bg":
                        w.config(bg=t["BG"])
                    elif role == "bg2":
                        w.config(bg=t["BG2"])
                    elif role == "bg3":
                        w.config(bg=t["BG3"])
                    elif role == "hdr_bar":
                        w.config(bg=t["HDR_BAR"])
                    elif role == "hdr_line":
                        w.config(bg=t["HDR_LINE"])
                    elif role == "hdr_lbl":
                        w.config(bg=t["HDR_BAR"], fg=t["HDR_FG"])
                    elif role == "hdr_dim":
                        w.config(bg=t["HDR_BAR"], fg=t["HDR_DIM"])
                    elif role == "hdr_accent":
                        w.config(bg=t["HDR_BAR"], fg=t["ACCENT"])
                    elif role == "hdr_ver":
                        w.config(bg=t["VER_BG"], fg=t["VER_FG"])
                    elif role == "hdr_pill_bg":
                        w.config(bg=t["HDR_PILL_BG"], highlightbackground=t["BORDER"])
                    elif role == "hdr_chk":
                        w.config(
                            bg=t["HDR_BAR"], fg=t["HDR_FG"], activebackground=t["HDR_BAR"],
                            activeforeground=t["HDR_FG"], selectcolor=t["BG2"],
                        )
                    elif role == "border":
                        w.config(bg=t["BORDER"])
                    elif role == "lbl_bg":
                        w.config(bg=t["BG"], fg=t["TEXT2"])
                    elif role == "lbl_bg2":
                        w.config(bg=t["BG2"], fg=t["TEXT"])
                    elif role == "lbl_bg2_dim":
                        w.config(bg=t["BG2"], fg=t["TEXT2"])
                    elif role == "lbl_bg2_accent":
                        w.config(bg=t["BG2"], fg=t["ACCENT"])
                    elif role == "lbl_bg3":
                        w.config(bg=t["BG3"], fg=t["TEXT2"])
                    elif role == "lbl_bg3_accent":
                        w.config(bg=t["BG3"], fg=t["ACCENT"])
                    elif role == "lbl_bg3_ok":
                        w.config(bg=t["BG3"], fg=t["ACCENT2"])
                    elif role == "entry":
                        w.config(
                            bg=t["BG2"], fg=t["TEXT"], insertbackground=t["ACCENT"],
                            highlightbackground=t["BORDER"], highlightcolor=t["ACCENT"],
                        )
                    elif role == "chk_bg":
                        w.config(
                            bg=t["BG"], fg=t["TEXT2"], activebackground=t["BG"],
                            activeforeground=t["TEXT"], selectcolor=t["BG3"],
                        )
                    elif role == "btn_primary":
                        w.config(
                            bg=t["BTN_PRI_BG"], fg=t["BTN_PRI_FG"],
                            activebackground=t["BG_HOVER"], activeforeground=t["BTN_PRI_FG"],
                            highlightbackground=t["BTN_PRI_BD"],
                        )
                    elif role.startswith("btn_"):
                        fg = self._btn_fg(role)
                        w.config(
                            bg=t["BG3"], fg=fg, activebackground=t["BG_HOVER"],
                            activeforeground=fg, highlightbackground=t["BORDER"],
                        )
                    elif role == "btn_picker":
                        w.config(
                            bg=t["BG2"], fg=t["TEXT"], activebackground=t["BG3"],
                            highlightbackground=t["BORDER"], highlightcolor=t["ACCENT"],
                        )
                    elif role == "text_detail":
                        w.config(bg=t["BG3"], fg=t["TEXT"], insertbackground=t["ACCENT"])
                    elif role == "text_hex":
                        w.config(bg=t["BG2"], fg=t["TEXT"], insertbackground=t["ACCENT"])
                    elif role == "canvas_bg2":
                        w.config(bg=t["BG2"])
                    elif role == "menu":
                        w.config(
                            bg=t["BG3"], fg=t["TEXT"],
                            activebackground=t["ACCENT"], activeforeground="#FFFFFF",
                        )
                    elif role == "pane":
                        w.config(bg=t["BG"])
                except tk.TclError:
                    pass

            self._style_kpi_cards()
            self._style_theme_toggle()
            self._style_legend_swatches()
            self._configure_tree_tags()
            self._configure_detail_tags()
            self._recolor_col_lines()
            self._update_stats(self.filtered_events)
            self._render_filter_chips()
            self._on_select()

        def _configure_tree_tags(self):
            t = self.T
            self.tree.tag_configure("even", background=t["EVEN_BG"], foreground=t["TEXT"])
            self.tree.tag_configure("odd", background=t["ODD_BG"], foreground=t["TEXT"])
            self.tree.tag_configure("even_low", background=t["EVEN_BG"], foreground=t["LOW_FG"])
            self.tree.tag_configure("odd_low", background=t["ODD_BG"], foreground=t["LOW_FG"])
            self.tree.tag_configure("del_even", background=t["DEL_EVEN"], foreground=t["DEL_FG"])
            self.tree.tag_configure("del_odd", background=t["DEL_ODD"], foreground=t["DEL_FG"])
            self.tree.tag_configure("wal_even", background=t["WAL_EVEN"], foreground=t["WAL_FG"])
            self.tree.tag_configure("wal_odd", background=t["WAL_ODD"], foreground=t["WAL_FG"])
            self.tree.tag_configure("noise_audit", background=t["NOISE_BG"], foreground=t["NOISE_FG"])

        def _configure_detail_tags(self):
            t = self.T
            self.detail_text.tag_configure("lbl", foreground=t["ACCENT"], font=(self._ui_font, 8, "bold"))
            self.detail_text.tag_configure("ts", foreground=t["ACCENT2"], font=(self._mono, 9, "bold"))
            self.detail_text.tag_configure("val", foreground=t["TEXT"], font=(self._mono, 9))
            self.detail_text.tag_configure("del", foreground=t["CARVE_ACC"], font=(self._mono, 9, "bold"))
            self.detail_text.tag_configure("warn", foreground=t["AMBER"], font=(self._mono, 9, "bold"))
            self.detail_text.tag_configure("muted", foreground=t["TEXT2"], font=(self._mono, 8))
            self.hex_text.tag_configure("hdr", foreground=t["CARVE_ACC"], font=(self._mono, 8, "bold"))
            self.hex_text.tag_configure("hex", foreground=t["TEXT"], font=(self._mono, 8))


        def _attach_hover(self, btn: tk.Widget, role: str):
            def _on_enter(_):
                try:
                    btn.config(bg=self.T["BG_HOVER"])
                except tk.TclError:
                    pass

            def _on_leave(_):
                try:
                    btn.config(bg=self.T["BTN_PRI_BG"] if role == "btn_primary" else self.T["BG3"])
                except tk.TclError:
                    pass

            btn.bind("<Enter>", _on_enter, add="+")
            btn.bind("<Leave>", _on_leave, add="+")

        def _btn(self, parent, text, cmd, role="btn_accent", padx=9, pady=4, font_size=8, var=None):
            t = self.T
            fg = self._btn_fg(role)
            kw = {"textvariable": var} if var is not None else {"text": text}
            bg_c = t["BTN_PRI_BG"] if role == "btn_primary" else t["BG3"]
            bd_c = t["BTN_PRI_BD"] if role == "btn_primary" else t["BORDER"]
            b = tk.Button(
                parent, command=cmd, **kw,
                font=(self._ui_font, font_size, "bold"),
                fg=fg, bg=bg_c, activebackground=t["BG_HOVER"], activeforeground=fg,
                relief="flat", cursor="hand2", bd=0, padx=padx, pady=pady,
                highlightthickness=1, highlightbackground=bd_c,
            )
            self._reg(b, role)
            self._attach_hover(b, role)
            return b

        # ── Build Main UI ─────────────────────────────────────────────────────

        def _compute_col_width(self, cid: str, base_w: int) -> int:
            """Measure actual pixel width under active Windows/OS DPI so text never truncates."""
            m = self._mono_font_obj.measure
            mu = self._ui_font_obj.measure
            sc = self._dpi_scale
            samples = {
                "datetime":    (m("2026-12-25 23:59:59.999") + 18, 190),
                "state":       (m("LIVE") + 18, 52),
                "noise":       (m("meta,os+2") + 16, 80),
                "app":         (m("com.whatsapp.w") + 14, 128),
                "db_file":     (m("msgstore_main.db") + 14, 162),
                "table":       (m("ad_attestation") + 14, 128),
                "column":      (m("period_start_ms") + 14, 128),
                "ts_format":   (m("webkit_us") + 16, 82),
                "confidence":  (m("Medium") + 18, 68),
                "recovery":    (m("btree_freeblock_c") + 14, 145),
                "content":     (int(520 * sc), 440),
                "source_path": (int(260 * sc), 240),
                "raw_value":   (m("1699139068123") + 18, 138),
            }
            measured, floor = samples.get(cid, (int(base_w * sc), base_w))
            return max(floor, measured)

        def _build_ui(self):
            t = self.T

            # ── Bar 1: Brand + Metric Pills + Row Color Legend + Dark/Light Toggle ──
            hdr = self._reg(tk.Frame(self, bg=t["HDR_BAR"], pady=4), "hdr_bar")
            hdr.pack(fill="x")
            self._reg(tk.Frame(self, bg=t["HDR_LINE"], height=1), "hdr_line").pack(fill="x")

            brand = self._reg(tk.Frame(hdr, bg=t["HDR_BAR"]), "hdr_bar")
            brand.pack(side="left", padx=(10, 8))
            self._reg(
                tk.Label(brand, text="⬡", font=(self._ui_font, 11, "bold"), fg=t["ACCENT"], bg=t["HDR_BAR"]),
                "hdr_accent",
            ).pack(side="left", padx=(0, 5))
            self._reg(
                tk.Label(brand, text="ANDROID TIMELINE", font=(self._ui_font, 9, "bold"),
                         fg=t["HDR_FG"], bg=t["HDR_BAR"]),
                "hdr_lbl",
            ).pack(side="left")
            self._reg(
                tk.Label(brand, text=f"v{__version__}", font=(self._mono, 7, "bold"),
                         fg=t["VER_FG"], bg=t["VER_BG"], padx=5, pady=0),
                "hdr_ver",
            ).pack(side="left", padx=(6, 0))

            # Right: Segmented Dark | Light toggle (strictly two themes)
            right_hdr = self._reg(tk.Frame(hdr, bg=t["HDR_BAR"]), "hdr_bar")
            right_hdr.pack(side="right", padx=(6, 10))
            tog_wrap = self._reg(
                tk.Frame(right_hdr, bg=t["HDR_PILL_BG"], highlightthickness=1, highlightbackground=t["BORDER"]),
                "hdr_pill_bg",
            )
            tog_wrap.pack(side="right")
            for tname in ("Dark", "Light"):
                b = tk.Button(
                    tog_wrap, text=tname, command=lambda n=tname: self._set_theme(n),
                    font=(self._ui_font, 7, "bold"), relief="flat", bd=0,
                    padx=9, pady=2, cursor="hand2", highlightthickness=0,
                )
                b.pack(side="left")
                self._theme_btns[tname] = b
            self._style_theme_toggle()

            # 5 compact clickable metric pills (no ★ pill)
            kpi_strip = self._reg(tk.Frame(hdr, bg=t["HDR_BAR"]), "hdr_bar")
            kpi_strip.pack(side="left", padx=(6, 6))
            self._kpi_strip = kpi_strip

            kpi_defs = [
                ("total",   "TOTAL", "ACCENT",    lambda: (self.state_filter_var.set("All"), self._apply_filter()), "Click to show all states"),
                ("visible", "VIS",   "ACCENT2",   self._reset_all_filters, "Click to reset all filters"),
                ("noise",   "NOISE", "NOISE_ACC", self._open_noise_dialog, "Click to open Noise Control Center"),
                ("deleted", "DEL",   "CARVE_ACC", self._toggle_deleted_only, "Click to toggle Deleted-only view"),
                ("dbs",     "DB",    "ACCENT3",   self._show_db_health, "Click to open DB Health diagnostics"),
            ]
            for idx, (kid, short_lbl, color_key, cmd, tip) in enumerate(kpi_defs):
                pill = self._reg(
                    tk.Frame(kpi_strip, bg=t["HDR_PILL_BG"], highlightthickness=1, highlightbackground=t["BORDER"], cursor="hand2"),
                    "hdr_pill_bg",
                )
                pill.pack(side="left", padx=(0 if idx == 0 else 4, 0), pady=1)
                dot = tk.Frame(pill, bg=t[color_key], width=3)
                dot.pack(side="left", fill="y")
                inner = tk.Frame(pill, bg=t["HDR_PILL_BG"], padx=6, pady=2)
                inner.pack(side="left")
                lbl_t = tk.Label(inner, text=short_lbl, font=(self._ui_font, 7, "bold"), fg=t["TEXT2"], bg=t["HDR_PILL_BG"])
                lbl_t.pack(side="left", padx=(0, 3))
                val_var = tk.StringVar(value="0")
                sub_var = tk.StringVar(value="")
                lbl_v = tk.Label(inner, textvariable=val_var, font=(self._mono, 8, "bold"), fg=t["TEXT"], bg=t["HDR_PILL_BG"])
                lbl_v.pack(side="left")
                for w in (pill, dot, inner, lbl_t, lbl_v):
                    w.bind("<Button-1>", lambda _, fn=cmd: fn())
                _HoverTooltip(pill, lambda sv=sub_var, tp=tip: (sv.get() + "\n" + tp) if sv.get() else tp, lambda: self.T)
                self._kpi_widgets[kid] = {
                    "card": pill, "bar": dot, "body": inner, "t": lbl_t, "v": lbl_v, "s": None,
                    "color_key": color_key, "val_var": val_var, "sub_var": sub_var,
                }
            self._update_kpi_cards()

            # Row Color Legend placed cleanly in the open header space
            self._reg(tk.Frame(hdr, bg=t["BORDER"], width=1), "border").pack(side="left", fill="y", padx=(4, 10), pady=4)
            legend = self._reg(tk.Frame(hdr, bg=t["HDR_BAR"]), "hdr_bar")
            legend.pack(side="left", fill="x", expand=True)
            legend_defs = [
                ("LIVE_SWATCH",  "Live",             "Standard active SQLite row"),
                ("DEL_SWATCH",   "Deleted (Carved)", "Recovered from freelist, freeblock, unallocated space, or stale WAL"),
                ("WAL_SWATCH",   "WAL",              "Replayed from SQLite -wal write-ahead log"),
                ("LOW_SWATCH",   "Low Conf.",        "Heuristic timestamp column (muted text)"),
                ("NOISE_SWATCH", "Audit Noise",      "Rows hidden by active noise filter (Audit Mode view)"),
            ]
            for skey, slbl, stip in legend_defs:
                item = self._reg(tk.Frame(legend, bg=t["HDR_BAR"]), "hdr_bar")
                item.pack(side="left", padx=(0, 10))
                sw = tk.Frame(item, bg=t[skey], width=10, height=10, highlightthickness=1, highlightbackground=t["GRID_LINE"])
                sw.pack(side="left", padx=(0, 4))
                sw.pack_propagate(False)
                self._legend_swatches.append((sw, skey))
                ll = self._reg(
                    tk.Label(item, text=slbl, font=(self._ui_font, 7), fg=t["HDR_DIM"], bg=t["HDR_BAR"]),
                    "hdr_dim",
                )
                ll.pack(side="left")
                _HoverTooltip(item, stip, lambda: self.T)

            # ── Bar 2: Unified Action Bar (fits cleanly at 1280px+ with zero clipping!) ──
            ctrl1 = self._reg(tk.Frame(self, bg=t["BG"], pady=3), "bg")
            ctrl1.pack(fill="x", padx=8)

            self._btn(ctrl1, "Open ZIP", self._open_zip, "btn_primary", padx=8, pady=3).pack(side="left", padx=(0, 3))
            self._btn(ctrl1, "Folder", self._open_folder, "btn_primary", padx=8, pady=3).pack(side="left", padx=(0, 3))
            self._btn(ctrl1, "DB", self._open_single_db, "btn_primary", padx=8, pady=3).pack(side="left", padx=(0, 3))
            self._btn(ctrl1, "Stop", self._stop_parse, "btn_warn", padx=7, pady=3).pack(side="left", padx=(0, 3))
            reparse_b = self._btn(ctrl1, "↻ Reparse", self._reparse, "btn_accent", padx=8, pady=3)
            reparse_b.pack(side="left")
            _HoverTooltip(reparse_b, "Re-read last source with updated Options (WAL / Carve / Row Cap)", lambda: self.T)

            self._reg(tk.Frame(ctrl1, bg=t["BORDER"], width=1), "border").pack(side="left", fill="y", padx=6, pady=2)

            exp_mb = tk.Menubutton(
                ctrl1, text="Export ▾", font=(self._ui_font, 8, "bold"),
                fg=t["EXPORT_HTML"], bg=t["BG3"], activebackground=t["BG_HOVER"],
                activeforeground=t["EXPORT_HTML"], relief="flat", bd=0,
                padx=8, pady=3, cursor="hand2",
                highlightthickness=1, highlightbackground=t["BORDER"],
            )
            self._reg(exp_mb, "btn_html")
            self._attach_hover(exp_mb, "btn_html")
            exp_menu = self._reg(
                tk.Menu(exp_mb, tearoff=0, bg=t["BG3"], fg=t["TEXT"],
                        activebackground=t["ACCENT"], activeforeground="#FFFFFF", font=(self._ui_font, 9)),
                "menu",
            )
            exp_menu.add_command(label="Timeline CSV (ms precision) + .audit.json…", command=self._export_csv)
            exp_menu.add_command(label="Timeline JSON + .audit.json…", command=self._export_json)
            exp_menu.add_command(label="Interactive HTML Forensic Report…", command=self._export_html)
            exp_menu.add_separator()
            exp_menu.add_command(label="Carved Deleted Records CSV…", command=self._export_carved_csv)
            exp_menu.add_command(label="Carved Deleted Records JSON…", command=self._export_carved_json)
            exp_menu.add_command(label="Diagnostics JSON…", command=self._export_diag_json)
            exp_mb.config(menu=exp_menu)
            exp_mb.pack(side="left", padx=(0, 3))

            self._btn(ctrl1, "", self._open_noise_dialog, "btn_noise", padx=8, pady=3, var=self._noise_btn_var).pack(side="left", padx=(0, 3))
            self._btn(ctrl1, "", self._open_recovery_dialog, "btn_carve", padx=8, pady=3, var=self._recovery_btn_var).pack(side="left", padx=(0, 3))
            self._btn(ctrl1, "", self._show_db_health, "btn_accent", padx=8, pady=3, var=self._health_btn_var).pack(side="left", padx=(0, 3))

            self._btn(ctrl1, "Chart", self._show_density, "btn_chart", padx=8, pady=3).pack(side="left", padx=(0, 3))

            # Case / Session menubutton
            sess_mb = tk.Menubutton(
                ctrl1, text="Session ▾", font=(self._ui_font, 8, "bold"),
                fg=t["TEXT"], bg=t["BG3"], activebackground=t["BG_HOVER"],
                activeforeground=t["ACCENT"], relief="flat", bd=0,
                padx=8, pady=3, cursor="hand2",
                highlightthickness=1, highlightbackground=t["BORDER"],
            )
            self._reg(sess_mb, "btn_neutral")
            self._attach_hover(sess_mb, "btn_neutral")
            sess_menu = self._reg(
                tk.Menu(sess_mb, tearoff=0, bg=t["BG3"], fg=t["TEXT"],
                        activebackground=t["ACCENT"], activeforeground="#FFFFFF", font=(self._ui_font, 9)),
                "menu",
            )
            sess_menu.add_command(label="Save session…  (Ctrl+S)", command=self._save_session)
            sess_menu.add_command(label="Load session…", command=self._load_session)
            sess_menu.add_separator()
            sess_menu.add_command(label="Evidence Source & SHA-256…", command=self._show_case_info)
            sess_menu.add_command(label="Device Artifact Report…", command=lambda: self._show_artifact_report(self.device_info) if self.device_info else messagebox.showinfo("No Report", "Load an extraction first."))
            sess_mb.config(menu=sess_menu)
            sess_mb.pack(side="left", padx=(0, 3))

            # Right side: Scan Options dropdown (eliminates right-edge clipping!)
            opt_mb = tk.Menubutton(
                ctrl1, text="⚙ Options ▾", font=(self._ui_font, 8, "bold"),
                fg=t["TEXT2"], bg=t["BG3"], activebackground=t["BG_HOVER"],
                activeforeground=t["ACCENT"], relief="flat", bd=0,
                padx=8, pady=3, cursor="hand2",
                highlightthickness=1, highlightbackground=t["BORDER"],
            )
            self._reg(opt_mb, "btn_subtle")
            self._attach_hover(opt_mb, "btn_subtle")
            opt_menu = self._reg(
                tk.Menu(opt_mb, tearoff=0, bg=t["BG3"], fg=t["TEXT"],
                        activebackground=t["ACCENT"], activeforeground="#FFFFFF", font=(self._ui_font, 9)),
                "menu",
            )
            opt_menu.add_checkbutton(label="WAL Replay (temp copy)", variable=self.replay_wal_var)
            opt_menu.add_checkbutton(label="Carve Deleted Records", variable=self.carve_deleted_var)
            opt_menu.add_checkbutton(label="Carve Raw Text Fragments", variable=self.carve_raw_frags_var)
            opt_menu.add_separator()
            cap_sub = self._reg(
                tk.Menu(opt_menu, tearoff=0, bg=t["BG3"], fg=t["TEXT"],
                        activebackground=t["ACCENT"], activeforeground="#FFFFFF", font=(self._ui_font, 9)),
                "menu",
            )
            for cap_lbl in ROW_CAP_OPTIONS.keys():
                cap_sub.add_radiobutton(label=cap_lbl, variable=self.row_cap_var, value=cap_lbl)
            opt_menu.add_cascade(label="Row Cap / Table", menu=cap_sub)
            opt_menu.add_separator()
            opt_menu.add_checkbutton(label="Protect Carved Deleted from Noise Filters", variable=self.protect_carved_var, command=self._apply_filter)
            opt_mb.config(menu=opt_menu)
            opt_mb.pack(side="right")
            _HoverTooltip(
                opt_mb,
                lambda: f"WAL Replay: {'ON' if self.replay_wal_var.get() else 'OFF'}  ·  "
                        f"Carve Deleted: {'ON' if self.carve_deleted_var.get() else 'OFF'}  ·  "
                        f"Raw Frags: {'ON' if self.carve_raw_frags_var.get() else 'OFF'}  ·  "
                        f"Cap: {self.row_cap_var.get()}\nApplies on next Open / Reparse.",
                lambda: self.T,
            )

            # ── Bar 3: Unified Search & Quick Filter Bar ──────────────────────
            ctrl2 = self._reg(tk.Frame(self, bg=t["BG"], pady=2), "bg")
            ctrl2.pack(fill="x", padx=8)

            self._reg(tk.Label(ctrl2, text="🔍", font=(self._ui_font, 8), fg=t["TEXT2"], bg=t["BG"]), "lbl_bg").pack(side="left")
            self.search_entry = self._reg(
                tk.Entry(
                    ctrl2, textvariable=self.search_var, font=(self._mono, 9),
                    bg=t["BG2"], fg=t["TEXT"], insertbackground=t["ACCENT"],
                    relief="flat", bd=0, width=28,
                    highlightthickness=1, highlightcolor=t["ACCENT"], highlightbackground=t["BORDER"],
                ),
                "entry",
            )
            self.search_entry.pack(side="left", padx=(3, 2), ipady=2)
            _HoverTooltip(self.search_entry, 'Supports quotes & -exclude (e.g. "meeting" -analytics) or toggle Rx (Regex)', lambda: self.T)
            self.search_var.trace_add("write", self._on_search_change)
            self.search_entry.bind("<Escape>", lambda _: self._clear_search())

            self._btn(ctrl2, "×", self._clear_search, "btn_subtle", padx=5, pady=1, font_size=8).pack(side="left", padx=(0, 2))
            rx_chk = self._reg(
                tk.Checkbutton(
                    ctrl2, text="Rx", variable=self.regex_var, command=self._apply_filter,
                    font=(self._ui_font, 7, "bold"), fg=t["TEXT2"], bg=t["BG"],
                    activebackground=t["BG"], selectcolor=t["BG3"],
                    highlightthickness=0, bd=0, activeforeground=t["TEXT"],
                ),
                "chk_bg",
            )
            rx_chk.pack(side="left", padx=(0, 4))
            _HoverTooltip(rx_chk, "Treat search text as a regular expression", lambda: self.T)

            self._reg(tk.Frame(ctrl2, bg=t["BORDER"], width=1), "border").pack(side="left", fill="y", padx=4, pady=2)

            self._reg(tk.Label(ctrl2, text="Noise:", font=(self._ui_font, 7, "bold"), fg=t["TEXT2"], bg=t["BG"]), "lbl_bg").pack(side="left")
            preset_cb = ttk.Combobox(
                ctrl2, textvariable=self.noise_preset_var,
                values=list(NOISE_PRESETS.keys()) + ["Custom"],
                state="readonly", width=9, font=(self._ui_font, 8),
            )
            preset_cb.pack(side="left", padx=(2, 5))
            preset_cb.bind("<<ComboboxSelected>>", self._on_preset_change)

            self._reg(tk.Label(ctrl2, text="State:", font=(self._ui_font, 7, "bold"), fg=t["TEXT2"], bg=t["BG"]), "lbl_bg").pack(side="left")
            st_cb = ttk.Combobox(
                ctrl2, textvariable=self.state_filter_var,
                values=["All", "Live", "WAL", "Deleted"],
                state="readonly", width=7, font=(self._ui_font, 8),
            )
            st_cb.pack(side="left", padx=(2, 5))
            st_cb.bind("<<ComboboxSelected>>", lambda _: self._apply_filter())

            self._reg(tk.Label(ctrl2, text="Conf:", font=(self._ui_font, 7, "bold"), fg=t["TEXT2"], bg=t["BG"]), "lbl_bg").pack(side="left")
            conf_cb = ttk.Combobox(
                ctrl2, textvariable=self.min_conf_var,
                values=["All", "High+Med", "High only"],
                state="readonly", width=9, font=(self._ui_font, 8),
            )
            conf_cb.pack(side="left", padx=(2, 5))
            conf_cb.bind("<<ComboboxSelected>>", lambda _: self._apply_filter())

            self._reg(tk.Label(ctrl2, text="App:", font=(self._ui_font, 7, "bold"), fg=t["TEXT2"], bg=t["BG"]), "lbl_bg").pack(side="left")
            self.app_combo_btn = self._reg(
                tk.Button(
                    ctrl2, textvariable=self._app_btn_var,
                    font=(self._ui_font, 8), fg=t["TEXT"], bg=t["BG2"],
                    activebackground=t["BG3"], relief="flat", bd=0,
                    anchor="w", padx=6, pady=2, cursor="hand2",
                    highlightthickness=1, highlightbackground=t["BORDER"],
                    highlightcolor=t["ACCENT"], width=14,
                    command=self._open_app_picker,
                ),
                "btn_picker",
            )
            self.app_combo_btn.pack(side="left", padx=(2, 6))

            cnt_chk = self._reg(
                tk.Checkbutton(
                    ctrl2, text="Content", variable=self.content_only_var, command=self._apply_filter,
                    font=(self._ui_font, 7), fg=t["TEXT2"], bg=t["BG"],
                    activebackground=t["BG"], selectcolor=t["BG3"],
                    highlightthickness=0, bd=0, activeforeground=t["TEXT"],
                ),
                "chk_bg",
            )
            cnt_chk.pack(side="left", padx=(0, 3))
            _HoverTooltip(cnt_chk, "Show only rows that contain extracted message/URL/title content", lambda: self.T)

            aud_chk = self._reg(
                tk.Checkbutton(
                    ctrl2, text="Audit", variable=self.audit_noise_var, command=self._apply_filter,
                    font=(self._ui_font, 7), fg=t["TEXT2"], bg=t["BG"],
                    activebackground=t["BG"], selectcolor=t["BG3"],
                    highlightthickness=0, bd=0, activeforeground=t["TEXT"],
                ),
                "chk_bg",
            )
            aud_chk.pack(side="left", padx=(0, 4))
            _HoverTooltip(aud_chk, "Audit Mode: show ONLY events suppressed by the active Noise Filter", lambda: self.T)

            self._btn(ctrl2, "Reset", self._reset_all_filters, "btn_subtle", padx=7, pady=2, font_size=7).pack(side="right")
            self._dates_toggle_btn = self._btn(
                ctrl2, "", self._toggle_date_bar, "btn_neutral", padx=7, pady=2, font_size=7, var=self._dates_btn_var
            )
            self._dates_toggle_btn.pack(side="right", padx=(0, 4))

            # ── Collapsible Date Range & Timezone Bar (HIDDEN by default!) ────
            dr = self._reg(tk.Frame(self, bg=t["BG3"], pady=4), "bg3")
            self._date_bar = dr

            self.tz_combo = ttk.Combobox(
                dr, textvariable=self.tz_var, values=list(TZ_OPTIONS.keys()),
                state="readonly", width=15, font=(self._ui_font, 8),
            )
            self.tz_combo.pack(side="right", padx=(0, 8))
            self._reg(tk.Label(dr, text="TZ:", font=(self._ui_font, 8, "bold"), fg=t["ACCENT2"], bg=t["BG3"]), "lbl_bg3_ok").pack(side="right", padx=(0, 4))
            self.tz_combo.bind("<<ComboboxSelected>>", lambda _: self._on_tz_change())

            self._btn(dr, "Setup Date", self._filter_from_setup_date, "btn_ok", padx=7, pady=1, font_size=8).pack(side="right", padx=(0, 6))

            self._reg(tk.Label(dr, textvariable=self._from_lbl_var, font=(self._ui_font, 8, "bold"), fg=t["TEXT2"], bg=t["BG3"]), "lbl_bg3").pack(side="left", padx=(8, 0))
            self._reg(
                tk.Entry(
                    dr, textvariable=self.date_from_var, font=(self._mono, 8),
                    bg=t["BG2"], fg=t["TEXT"], insertbackground=t["ACCENT"],
                    relief="flat", bd=0, width=19,
                    highlightthickness=1, highlightcolor=t["ACCENT"], highlightbackground=t["BORDER"],
                ),
                "entry",
            ).pack(side="left", padx=(4, 2), ipady=2)
            self._btn(dr, "📅", lambda: self._pick_date(self.date_from_var), "btn_subtle", padx=5, pady=1, font_size=8).pack(side="left", padx=(0, 6))

            self._reg(tk.Label(dr, textvariable=self._to_lbl_var, font=(self._ui_font, 8, "bold"), fg=t["TEXT2"], bg=t["BG3"]), "lbl_bg3").pack(side="left")
            self._reg(
                tk.Entry(
                    dr, textvariable=self.date_to_var, font=(self._mono, 8),
                    bg=t["BG2"], fg=t["TEXT"], insertbackground=t["ACCENT"],
                    relief="flat", bd=0, width=19,
                    highlightthickness=1, highlightcolor=t["ACCENT"], highlightbackground=t["BORDER"],
                ),
                "entry",
            ).pack(side="left", padx=(4, 2), ipady=2)
            self._btn(dr, "📅", lambda: self._pick_date(self.date_to_var), "btn_subtle", padx=5, pady=1, font_size=8).pack(side="left", padx=(0, 6))

            self._btn(dr, "Apply", self._apply_filter, "btn_ok", padx=8, pady=1, font_size=8).pack(side="left", padx=(0, 3))
            self._btn(dr, "Clear", self._clear_range, "btn_subtle", padx=7, pady=1, font_size=8).pack(side="left", padx=(0, 8))
            for lbl, days in (("1d", 1), ("7d", 7), ("30d", 30), ("1y", 365)):
                self._btn(dr, lbl, lambda d=days: self._quick_range(d), "btn_subtle", padx=6, pady=1, font_size=8).pack(side="left", padx=(0, 2))

            # ── Auto-Hidden Active Filter Chips Bar (0px when empty!) ─────────
            self._chip_bar = self._reg(tk.Frame(self, bg=t["BG"]), "bg")
            self._chip_bar_visible = False

            # ── Status Bar (natural height -> zero bottom clipping on HiDPI!) ─
            sb = self._reg(tk.Frame(self, bg=t["BG3"], pady=3), "bg3")
            sb.pack(fill="x", side="bottom")
            self._reg(tk.Label(sb, textvariable=self._count_var, font=(self._mono, 8, "bold"), fg=t["ACCENT"], bg=t["BG3"]), "lbl_bg3_accent").pack(side="right", padx=(6, 10))
            self._reg(tk.Label(sb, textvariable=self._elapsed_var, font=(self._mono, 8), fg=t["ACCENT2"], bg=t["BG3"]), "lbl_bg3_ok").pack(side="right", padx=(6, 8))
            self._reg(tk.Label(sb, textvariable=self._source_pill_var, font=(self._ui_font, 7), fg=t["TEXT2"], bg=t["BG3"]), "lbl_bg3").pack(side="right", padx=(6, 8))
            self._reg(tk.Frame(sb, bg=t["BORDER"], width=1), "border").pack(side="right", fill="y", pady=2)
            self._reg(tk.Label(sb, textvariable=self._status_var, font=(self._ui_font, 8), fg=t["TEXT2"], bg=t["BG3"], anchor="w"), "lbl_bg3").pack(side="left", padx=10, fill="x", expand=True)

            self.progress = ttk.Progressbar(self, variable=self._progress_var, maximum=100, style="TProgressbar", mode="indeterminate")
            self.progress.pack(fill="x", side="bottom")
            self.progress.pack_forget()

            # ── Main Panes ────────────────────────────────────────────────────
            pane = self._reg(tk.PanedWindow(self, orient="horizontal", bg=t["BG"], sashwidth=4, sashrelief="flat"), "pane")
            pane.pack(fill="both", expand=True, padx=8, pady=(2, 2))
            self._h_pane = pane

            # Left Sidebar: App Breakdown (grid-aligned so names NEVER overlap counts/bars!)
            self._left_panel_visible = True
            self._left_panel_width = max(206, int(214 * min(1.25, self._dpi_scale)))
            left = self._reg(tk.Frame(pane, bg=t["BG2"], width=self._left_panel_width), "bg2")
            left.pack_propagate(False)
            pane.add(left, minsize=170)
            self._left_frame = left

            lh = self._reg(tk.Frame(left, bg=t["BG2"]), "bg2")
            lh.pack(fill="x", padx=8, pady=(6, 2))
            self._reg(tk.Label(lh, text="APP BREAKDOWN", font=(self._ui_font, 7, "bold"), fg=t["ACCENT"], bg=t["BG2"]), "lbl_bg2_accent").pack(side="left")

            sf_box = self._reg(tk.Frame(left, bg=t["BG2"]), "bg2")
            sf_box.pack(fill="x", padx=6, pady=(0, 3))
            self._sidebar_filter_entry = self._reg(
                tk.Entry(
                    sf_box, textvariable=self.app_sidebar_filter_var, font=(self._ui_font, 8),
                    bg=t["BG2"], fg=t["TEXT"], insertbackground=t["ACCENT"],
                    relief="flat", bd=0,
                    highlightthickness=1, highlightbackground=t["BORDER"], highlightcolor=t["ACCENT"],
                ),
                "entry",
            )
            self._sidebar_filter_entry.pack(fill="x", ipady=2)
            _HoverTooltip(self._sidebar_filter_entry, "Filter apps (click app to isolate, right-click for menu)", lambda: self.T)
            self.app_sidebar_filter_var.trace_add("write", self._on_sidebar_filter_change)

            sc_frame = self._reg(tk.Frame(left, bg=t["BG2"]), "bg2")
            sc_frame.pack(fill="both", expand=True, padx=3, pady=(0, 3))
            self.stats_canvas = self._reg(tk.Canvas(sc_frame, bg=t["BG2"], highlightthickness=0), "canvas_bg2")
            stats_vsb = ttk.Scrollbar(sc_frame, orient="vertical", command=self.stats_canvas.yview)
            self.stats_frame = self._reg(tk.Frame(self.stats_canvas, bg=t["BG2"]), "bg2")
            self.stats_frame.bind("<Configure>", lambda _: self.stats_canvas.configure(scrollregion=self.stats_canvas.bbox("all")))
            self._stats_win = self.stats_canvas.create_window((0, 0), window=self.stats_frame, anchor="nw")
            self.stats_canvas.bind("<Configure>", lambda e: self.stats_canvas.itemconfig(self._stats_win, width=e.width))
            self.stats_canvas.configure(yscrollcommand=stats_vsb.set)
            stats_vsb.pack(side="right", fill="y")
            self.stats_canvas.pack(side="left", fill="both", expand=True)
            _bind_mousewheel(sc_frame, self.stats_canvas)

            # Right Panel: vertical split [Table | compact Detail Notebook]
            vpane = self._reg(tk.PanedWindow(pane, orient="vertical", bg=t["BG"], sashwidth=4, sashrelief="flat"), "pane")
            pane.add(vpane, minsize=650)
            self._v_pane = vpane

            tbl = self._reg(tk.Frame(vpane, bg=t["BG"]), "bg")
            vpane.add(tbl, minsize=280, stretch="always")

            # Slim table toolbar (natural height, zero clipping)
            tbar = self._reg(tk.Frame(tbl, bg=t["BG3"], pady=2), "bg3")
            tbar.pack(fill="x", side="top")
            self._tbl_toolbar = tbar

            self._left_toggle_btn = self._btn(tbar, "◀ Apps", self._toggle_left_panel, "btn_subtle", padx=6, pady=1, font_size=7)
            self._left_toggle_btn.pack(side="left", padx=(3, 2))
            col_mb = tk.Menubutton(
                tbar, text="Columns ▾", font=(self._ui_font, 7, "bold"),
                fg=t["TEXT2"], bg=t["BG3"], activebackground=t["BG_HOVER"], activeforeground=t["ACCENT"],
                relief="flat", bd=0, padx=6, pady=1, cursor="hand2", highlightthickness=0,
            )
            self._reg(col_mb, "btn_subtle")
            col_menu = self._reg(
                tk.Menu(col_mb, tearoff=0, bg=t["BG3"], fg=t["TEXT"],
                        activebackground=t["ACCENT"], activeforeground="#FFFFFF", font=(self._ui_font, 8)),
                "menu",
            )
            for cid, lbl, _, _ in ALL_COLUMNS:
                if cid == "datetime":
                    continue
                col_menu.add_checkbutton(label=lbl, variable=self.col_visible[cid], command=self._apply_column_visibility)
            col_mb.config(menu=col_menu)
            col_mb.pack(side="left", padx=(3, 4))

            # Vertical column-separator toggle (ON by default!)
            lines_chk = self._reg(
                tk.Checkbutton(
                    tbar, text="│ Grid Lines", variable=self.show_col_lines_var, command=self._update_col_lines,
                    font=(self._ui_font, 7, "bold"), fg=t["TEXT"], bg=t["BG3"],
                    activebackground=t["BG3"], selectcolor=t["BG2"],
                    highlightthickness=0, bd=0, activeforeground=t["TEXT"],
                ),
                "lbl_bg3_accent",
            )
            lines_chk.pack(side="left", padx=(0, 6))
            _HoverTooltip(lines_chk, "Toggle vertical separator lines between columns", lambda: self.T)

            self._det_toggle_btn = self._btn(tbar, "▼ Detail", self._toggle_detail_panel, "btn_subtle", padx=6, pady=1, font_size=7)
            self._det_toggle_btn.pack(side="right", padx=(0, 3))

            self._btn(tbar, "▶", lambda: self._change_page(1), "btn_subtle", padx=5, pady=1, font_size=7).pack(side="right", padx=(1, 5))
            self._reg(tk.Label(tbar, textvariable=self._page_info_var, font=(self._mono, 7), fg=t["TEXT2"], bg=t["BG3"]), "lbl_bg3").pack(side="right", padx=3)
            self._btn(tbar, "◀", lambda: self._change_page(-1), "btn_subtle", padx=5, pady=1, font_size=7).pack(side="right", padx=(3, 1))
            pg_cb = ttk.Combobox(
                tbar, textvariable=self._page_size_var,
                values=["2,500", "5,000", "10,000", "All"],
                state="readonly", width=7, font=(self._ui_font, 7),
            )
            pg_cb.pack(side="right", padx=(2, 2))
            pg_cb.bind("<<ComboboxSelected>>", lambda _: (setattr(self, "_current_page", 0), self._populate_tree_chunked(self.filtered_events)))
            self._reg(tk.Label(tbar, text="Rows/pg:", font=(self._ui_font, 7), fg=t["TEXT2"], bg=t["BG3"]), "lbl_bg3").pack(side="right")

            col_ids = tuple(cid for cid, _, _, _ in ALL_COLUMNS) + (_PAD_COL,)
            vsb2 = ttk.Scrollbar(tbl, orient="vertical")
            hsb2 = ttk.Scrollbar(tbl, orient="horizontal")
            self._hsb = hsb2
            self.tree = ttk.Treeview(
                tbl, columns=col_ids, show="headings",
                yscrollcommand=vsb2.set, xscrollcommand=self._on_tree_xscroll, selectmode="browse",
            )
            vsb2.config(command=self.tree.yview)
            hsb2.config(command=self._on_hsb_command)
            for cid, lbl, w, _ in ALL_COLUMNS:
                self.tree.heading(cid, text=lbl, command=lambda c=cid: self._sort_by(c))
                cw = self._compute_col_width(cid, w)
                self.tree.column(cid, width=cw, minwidth=64 if cid == "content" else 42, stretch=False)
            # Trailing spacer column so the last real column's right border is always
            # draggable past the viewport edge (activating smooth horizontal scroll).
            self.tree.heading(_PAD_COL, text="")
            self.tree.column(_PAD_COL, width=28, minwidth=20, stretch=True)
            self._apply_column_visibility()
            self._configure_tree_tags()
            self._update_sort_headings()

            vsb2.pack(side="right", fill="y")
            hsb2.pack(side="bottom", fill="x")
            self.tree.pack(fill="both", expand=True)

            self.tree.bind("<<TreeviewSelect>>", self._on_select)
            self.tree.bind("<Double-1>", self._on_tree_double_click)
            self.tree.bind("<Return>", self._on_double_click)
            self.tree.bind("<Button-3>", self._on_right_click)
            self.tree.bind("<Control-c>", lambda _: self._copy_content())
            self.tree.bind("<Configure>", lambda _: self._schedule_col_lines())
            self.tree.bind("<B1-Motion>", lambda _: self._schedule_col_lines(), add="+")
            self.tree.bind("<ButtonRelease-1>", lambda _: self._schedule_col_lines(), add="+")
            self.tree.bind("<Shift-MouseWheel>", lambda _: self._schedule_col_lines(), add="+")
            self.tree.bind("<KeyRelease-Left>", lambda _: self._schedule_col_lines(), add="+")
            self.tree.bind("<KeyRelease-Right>", lambda _: self._schedule_col_lines(), add="+")

            # Context menu
            self._ctx = self._reg(
                tk.Menu(self, tearoff=0, bg=t["BG3"], fg=t["TEXT"],
                        activebackground=t["ACCENT"], activeforeground="#FFFFFF", font=(self._ui_font, 9)),
                "menu",
            )
            self._ctx.add_command(label="◷  Show ±5 min around event", command=self._filter_around_event)
            self._ctx.add_command(label="👁  Full Row / Carved Inspector  (Enter)", command=self._on_double_click)
            self._ctx.add_separator()
            self._ctx.add_command(label="📋  Copy content", command=self._copy_content)
            self._ctx.add_command(label="📋  Copy timestamp", command=self._copy_timestamp)
            self._ctx.add_command(label="📋  Copy row JSON", command=self._copy_row_json)
            self._ctx.add_separator()
            self._ctx.add_command(label="🔍  Isolate this app", command=self._ctx_filter_app)
            self._ctx.add_command(label="🚫  Exclude this app", command=self._ctx_exclude_app)
            self._ctx.add_command(label="🚫  Exclude this table", command=self._ctx_exclude_table)
            self._ctx.add_command(label="🧹  Add table as custom noise rule", command=self._ctx_add_noise_table)
            self._ctx.add_separator()
            self._ctx.add_command(label="☠  Carve deleted records from THIS DB", command=self._ctx_carve_this_db)

            # Compact 2-Tab Detail Strip (default ~15% viewport height so table dominates!)
            det = self._reg(tk.Frame(vpane, bg=t["BG3"]), "bg3")
            vpane.add(det, minsize=92, stretch="never")
            self._det_frame = det
            self._det_visible = True

            dh = self._reg(tk.Frame(det, bg=t["BG3"]), "bg3")
            dh.pack(fill="x", padx=6, pady=(2, 0))
            self._btn(dh, "Full Row", self._on_double_click, "btn_primary", padx=6, pady=0, font_size=7).pack(side="right", padx=(3, 0))
            self._btn(dh, "±5m", self._filter_around_event, "btn_subtle", padx=6, pady=0, font_size=7).pack(side="right", padx=(3, 0))
            self._btn(dh, "Copy", self._copy_detail_all, "btn_subtle", padx=6, pady=0, font_size=7).pack(side="right", padx=(3, 0))

            self.det_nb = ttk.Notebook(det)
            self.det_nb.pack(fill="both", expand=True, padx=6, pady=(0, 2))

            tab1 = self._reg(tk.Frame(self.det_nb, bg=t["BG3"]), "bg3")
            self.det_nb.add(tab1, text="Detail")
            dvsb = ttk.Scrollbar(tab1, orient="vertical")
            self.detail_text = self._reg(
                tk.Text(
                    tab1, font=(self._mono, 9), fg=t["TEXT"], bg=t["BG3"],
                    relief="flat", bd=0, wrap="word", height=3,
                    yscrollcommand=dvsb.set, state="disabled", highlightthickness=0,
                ),
                "text_detail",
            )
            dvsb.config(command=self.detail_text.yview)
            dvsb.pack(side="right", fill="y")
            self.detail_text.pack(fill="both", expand=True)

            tab2 = self._reg(tk.Frame(self.det_nb, bg=t["BG2"]), "bg2")
            self.det_nb.add(tab2, text="Hex Dump")
            hvsb = ttk.Scrollbar(tab2, orient="vertical")
            self.hex_text = self._reg(
                tk.Text(
                    tab2, font=(self._mono, 8), fg=t["TEXT"], bg=t["BG2"],
                    relief="flat", bd=0, wrap="none", height=3, yscrollcommand=hvsb.set,
                    state="disabled", highlightthickness=0,
                ),
                "text_hex",
            )
            hvsb.config(command=self.hex_text.yview)
            hvsb.pack(side="right", fill="y")
            self.hex_text.pack(fill="both", expand=True)

            self._configure_detail_tags()
            self.after(120, self._init_default_sash)

        def _bind_shortcuts(self):
            self.bind_all("<Control-f>", lambda _: (self.search_entry.focus_set(), self.search_entry.select_range(0, "end")))
            self.bind_all("<Control-s>", lambda _: self._save_session())
            self.bind_all("<Control-d>", lambda _: self._toggle_deleted_only())
            self.bind_all("<Control-t>", lambda _: self._cycle_theme())
            self.bind_all("<Control-Shift-N>", lambda _: self._open_noise_dialog())

        # ── Default Sash & Vertical Column Lines ──────────────────────────────

        def _init_default_sash(self):
            """Give the timeline table ~80% of vertical space on initial render."""
            if self._sash_initialized or not self._det_visible:
                return
            try:
                vh = self._v_pane.winfo_height()
                if vh < 250:
                    self.after(80, self._init_default_sash)
                    return
                det_h = max(96, min(124, int(vh * 0.16)))
                self._v_pane.sash_place(0, 0, max(240, vh - det_h))
                self._sash_initialized = True
                self._schedule_col_lines()
            except Exception:
                pass

        def _on_tree_xscroll(self, first: str, last: str):
            self._hsb.set(first, last)
            self._schedule_col_lines()

        def _on_hsb_command(self, *args):
            self.tree.xview(*args)
            self._schedule_col_lines()

        def _schedule_col_lines(self):
            if self._col_lines_after_id is not None:
                return
            try:
                self._col_lines_after_id = self.after_idle(self._update_col_lines)
            except Exception:
                self._col_lines_after_id = None

        def _recolor_col_lines(self):
            color = self.T.get("GRID_LINE", self.T["BORDER"])
            for ln in self._col_line_frames:
                try:
                    ln.config(bg=color)
                except tk.TclError:
                    pass

        def _measure_heading_height(self, tree_h: int) -> int:
            for y in (12, 18, 22, 26, 30, 34, 40, 46):
                if y >= tree_h:
                    break
                if self.tree.identify_region(16, y) != "heading":
                    self._heading_h_est = y
                    return y
            return min(tree_h, self._heading_h_est)

        def _update_col_lines(self):
            """Draw continuous 1px vertical separator lines between visible Treeview columns."""
            self._col_lines_after_id = None
            if not self.show_col_lines_var.get():
                for ln in self._col_line_frames:
                    ln.place_forget()
                return
            try:
                tree_w = self.tree.winfo_width()
                tree_h = self.tree.winfo_height()
            except tk.TclError:
                return
            if tree_w < 30 or tree_h < 30:
                return

            display = [cid for cid, _, _, _ in ALL_COLUMNS if self.col_visible[cid].get()]
            if not display:
                for ln in self._col_line_frames:
                    ln.place_forget()
                return

            heading_h = self._measure_heading_height(tree_h)
            line_h = max(0, tree_h - heading_h)
            color = self.T.get("GRID_LINE", self.T["BORDER"])

            # Exact pixel right-edges directly from Tk via bbox() on a visible row,
            # drawing lines after EVERY real visible column (including the rightmost
            # real column right before the _pad spacer).
            xs: list[int] = []
            vis_row = self.tree.identify_row(min(tree_h - 4, heading_h + 6))
            if not vis_row:
                children = self.tree.get_children()
                if children:
                    vis_row = children[0]

            used_bbox = False
            if vis_row:
                for cid in display:
                    b = self.tree.bbox(vis_row, cid)
                    if b:
                        used_bbox = True
                        x_sep = b[0] + b[2] - 1
                        if 1 <= x_sep < tree_w - 1:
                            xs.append(x_sep)

            # Empty table fallback: compute from real column widths + xview() offset
            if not used_bbox and not vis_row:
                all_disp_w = [int(self.tree.column(c, "width")) for c in display]
                pad_w = max(int(self.tree.column(_PAD_COL, "width")), 0)
                total_w = max(1, sum(all_disp_w) + pad_w)
                try:
                    scroll_px = round(self.tree.xview()[0] * total_w)
                except Exception:
                    scroll_px = 0
                cum = 0
                for w_c in all_disp_w:
                    cum += w_c
                    x_sep = cum - scroll_px - 1
                    if 1 <= x_sep < tree_w - 1:
                        xs.append(x_sep)

            # Ensure enough reusable 1px Frame dividers exist
            while len(self._col_line_frames) < len(xs):
                fr = tk.Frame(self.tree, bg=color, width=1, bd=0, highlightthickness=0)
                self._col_line_frames.append(fr)

            for i, x_sep in enumerate(xs):
                fr = self._col_line_frames[i]
                fr.config(bg=color)
                fr.place(x=x_sep, y=heading_h, width=1, height=line_h)
                fr.lift()

            for i in range(len(xs), len(self._col_line_frames)):
                self._col_line_frames[i].place_forget()

        # ── Collapsible Date Bar & Inline Header Pills ────────────────────────

        def _toggle_date_bar(self):
            if self._date_bar_visible:
                self._date_bar.pack_forget()
                self._date_bar_visible = False
            else:
                self._date_bar.pack(fill="x", padx=8, pady=(0, 2), before=self._h_pane)
                self._date_bar_visible = True
            self._update_dates_btn_label()

        def _update_dates_btn_label(self):
            tz_s = tz_short_label(self.tz_var.get())
            arrow = "▾" if self._date_bar_visible else "▸"
            active = bool(self.date_from_var.get().strip() or self.date_to_var.get().strip())
            self._dates_btn_var.set(f"{arrow} Dates ({tz_s}){' •' if active else ''}")

        def _style_kpi_cards(self):
            t = self.T
            for info in self._kpi_widgets.values():
                info["card"].config(bg=t["HDR_PILL_BG"], highlightbackground=t["BORDER"])
                info["bar"].config(bg=t[info["color_key"]])
                info["body"].config(bg=t["HDR_PILL_BG"])
                info["t"].config(bg=t["HDR_PILL_BG"], fg=t["TEXT2"])
                info["v"].config(bg=t["HDR_PILL_BG"], fg=t["TEXT"])

        def _update_kpi_cards(self):
            if not self._kpi_widgets:
                return
            tot = len(self.events)
            vis = len(self.filtered_events)
            n_del_ts = sum(1 for e in self.events if e.get("record_state") == "Deleted")
            n_del_fr = self.diagnostics.get("carved_frag_count", 0)
            n_noise = sum(1 for e in self.events if e.get("is_noise"))
            n_wal = len(self.diagnostics.get("wal_replayed", []))
            n_dbs = self.diagnostics.get("total_dbs_scanned", 0)
            n_enc = len(self.diagnostics.get("encrypted_or_invalid", []))
            n_sd = len(self.diagnostics.get("secure_delete_dbs", []))

            self._kpi_widgets["total"]["val_var"].set(f"{tot:,}")
            self._kpi_widgets["total"]["sub_var"].set(f"Total parsed: {tot:,} across {len(self.active_apps)} app(s)")

            pct = (vis * 100.0 / tot) if tot else 0.0
            self._kpi_widgets["visible"]["val_var"].set(f"{vis:,}" + (f" ({pct:.0f}%)" if tot else ""))
            self._kpi_widgets["visible"]["sub_var"].set(f"Visible rows: {vis:,} / {tot:,} ({pct:.1f}%)")

            clean_n = tot - n_noise
            self._kpi_widgets["noise"]["val_var"].set(f"{n_noise:,}")
            self._kpi_widgets["noise"]["sub_var"].set(
                f"Non-noise: {clean_n:,}  |  Tagged noise: {n_noise:,}\nPreset: {self.noise_preset_var.get()} ({len(self.hidden_noise_tags)} rules active)"
            )

            self._kpi_widgets["deleted"]["val_var"].set(f"{n_del_ts:,}")
            self._kpi_widgets["deleted"]["sub_var"].set(f"Deleted carved (TS): {n_del_ts:,}\nFragments (no TS): {n_del_fr:,}")

            self._kpi_widgets["dbs"]["val_var"].set(f"{n_dbs}/{n_wal}W")
            warn_parts = [f"{n_dbs} DBs, {n_wal} WAL replayed"]
            if n_enc:
                warn_parts.append(f"{n_enc} encrypted/error")
            if n_sd:
                warn_parts.append(f"{n_sd} zero-wiped")
            self._kpi_widgets["dbs"]["sub_var"].set("\n".join(warn_parts))


        # ── Panel & Column Helpers ────────────────────────────────────────────

        def _toggle_left_panel(self):
            if self._left_panel_visible:
                self._left_panel_width = self._left_frame.winfo_width() or self._left_panel_width
                self._h_pane.forget(self._left_frame)
                self._left_toggle_btn.config(text="▶ Apps")
                self._left_panel_visible = False
                self._schedule_col_lines()
            else:
                self._h_pane.add(self._left_frame, minsize=170, before=self._v_pane)
                self._left_frame.config(width=self._left_panel_width)
                self._left_toggle_btn.config(text="◀ Apps")
                self._left_panel_visible = True
                self._schedule_col_lines()

        def _toggle_detail_panel(self):
            if self._det_visible:
                self._v_pane.forget(self._det_frame)
                self._det_toggle_btn.config(text="▲ Detail")
                self._det_visible = False
            else:
                self._v_pane.add(self._det_frame, minsize=92, stretch="never")
                self._det_toggle_btn.config(text="▼ Detail")
                self._det_visible = True
                self._sash_initialized = False
                self.after_idle(self._init_default_sash)
            self._schedule_col_lines()

        def _apply_column_visibility(self):
            display = [cid for cid, _, _, _ in ALL_COLUMNS if self.col_visible[cid].get()]
            self.tree.config(displaycolumns=display + [_PAD_COL])
            self._schedule_col_lines()

        def _update_sort_headings(self):
            tz_short = tz_short_label(self.tz_var.get())
            arrow = " ▲" if self.sort_asc else " ▼"
            for cid, base_lbl, _, _ in ALL_COLUMNS:
                lbl = f"Timestamp ({tz_short})" if cid == "datetime" else base_lbl
                if cid == self.sort_col:
                    lbl += arrow
                self.tree.heading(cid, text=lbl, command=lambda c=cid: self._sort_by(c))

        # ── Filter Chips Bar ──────────────────────────────────────────────────

        def _render_filter_chips(self):
            for w in self._chip_bar.winfo_children():
                w.destroy()
            t = self.T
            chips: list[tuple[str, callable, str]] = []

            if self.audit_noise_var.get():
                chips.append(("⚠ AUDIT: HIDDEN NOISE ONLY", lambda: (self.audit_noise_var.set(False), self._apply_filter()), t["NOISE_ACC"]))
            if self.hidden_noise_tags:
                chips.append((f"Noise: {self.noise_preset_var.get()} (-{len(self.hidden_noise_tags)} types)", self._clear_noise_filters, t["NOISE_ACC"]))
            if self.state_filter_var.get() != "All":
                chips.append((f"State: {self.state_filter_var.get()}", lambda: (self.state_filter_var.set("All"), self._apply_filter()), t["CARVE_ACC"] if self.state_filter_var.get() == "Deleted" else t["ACCENT"]))
            if self.selected_apps:
                lbl = f"App: {next(iter(self.selected_apps))}" if len(self.selected_apps) == 1 else f"Apps: {len(self.selected_apps)}"
                chips.append((lbl, lambda: (self.selected_apps.clear(), self._update_app_btn_label(), self._apply_filter()), t["CHIP_FG"]))
            if self.excluded_apps:
                chips.append((f"Excl. apps: {len(self.excluded_apps)}", lambda: (self.excluded_apps.clear(), self._apply_filter()), t["WARN"]))
            if self.excluded_tables:
                chips.append((f"Excl. tables: {len(self.excluded_tables)}", lambda: (self.excluded_tables.clear(), self._apply_filter()), t["WARN"]))
            if self.date_from_var.get().strip():
                chips.append((f"From: {self.date_from_var.get().strip()}", lambda: (self.date_from_var.set(""), self._apply_filter()), t["CHIP_FG"]))
            if self.date_to_var.get().strip():
                chips.append((f"To: {self.date_to_var.get().strip()}", lambda: (self.date_to_var.set(""), self._apply_filter()), t["CHIP_FG"]))
            if self.content_only_var.get():
                chips.append(("Content only", lambda: (self.content_only_var.set(False), self._apply_filter()), t["CHIP_FG"]))
            if self.min_conf_var.get() != "All":
                chips.append((f"Conf: {self.min_conf_var.get()}", lambda: (self.min_conf_var.set("All"), self._apply_filter()), t["CHIP_FG"]))
            if self.search_var.get().strip():
                q = self.search_var.get().strip()
                qd = q if len(q) <= 22 else q[:19] + "…"
                chips.append((f'{"Regex" if self.regex_var.get() else "Search"}: "{qd}"', self._clear_search, t["CHIP_FG"]))

            self._update_dates_btn_label()
            if not chips:
                if self._chip_bar_visible:
                    self._chip_bar.pack_forget()
                    self._chip_bar_visible = False
                return

            if not self._chip_bar_visible:
                self._chip_bar.pack(fill="x", padx=8, pady=(0, 2), before=self._h_pane)
                self._chip_bar_visible = True

            for text, rm_cmd, fg_c in chips:
                tk.Button(
                    self._chip_bar, text=f"{text}  ×", command=rm_cmd,
                    font=(self._ui_font, 7, "bold"), fg=fg_c, bg=t["CHIP_BG"],
                    activebackground=t["BG_HOVER"], activeforeground=t["TEXT"],
                    relief="flat", bd=0, padx=7, pady=1, cursor="hand2",
                ).pack(side="left", padx=(0, 4), pady=1)

        # ── Elapsed Ticker ────────────────────────────────────────────────────

        def _start_elapsed_ticker(self):
            self._parse_start_time = time.monotonic()
            self._tick_elapsed()

        def _tick_elapsed(self):
            if not self.loading or self._parse_start_time is None:
                return
            el = time.monotonic() - self._parse_start_time
            m, s = divmod(int(el), 60)
            h, m = divmod(m, 60)
            es = f"{h}h {m:02d}m {s:02d}s" if h else (f"{m}m {s:02d}s" if m else f"{s}s")
            self._elapsed_var.set(f"⏱ {es}")
            self._timer_after_id = self.after(1000, self._tick_elapsed)

        def _stop_elapsed_ticker(self):
            if self._timer_after_id:
                try:
                    self.after_cancel(self._timer_after_id)
                except Exception:
                    pass
                self._timer_after_id = None
            if self._parse_start_time is not None:
                el = time.monotonic() - self._parse_start_time
                m, s = divmod(int(el), 60)
                h, m = divmod(m, 60)
                self._elapsed_var.set(f"⏱ {h}h {m:02d}m {s:02d}s" if h else (f"{m}m {s:02d}s" if m else f"{s}s"))
                self._parse_start_time = None

        # ── Source Loading & Reparse ──────────────────────────────────────────

        def _open_zip(self):
            p = filedialog.askopenfilename(title="Select Android Extraction ZIP", filetypes=[("ZIP archives", "*.zip"), ("All files", "*.*")])
            if p:
                self._start_parse(p, mode="zip")

        def _open_folder(self):
            p = filedialog.askdirectory(title="Select Android Extraction Folder (e.g. /data/data)")
            if p:
                self._start_parse(p, mode="folder")

        def _open_single_db(self):
            p = filedialog.askopenfilename(
                title="Select Single SQLite Database",
                filetypes=[("SQLite DB", "*.db *.sqlite *.sqlite3 *.db3 *.sdb"), ("All files", "*.*")],
            )
            if p:
                self._start_parse(p, mode="file")

        def _reparse(self):
            if self.loading:
                return
            if not self._last_source_path or not os.path.exists(self._last_source_path):
                messagebox.showinfo("No Source", "Open a ZIP, folder, or SQLite DB first.")
                return
            self._start_parse(self._last_source_path, mode=self._last_mode)

        def _start_parse(self, path: str, mode: str):
            if self.loading:
                return
            self._last_source_path = path
            self._last_mode = mode
            self.case_meta["source_path"] = path
            self.case_meta["sha256"] = ""
            self._source_pill_var.set(os.path.basename(path)[:36])
            self.loading = True
            self._stop_flag = False
            self.events.clear()
            self.filtered_events.clear()
            self._clear_tree()
            self._update_stats([])
            self._update_kpi_cards()
            self._progress_var.set(0)
            self.progress.config(mode="indeterminate")
            self.progress.pack(fill="x", side="bottom")
            self.progress.start(12)
            self._status_var.set("Scanning extraction…")
            self._count_var.set("Scanning…")
            self._start_elapsed_ticker()

            max_rows = ROW_CAP_OPTIONS.get(self.row_cap_var.get(), 0)
            replay_wal = bool(self.replay_wal_var.get())
            carve_deleted = bool(self.carve_deleted_var.get())
            carve_frags = bool(self.carve_raw_frags_var.get())

            old_tmp, old_wal = self.tmp_dir, self.wal_tmp_dir
            self.tmp_dir = None
            self.wal_tmp_dir = register_temp_dir(tempfile.mkdtemp(prefix="aft3_wal_"))
            cleanup_temp_dir(old_tmp)
            cleanup_temp_dir(old_wal)

            if mode in ("zip", "file"):
                threading.Thread(
                    target=lambda p=path: self._hash_worker(p), daemon=True
                ).start()

            threading.Thread(
                target=self._parse_worker,
                args=(path, mode, max_rows, replay_wal, carve_deleted, carve_frags, self.wal_tmp_dir),
                daemon=True,
            ).start()

        def _poll_ui_queue(self):
            """Drain thread-safe UI events sent from background worker threads."""
            try:
                for _ in range(120):
                    kind, payload = self._ui_queue.get_nowait()
                    if kind == "status":
                        self._status_var.set(payload)
                    elif kind == "db_found":
                        n = payload
                        self._status_var.set(f"Scanning for SQLite databases… ({n} found)")
                        self._count_var.set(f"{n} DBs")
                    elif kind == "switch_determinate":
                        self.progress.stop()
                        self.progress.config(mode="determinate")
                        self._progress_var.set(0)
                    elif kind == "progress":
                        msg, pct, n_evs = payload
                        self._status_var.set(msg)
                        self._progress_var.set(pct)
                        self._count_var.set(f"{n_evs:,} events")
                    elif kind == "hash_done":
                        path, digest = payload
                        if self.case_meta.get("source_path") == path:
                            self.case_meta["sha256"] = digest
                            self._source_pill_var.set(f"{os.path.basename(path)[:22]} · {digest[:10]}…")
                    elif kind == "finish_parse":
                        self._finish_parse()
                    elif kind == "parse_error":
                        msg, tb = payload
                        self._parse_error(msg, tb)
                    elif kind == "single_carve_done":
                        db_file, c_ts, c_fr, c_stat = payload
                        self._on_single_carve_done(db_file, c_ts, c_fr, c_stat)
                    elif kind == "single_carve_err":
                        db_file, err = payload
                        self._status_var.set(f"Carve error on {db_file}: {err}")
                        messagebox.showerror("Carve Error", f"{db_file}: {err}")
            except queue.Empty:
                pass
            try:
                self.after(45, self._poll_ui_queue)
            except Exception:
                pass

        def _hash_worker(self, path: str):
            digest = compute_file_sha256(path)
            if digest:
                self._ui_queue.put(("hash_done", (path, digest)))

        def _parse_worker(self, path: str, mode: str, max_rows: int, replay_wal: bool, carve_deleted: bool, carve_frags: bool, wal_tmp: str):
            try:
                root = path
                if mode == "zip":
                    self.tmp_dir = register_temp_dir(tempfile.mkdtemp(prefix="aft3_zip_"))
                    self._ui_queue.put(("status", "Extracting ZIP safely…"))
                    safe_extract_zip(path, self.tmp_dir)
                    root = self.tmp_dir
                elif mode == "file":
                    import shutil
                    self.tmp_dir = register_temp_dir(tempfile.mkdtemp(prefix="aft3_db_"))
                    dst = os.path.join(self.tmp_dir, os.path.basename(path))
                    shutil.copy2(path, dst)
                    for side in ("-wal", "-shm"):
                        if os.path.isfile(path + side):
                            shutil.copy2(path + side, dst + side)
                    root = self.tmp_dir

                switched = {"done": False}

                def _status_cb(msg: str):
                    self._ui_queue.put(("status", msg))

                def _db_found_cb(n: int):
                    self._ui_queue.put(("db_found", n))

                def _progress_cb(done: int, total: int, n_evs: int, msg: str):
                    if not switched["done"]:
                        switched["done"] = True
                        self._ui_queue.put(("switch_determinate", None))
                    pct = (done / total * 100.0) if total else 100.0
                    self._ui_queue.put(("progress", (msg, pct, n_evs)))

                events, di, diag = run_extraction_pipeline(
                    root=root,
                    max_rows=max_rows,
                    replay_wal=replay_wal,
                    wal_tmp_root=wal_tmp,
                    carve_deleted=carve_deleted,
                    carve_raw_fragments=carve_frags,
                    burst_window_s=self.burst_window_s,
                    custom_noise_rules=self.custom_noise_rules,
                    bucket_mode=self.bucket_mode,
                    stop_check=lambda: self._stop_flag,
                    status_cb=_status_cb,
                    db_found_cb=_db_found_cb,
                    progress_cb=_progress_cb,
                )

                self.events = events
                self.device_info = di
                self.diagnostics = diag
                if mode == "folder" and diag.get("db_files"):
                    manifest = compute_folder_manifest_sha256(diag["db_files"], root=root)
                    if manifest:
                        self._ui_queue.put(("hash_done", (path, manifest)))
                self._ui_queue.put(("finish_parse", None))
            except Exception as ex:
                tb = traceback.format_exc()
                self._ui_queue.put(("parse_error", (str(ex), tb)))

        def _finish_parse(self):
            self.loading = False
            self._stop_elapsed_ticker()
            self.progress.stop()
            self._progress_var.set(100)
            self.progress.pack_forget()

            self.active_apps = {e["app"] for e in self.events}
            self.selected_apps = {a for a in self.selected_apps if a in self.active_apps}
            self._update_app_btn_label()
            self._update_badges()
            self._apply_filter()

            d = self.diagnostics
            stopped = " ⚠ STOPPED" if self._stop_flag else ""
            setup_dt = self.device_info.get("device_setup_date")
            setup_s = f" · Setup ~{setup_dt.strftime('%Y-%m-%d')}" if setup_dt else ""
            self._status_var.set(
                f"Done{stopped} — {len(self.events):,} events · {d['carved_ts_count']:,} deleted (TS) · "
                f"{d['carved_frag_count']:,} fragments · {d['total_dbs_scanned']} DBs · {len(d['wal_replayed'])} WAL{setup_s}"
            )
            if self.device_info.get("sources") or self.device_info.get("packages"):
                self.after(200, lambda: self._show_artifact_report(self.device_info))

        def _update_badges(self):
            d = self.diagnostics
            alerts = len(d["encrypted_or_invalid"]) + len(d["truncated_tables"]) + len(d.get("skipped_tables", []))
            self._health_btn_var.set(f"🩺 Health (⚠{alerts})" if alerts else "🩺 Health")
            n_del_all = d.get("carved_ts_count", 0) + d.get("carved_frag_count", 0)
            self._recovery_btn_var.set(f"☠ Recovery ({n_del_all})" if n_del_all else "☠ Recovery")
            n_noise = sum(1 for e in self.events if e.get("is_noise"))
            self._noise_btn_var.set(f"🧹 Noise ({n_noise:,})" if n_noise else "🧹 Noise")


        def _parse_error(self, msg: str, tb: str):
            self.loading = False
            self._stop_elapsed_ticker()
            self.progress.stop()
            self._progress_var.set(0)
            self.progress.pack_forget()
            self._status_var.set(f"Error: {msg}")
            messagebox.showerror("Parse Error", f"{msg}\n\n{tb[:900]}")

        def _stop_parse(self):
            self._stop_flag = True

        # ── Filtering & Noise ─────────────────────────────────────────────────

        def _on_preset_change(self, _=None):
            p = self.noise_preset_var.get()
            if p in NOISE_PRESETS:
                self.hidden_noise_tags = set(NOISE_PRESETS[p])
                self._apply_filter()

        def _clear_noise_filters(self):
            self.hidden_noise_tags.clear()
            self.noise_preset_var.set("All (Raw)")
            self.audit_noise_var.set(False)
            self._apply_filter()

        def _reclassify_noise(self):
            setup_dt = self.device_info.get("device_setup_date") if self.device_info else None
            self.diagnostics["noise_counts"] = classify_events_noise(
                self.events,
                device_setup_date=setup_dt,
                burst_window_s=self.burst_window_s,
                custom_rules=self.custom_noise_rules,
                bucket_mode=self.bucket_mode,
            )
            self._update_badges()
            self._apply_filter()

        def _toggle_deleted_only(self):
            cur = self.state_filter_var.get()
            self.state_filter_var.set("All" if cur == "Deleted" else "Deleted")
            self._apply_filter()

        def _on_search_change(self, *_):
            if self._search_after_id:
                self.after_cancel(self._search_after_id)
            self._search_after_id = self.after(240, self._apply_filter)

        def _clear_search(self):
            self.search_var.set("")
            self.search_entry.config(highlightbackground=self.T["BORDER"], highlightcolor=self.T["ACCENT"])
            self._apply_filter()

        def _on_tz_change(self):
            tz_s = tz_short_label(self.tz_var.get())
            self._from_lbl_var.set(f"From ({tz_s}):")
            self._to_lbl_var.set(f"To ({tz_s}):")
            self._update_dates_btn_label()
            self._update_sort_headings()
            self._populate_tree_chunked(self.filtered_events)
            self._on_select()

        def _clear_range(self):
            self.date_from_var.set("")
            self.date_to_var.set("")
            self._apply_filter()

        def _reset_all_filters(self):
            self.selected_apps.clear()
            self.excluded_apps.clear()
            self.excluded_tables.clear()
            self.hidden_noise_tags.clear()
            self.noise_preset_var.set("All (Raw)")
            self.audit_noise_var.set(False)
            self.state_filter_var.set("All")
            self.date_from_var.set("")
            self.date_to_var.set("")
            self.content_only_var.set(False)
            self.min_conf_var.set("All")
            self.search_var.set("")
            self.regex_var.set(False)
            self._update_app_btn_label()
            self._apply_filter()

        def _quick_range(self, days: int):
            tz_obj = TZ_OPTIONS.get(self.tz_var.get(), timezone.utc)
            now = datetime.now(tz_obj)
            self.date_to_var.set(now.strftime("%Y-%m-%d %H:%M:%S"))
            self.date_from_var.set((now - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S"))
            self._apply_filter()

        def _filter_from_setup_date(self):
            setup_dt = self.device_info.get("device_setup_date") if self.device_info else None
            if not setup_dt:
                messagebox.showinfo("No Setup Date", "No device setup date detected for this extraction.")
                return
            tz_obj = TZ_OPTIONS.get(self.tz_var.get(), timezone.utc)
            self.date_from_var.set(setup_dt.astimezone(tz_obj).strftime("%Y-%m-%d %H:%M:%S"))
            self._apply_filter()

        def _filter_around_event(self, minutes: int = 5):
            e = self._selected_event()
            if not e:
                return
            tz_obj = TZ_OPTIONS.get(self.tz_var.get(), timezone.utc)
            self.date_from_var.set((e["datetime"] - timedelta(minutes=minutes)).astimezone(tz_obj).strftime("%Y-%m-%d %H:%M:%S"))
            self.date_to_var.set((e["datetime"] + timedelta(minutes=minutes)).astimezone(tz_obj).strftime("%Y-%m-%d %H:%M:%S"))
            self._apply_filter()

        def _apply_filter(self):
            tz_obj = TZ_OPTIONS.get(self.tz_var.get(), timezone.utc)
            dt_from = parse_date_in_tz(self.date_from_var.get(), tz_obj, is_end=False)
            dt_to = parse_date_in_tz(self.date_to_var.get(), tz_obj, is_end=True)

            filtered, rx_err = filter_events(
                self.events,
                selected_apps=self.selected_apps or None,
                excluded_apps=self.excluded_apps or None,
                excluded_tables=self.excluded_tables or None,
                dt_from=dt_from,
                dt_to=dt_to,
                content_only=self.content_only_var.get(),
                min_confidence=self.min_conf_var.get(),
                state_filter=self.state_filter_var.get(),
                hidden_noise_tags=self.hidden_noise_tags,
                audit_noise_only=self.audit_noise_var.get(),
                protect_carved=self.protect_carved_var.get(),
                search=self.search_var.get(),
                regex_mode=self.regex_var.get(),
            )
            if rx_err:
                self.search_entry.config(highlightbackground=self.T["WARN"], highlightcolor=self.T["WARN"])
                self._status_var.set(f"Invalid regex: {rx_err}")
                return
            self.search_entry.config(highlightbackground=self.T["BORDER"], highlightcolor=self.T["ACCENT"])

            self.filtered_events = filtered
            self._current_page = 0
            self._sort_filtered_in_place()
            self._populate_tree_chunked(self.filtered_events)
            self._update_stats(self.filtered_events)
            self._update_kpi_cards()
            self._render_filter_chips()
            tot = len(self.events)
            self._count_var.set(f"{len(filtered):,} / {tot:,} events" if tot and len(filtered) != tot else f"{len(filtered):,} events")

        # ── Tree Population & Sorting ─────────────────────────────────────────

        def _clear_tree(self):
            if self._populate_after_id:
                try:
                    self.after_cancel(self._populate_after_id)
                except Exception:
                    pass
                self._populate_after_id = None
            self.tree.delete(*self.tree.get_children())
            self._item_to_event.clear()
            self._event_to_item.clear()
            self._schedule_col_lines()

        def _row_tag(self, e: dict, is_odd: bool) -> str:
            if self.audit_noise_var.get():
                return "noise_audit"
            st = e.get("record_state", "Live")
            if st == "Deleted":
                return "del_odd" if is_odd else "del_even"
            if st == "WAL" or e.get("wal_replayed"):
                return "wal_odd" if is_odd else "wal_even"
            if e.get("confidence") == "Low":
                return "odd_low" if is_odd else "even_low"
            return "odd" if is_odd else "even"

        def _get_page_size(self) -> int:
            raw = self._page_size_var.get().replace(",", "").strip()
            return 0 if raw.lower() == "all" else int(raw)

        def _change_page(self, delta: int):
            nxt = max(0, min(self._total_pages - 1, self._current_page + delta))
            if nxt != self._current_page:
                self._current_page = nxt
                self._populate_tree_chunked(self.filtered_events)

        def _populate_tree_chunked(self, events: list[dict], chunk_size: int = 600):
            self._clear_tree()
            self._update_sort_headings()
            total_all = len(events)
            pg_sz = self._get_page_size()
            if total_all == 0:
                self._total_pages = 1
                self._current_page = 0
                self._page_info_var.set("Page 0 / 0")
                return
            if pg_sz > 0:
                self._total_pages = max(1, (total_all + pg_sz - 1) // pg_sz)
                self._current_page = max(0, min(self._total_pages - 1, self._current_page))
                start = self._current_page * pg_sz
                page_events = events[start:start + pg_sz]
                self._page_info_var.set(f"Page {self._current_page + 1} / {self._total_pages}")
            else:
                self._total_pages = 1
                self._current_page = 0
                page_events = events
                self._page_info_var.set(f"All ({total_all:,})")

            total = len(page_events)
            tz_obj = TZ_OPTIONS.get(self.tz_var.get(), timezone.utc)
            idx = 0

            def _insert_chunk():
                nonlocal idx
                end = min(idx + chunk_size, total)
                for i in range(idx, end):
                    e = page_events[i]
                    dt = e["datetime"]
                    ts_str = dt.astimezone(tz_obj).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
                    st = e.get("record_state", "Live")
                    st_disp = "DEL" if st == "Deleted" else ("WAL" if st == "WAL" or e.get("wal_replayed") else "LIVE")
                    tag = self._row_tag(e, i % 2 == 1)
                    iid = self.tree.insert(
                        "", "end",
                        values=(
                            ts_str,
                            st_disp,
                            e["app"],
                            e["db_file"],
                            e["table"],
                            e["column"],
                            e["confidence"],
                            e["content"],
                            short_noise_badge(e.get("noise_tags", [])),
                            e["ts_format"],
                            e.get("recovery_method", ""),
                            e["db_path"],
                            e["raw_value"],
                            "",
                        ),
                        tags=(tag,),
                    )
                    self._item_to_event[iid] = e
                    self._event_to_item[id(e)] = iid
                idx = end
                if idx < total:
                    self._populate_after_id = self.after(8, _insert_chunk)
                else:
                    self._populate_after_id = None
                    self._update_sort_headings()
                    self._schedule_col_lines()

            _insert_chunk()

        def _sort_filtered_in_place(self):
            col = self.sort_col
            rev = not self.sort_asc

            def _key(e: dict):
                if col == "datetime":
                    return e["datetime"]
                if col == "state":
                    return {"Deleted": 3, "WAL": 2, "Live": 1}.get(e.get("record_state", "Live"), 0)
                if col == "confidence":
                    return CONFIDENCE_RANK.get(e["confidence"], 0)
                if col == "noise":
                    return len(e.get("noise_tags", []))
                if col == "recovery":
                    return e.get("recovery_method", "")
                if col == "source_path":
                    return e["db_path"].lower()
                return str(e.get(col, "")).lower()

            self.filtered_events.sort(key=_key, reverse=rev)

        def _sort_by(self, col: str):
            if self.sort_col == col:
                self.sort_asc = not self.sort_asc
            else:
                self.sort_col = col
                self.sort_asc = False if col in ("confidence", "state") else True
            self._sort_filtered_in_place()
            self._populate_tree_chunked(self.filtered_events)

        # ── Sidebar Stats ─────────────────────────────────────────────────────

        def _on_sidebar_filter_change(self, *_):
            if self._sidebar_after_id:
                self.after_cancel(self._sidebar_after_id)
            self._sidebar_after_id = self.after(150, lambda: self._update_stats(self.filtered_events))

        def _update_stats(self, events: list[dict]):
            for w in self.stats_frame.winfo_children():
                w.destroy()
            t = self.T
            counts: dict[str, int] = defaultdict(int)
            del_counts: dict[str, int] = defaultdict(int)
            for e in events:
                counts[e["app"]] += 1
                if e.get("record_state") == "Deleted":
                    del_counts[e["app"]] += 1
            if not counts:
                tk.Label(self.stats_frame, text="No events", font=(self._ui_font, 8), fg=t["TEXT2"], bg=t["BG2"]).pack(anchor="w", padx=6, pady=6)
                return

            q = self.app_sidebar_filter_var.get().lower().strip()
            total = sum(counts.values())
            items = [(a, c) for a, c in sorted(counts.items(), key=lambda x: -x[1]) if not q or q in a.lower()]
            shown = items[:120]
            for app, cnt in shown:
                color = APP_COLORS.get(app, APP_COLORS["Unknown"])
                pct = cnt * 100.0 / total
                dc = del_counts.get(app, 0)
                row = tk.Frame(self.stats_frame, bg=t["BG2"], cursor="hand2")
                row.pack(fill="x", pady=1, padx=2)
                row.columnconfigure(1, weight=1)

                dot = tk.Label(row, text="●", fg=color, bg=t["BG2"], font=(self._ui_font, 7))
                dot.grid(row=0, column=0, padx=(2, 3), sticky="w")

                disp = app if len(app) <= 15 else app[:14] + "…"
                name_lbl = tk.Label(
                    row, text=disp, fg=t["TEXT"], bg=t["BG2"],
                    font=(self._ui_font, 8), anchor="w",
                )
                name_lbl.grid(row=0, column=1, sticky="ew")

                del_lbl = None
                if dc:
                    del_lbl = tk.Label(
                        row, text=f"{dc}", fg=t["CARVE_ACC"], bg=t["BG2"],
                        font=(self._mono, 6, "bold"), anchor="e", padx=2,
                    )
                    del_lbl.grid(row=0, column=2, padx=(2, 2), sticky="e")

                bw = max(2, int((cnt / total) * 28))
                cv = tk.Canvas(row, width=28, height=8, bg=t["BG2"], highlightthickness=0)
                cv.grid(row=0, column=3, padx=(2, 3), sticky="e")
                cv.create_rectangle(0, 2, 28, 6, fill=t["BG3"], outline="")
                cv.create_rectangle(0, 2, bw, 6, fill=color, outline="")

                cnt_lbl = tk.Label(row, text=f"{cnt:,}", fg=t["TEXT2"], bg=t["BG2"], font=(self._mono, 7), anchor="e", width=6)
                cnt_lbl.grid(row=0, column=4, padx=(0, 2), sticky="e")

                def _filt(a=app):
                    self.selected_apps = {a}
                    self._update_app_btn_label()
                    self._apply_filter()

                def _ctx(ev, a=app):
                    m = tk.Menu(self, tearoff=0, bg=t["BG3"], fg=t["TEXT"], activebackground=t["ACCENT"], activeforeground="#FFFFFF", font=(self._ui_font, 8))
                    m.add_command(label=f"Isolate {a[:28]}", command=lambda: _filt(a))
                    m.add_command(label="Add to selection", command=lambda: (self.selected_apps.add(a), self._update_app_btn_label(), self._apply_filter()))
                    m.add_command(label="Exclude app", command=lambda: (self.excluded_apps.add(a), self.selected_apps.discard(a), self._update_app_btn_label(), self._apply_filter()))
                    m.add_separator()
                    m.add_command(label="Copy app name", command=lambda: (self.clipboard_clear(), self.clipboard_append(a)))
                    m.post(ev.x_root, ev.y_root)

                _HoverTooltip(name_lbl, f"{app}\n{cnt:,} events ({pct:.1f}%)" + (f"\n{dc:,} deleted carved" if dc else ""), lambda: self.T)
                for w in (dot, row, name_lbl, cv, cnt_lbl) + ((del_lbl,) if del_lbl else ()):
                    w.bind("<Button-1>", lambda _, a=app: _filt(a))
                    w.bind("<Button-3>", _ctx)
            if len(items) > len(shown):
                tk.Label(self.stats_frame, text=f"… +{len(items) - len(shown)} more apps (filter above)",
                         font=(self._ui_font, 7), fg=t["TEXT2"], bg=t["BG2"]).pack(anchor="w", padx=6, pady=4)

        # ── Context Menu & Clipboard ──────────────────────────────────────────

        def _selected_event(self) -> dict | None:
            sel = self.tree.selection()
            return self._item_to_event.get(sel[0]) if sel else None

        def _on_right_click(self, event):
            item = self.tree.identify_row(event.y)
            if item:
                self.tree.selection_set(item)
                self._ctx.post(event.x_root, event.y_root)

        def _copy_content(self):
            e = self._selected_event()
            if e:
                self.clipboard_clear()
                self.clipboard_append(e["content"] or f"{e['datetime'].isoformat()} | {e['app']} | {e['db_file']} | {e['table']}")

        def _copy_timestamp(self):
            e = self._selected_event()
            if e:
                self.clipboard_clear()
                self.clipboard_append(fmt_ms(e["datetime"], TZ_OPTIONS.get(self.tz_var.get(), timezone.utc)))

        def _copy_row_json(self):
            e = self._selected_event()
            if not e:
                return
            out = {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in e.items() if not k.startswith("_")}
            self.clipboard_clear()
            self.clipboard_append(json.dumps(out, indent=2, ensure_ascii=False, default=str))

        def _copy_detail_all(self):
            txt = self.detail_text.get("1.0", "end").strip()
            if txt:
                self.clipboard_clear()
                self.clipboard_append(txt)

        def _ctx_filter_app(self):
            e = self._selected_event()
            if e:
                self.selected_apps = {e["app"]}
                self._update_app_btn_label()
                self._apply_filter()

        def _ctx_exclude_app(self):
            e = self._selected_event()
            if e:
                self.excluded_apps.add(e["app"])
                self.selected_apps.discard(e["app"])
                self._update_app_btn_label()
                self._apply_filter()

        def _ctx_exclude_table(self):
            e = self._selected_event()
            if e:
                self.excluded_tables.add(f"{e['db_file']}::{e['table']}")
                self._apply_filter()

        def _ctx_carve_this_db(self):
            e = self._selected_event()
            if not e:
                return
            db_path = e.get("db_path", "")
            db_file = e.get("db_file", os.path.basename(db_path))
            if not db_path or not os.path.isfile(db_path):
                messagebox.showinfo("Source Unavailable", f"Database file not accessible on disk:\n{db_path}")
                return
            self._status_var.set(f"Carving deleted records from {db_file}…")

            def _worker():
                try:
                    c_ts, c_fr, c_stat = carve_single_db(
                        db_path, existing_events=self.events,
                        allow_raw_fragments=bool(self.carve_raw_frags_var.get()),
                        scan_wal_history=bool(self.replay_wal_var.get()),
                    )
                    self._ui_queue.put(("single_carve_done", (db_file, c_ts, c_fr, c_stat)))
                except Exception as ex:
                    self._ui_queue.put(("single_carve_err", (db_file, str(ex))))

            threading.Thread(target=_worker, daemon=True).start()

        def _on_single_carve_done(self, db_file: str, c_ts: list[dict], c_fr: list[dict], c_stat: dict):
            existing_keys = {event_stable_key(ev) for ev in self.events}
            added_ts = 0
            for ev in c_ts:
                if event_stable_key(ev) not in existing_keys:
                    self.events.append(ev)
                    added_ts += 1
            existing_fr = {(f.get("db_path"), f.get("carve_offset"), f.get("content", "")[:80]) for f in self.diagnostics["carved_fragments"]}
            added_fr = 0
            for fr in c_fr:
                fk = (fr.get("db_path"), fr.get("carve_offset"), fr.get("content", "")[:80])
                if fk not in existing_fr:
                    self.diagnostics["carved_fragments"].append(fr)
                    added_fr += 1
            self.diagnostics["carved_ts_count"] = sum(1 for ev in self.events if ev.get("record_state") == "Deleted")
            self.diagnostics["carved_frag_count"] = len(self.diagnostics["carved_fragments"])
            self.diagnostics["carve_stats"].append(c_stat)
            if c_stat.get("likely_secure_delete") and db_file not in self.diagnostics["secure_delete_dbs"]:
                self.diagnostics["secure_delete_dbs"].append(db_file)
            self.events.sort(key=lambda ev: ev["datetime"])
            self._reclassify_noise()
            msg = f"Carved {db_file}: +{added_ts} deleted record(s) (TS), +{added_fr} fragment(s)"
            if c_stat.get("likely_secure_delete"):
                msg += "  ⚠ ZERO-WIPED (likely secure_delete=ON)"
            self._status_var.set(msg)
            messagebox.showinfo("Single-DB Carve Complete", msg)

        def _ctx_add_noise_table(self):
            e = self._selected_event()
            if not e:
                return
            pat = f"{e['db_file']}::{e['table']}"
            rule = {"kind": "table", "pattern": pat}
            if rule not in self.custom_noise_rules:
                self.custom_noise_rules.append(rule)
                self.hidden_noise_tags.add("custom_noise")
                if self.noise_preset_var.get() not in ("Strict", "Custom"):
                    self.noise_preset_var.set("Custom")
                self._reclassify_noise()
                self._status_var.set(f"Added custom noise rule: table '{pat}'")

        # ── Event Detail Notebook ─────────────────────────────────────────────

        def _on_select(self, _=None):
            e = self._selected_event()
            for tw in (self.detail_text, self.hex_text):
                tw.config(state="normal")
                tw.delete("1.0", "end")
            if not e:
                for tw in (self.detail_text, self.hex_text):
                    tw.config(state="disabled")
                return

            tz_key = self.tz_var.get()
            tz_obj = TZ_OPTIONS.get(tz_key, timezone.utc)
            tz_short = tz_short_label(tz_key)

            def _row(lbl: str, val: str, tag: str = "val"):
                self.detail_text.insert("end", f"{lbl:<11}", "lbl")
                self.detail_text.insert("end", f"{val}\n", tag)

            st = e.get("record_state", "Live")
            amb = "  ⚠ ambiguous epoch (Unix/Apple)" if e.get("ambiguous_epoch") else ""
            rec = f" via {e['recovery_method']}" if e.get("recovery_method") else ""
            tz_part = f"  |  {tz_short}: {fmt_ms(e['datetime'], tz_obj)}" if tz_obj != timezone.utc else ""
            _row("Time/State", f"{fmt_ms(e['datetime'], timezone.utc)} UTC{tz_part}  ·  {st.upper()}{rec}", "del" if st == "Deleted" else "ts")
            ntags = ", ".join(e.get("noise_tags", [])) or "none"
            _row("Source", f"{e['app']}  ·  {e['db_file']}  ·  {e['table']}.{e['column']}  [{e['ts_format']} / {e['confidence']}]{amb}  ·  Noise: {ntags}", "warn" if (e["confidence"] == "Low" or e.get("ambiguous_epoch")) else "val")
            if e.get("content"):
                _row("Content", e["content"], "val")
            _row("Path/Raw", f"{e['db_path']}  ·  Raw: {e['raw_value']}", "muted")

            if e.get("carve_hex"):
                srcf = e.get("carve_source_file", e["db_file"])
                self.hex_text.insert(
                    "end",
                    f"Carved from {srcf}  |  Page {e.get('carve_page')}  |  Offset 0x{e.get('carve_offset', 0):X}  |  Method: {e.get('recovery_method')}\n"
                    f"Verify carved remnants against original evidence in an independent hex viewer.\n\n",
                    "hdr",
                )
                self.hex_text.insert("end", e["carve_hex"], "hex")
            else:
                self.hex_text.insert("end", "Live / WAL SQLite row — double-click row or click 'Full Row' to inspect all database columns directly.\n", "hex")

            for tw in (self.detail_text, self.hex_text):
                tw.config(state="disabled")

        def _autofit_column(self, col_id: str):
            """Resize a column to fit the widest visible cell text (capped at 1600px)."""
            if not col_id or col_id == _PAD_COL:
                return
            mu = self._ui_font_obj.measure
            mm = self._mono_font_obj.measure
            hdr_txt = str(self.tree.heading(col_id, "text") or "")
            best_w = mu(hdr_txt) + 26
            col_idx = next((i for i, (c, _, _, _) in enumerate(ALL_COLUMNS) if c == col_id), -1)
            if col_idx >= 0:
                for iid in self.tree.get_children()[:400]:
                    vals = self.tree.item(iid, "values")
                    if col_idx < len(vals):
                        txt = str(vals[col_idx] or "")
                        if txt:
                            best_w = max(best_w, mm(txt[:260]) + 22)
            new_w = max(46, min(1600, best_w))
            self.tree.column(col_id, width=new_w)
            self._schedule_col_lines()

        def _on_tree_double_click(self, event=None):
            if event is not None:
                region = self.tree.identify_region(event.x, event.y)
                if region == "separator":
                    col_ref = self.tree.identify_column(max(0, event.x - 4))
                    try:
                        disp_idx = int(col_ref.lstrip("#")) - 1
                        disp = list(self.tree["displaycolumns"])
                        if 0 <= disp_idx < len(disp):
                            self._autofit_column(disp[disp_idx])
                    except Exception:
                        pass
                    return "break"
                if region == "heading":
                    return "break"
            self._on_double_click()

        def _on_double_click(self, _=None):
            e = self._selected_event()
            if e:
                self._show_row_viewer(e)

        def _show_row_viewer(self, e: dict):
            t = self.T
            win = tk.Toplevel(self)
            is_del = e.get("record_state") == "Deleted"
            win.title(("☠ Carved Deleted Record — " if is_del else "Full Row — ") + f"{e['app']} / {e['table']}")
            win.geometry("800x580")
            win.configure(bg=t["BG"])
            win.bind("<Escape>", lambda _: win.destroy())

            tk.Label(
                win,
                text=(f"☠ DELETED ({e.get('recovery_method')}) · " if is_del else "") + f"{e['app']}  ·  {e['db_file']}  ·  {e['table']}",
                font=(self._ui_font, 10, "bold"), fg=t["CARVE_ACC"] if is_del else t["ACCENT"], bg=t["BG"],
            ).pack(fill="x", padx=12, pady=(10, 2))
            dt = e.get("datetime")
            tk.Label(
                win,
                text=(fmt_ms(dt, timezone.utc) + " UTC" if dt else "(No timestamp recovered)") + f"  ·  {e.get('raw_value', '')}",
                font=(self._mono, 8), fg=t["TEXT2"], bg=t["BG"],
            ).pack(fill="x", padx=12, pady=(0, 6))

            nb = ttk.Notebook(win)
            nb.pack(fill="both", expand=True, padx=12, pady=(0, 8))

            f_tab = tk.Frame(nb, bg=t["BG2"])
            nb.add(f_tab, text="Decoded Fields")
            txt = tk.Text(f_tab, font=(self._mono, 9), fg=t["TEXT"], bg=t["BG2"], relief="flat", wrap="none")
            vsb = ttk.Scrollbar(f_tab, orient="vertical", command=txt.yview)
            hsb = ttk.Scrollbar(f_tab, orient="horizontal", command=txt.xview)
            txt.config(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
            vsb.pack(side="right", fill="y")
            hsb.pack(side="bottom", fill="x")
            txt.pack(fill="both", expand=True)
            txt.tag_configure("k", foreground=t["ACCENT"], font=(self._mono, 9, "bold"))
            txt.tag_configure("v", foreground=t["TEXT"])
            txt.tag_configure("m", foreground=t["TEXT2"])

            row_data: dict = {}
            if is_del and e.get("carved_fields"):
                row_data = dict(e["carved_fields"])
            else:
                conn = None
                try:
                    rp = e.get("_read_path") or e["db_path"]
                    conn = open_temp_wal_copy(rp) if e.get("wal_replayed") else sqlite_connect_ro(rp)
                    conn.row_factory = sqlite3.Row
                    cur = conn.cursor()
                    if e.get("_rowid") is not None:
                        cur.execute(f'SELECT * FROM "{e["table"]}" WHERE rowid = ?', (e["_rowid"],))
                    else:
                        cur.execute(f'SELECT * FROM "{e["table"]}" WHERE "{e["column"]}" = ? LIMIT 1', (e["raw_value"],))
                    row = cur.fetchone()
                    if row:
                        row_data = dict(row)
                except Exception as ex:
                    txt.insert("end", f"Error fetching row: {ex}\n", "m")
                finally:
                    if conn:
                        conn.close()

            if row_data:
                for col, val in row_data.items():
                    txt.insert("end", f"  {col:<30}", "k")
                    if val is None or str(val) == "":
                        txt.insert("end", "  (null)\n", "m")
                    elif isinstance(val, (bytes, bytearray)):
                        txt.insert("end", f"  <BLOB {len(val):,} bytes>\n", "m")
                    else:
                        txt.insert("end", f"  {val}\n", "v")
            else:
                txt.insert("end", "No fields available.\n", "m")
            txt.config(state="disabled")

            if e.get("carve_hex"):
                h_tab = tk.Frame(nb, bg=t["BG2"])
                nb.add(h_tab, text="Hex Dump")
                ht = tk.Text(h_tab, font=(self._mono, 8), fg=t["TEXT"], bg=t["BG2"], relief="flat", wrap="none")
                ht.pack(fill="both", expand=True)
                ht.insert("end", e["carve_hex"])
                ht.config(state="disabled")

            bf = tk.Frame(win, bg=t["BG"])
            bf.pack(pady=(0, 10))
            if row_data:
                def _cp():
                    safe = {k: (f"<BLOB {len(v)}B>" if isinstance(v, (bytes, bytearray)) else v) for k, v in row_data.items()}
                    self.clipboard_clear()
                    self.clipboard_append(json.dumps(safe, indent=2, ensure_ascii=False, default=str))
                self._btn(bf, "Copy JSON", _cp, "btn_accent").pack(side="left", padx=6)
            self._btn(bf, "Close", win.destroy, "btn_warn").pack(side="left", padx=6)

        # ── Noise Control Center Dialog ───────────────────────────────────────

        def _open_noise_dialog(self):
            t = self.T
            win = tk.Toplevel(self)
            win.title("Noise Control Center (Non-Destructive)")
            win.geometry("820x660")
            win.configure(bg=t["BG"])
            win.grab_set()
            win.bind("<Escape>", lambda _: win.destroy())

            tk.Label(win, text="🧹 Noise Filtering & Suppression Rules",
                     font=(self._ui_font, 12, "bold"), fg=t["NOISE_ACC"], bg=t["BG"]).pack(anchor="w", padx=14, pady=(10, 2))
            tk.Label(win, text="Check a noise type to HIDE it from the timeline. Zero data is ever deleted — toggle Audit Mode to review hidden rows.",
                     font=(self._ui_font, 8), fg=t["TEXT2"], bg=t["BG"]).pack(anchor="w", padx=14, pady=(0, 8))

            nb = ttk.Notebook(win)
            nb.pack(fill="both", expand=True, padx=14, pady=(0, 8))

            # Tab 1: Noise Categories & Presets
            tab_cat = tk.Frame(nb, bg=t["BG2"])
            nb.add(tab_cat, text="Noise Types (14)")

            pbar = tk.Frame(tab_cat, bg=t["BG3"], pady=6, padx=8)
            pbar.pack(fill="x")
            tk.Label(pbar, text="Presets:", font=(self._ui_font, 8, "bold"), fg=t["TEXT2"], bg=t["BG3"]).pack(side="left", padx=(0, 6))
            tag_vars = {cid: tk.BooleanVar(value=(cid in self.hidden_noise_tags)) for cid in ALL_NOISE_IDS}
            preset_sel = tk.StringVar(value=self.noise_preset_var.get())

            def _apply_preset(pname: str):
                s = NOISE_PRESETS[pname]
                for cid, var in tag_vars.items():
                    var.set(cid in s)
                preset_sel.set(pname)

            for pname in NOISE_PRESETS:
                self._btn(pbar, pname, lambda pn=pname: _apply_preset(pn), "btn_noise" if pname == "Triage" else "btn_subtle", padx=8, pady=2, font_size=8).pack(side="left", padx=2)

            audit_var_loc = tk.BooleanVar(value=self.audit_noise_var.get())
            tk.Checkbutton(
                pbar, text="Audit Mode (show ONLY hidden)", variable=audit_var_loc,
                font=(self._ui_font, 8, "bold"), fg=t["NOISE_ACC"], bg=t["BG3"],
                activebackground=t["BG3"], selectcolor=t["BG2"], highlightthickness=0, bd=0,
            ).pack(side="right")

            ncounts = self.diagnostics.get("noise_counts", {})
            tot_ev = max(1, len(self.events))

            outer = tk.Frame(tab_cat, bg=t["BG2"])
            outer.pack(fill="both", expand=True, padx=8, pady=6)
            for meta in NOISE_CATEGORIES:
                cid = meta["id"]
                cnt = ncounts.get(cid, 0)
                pct = cnt * 100.0 / tot_ev if self.events else 0.0
                row = tk.Frame(outer, bg=t["BG2"])
                row.pack(fill="x", pady=2)
                tk.Checkbutton(
                    row, text=f"{meta['label']}  [{meta['short']}]", variable=tag_vars[cid],
                    font=(self._ui_font, 9, "bold"), fg=t["TEXT"], bg=t["BG2"],
                    activebackground=t["BG2"], selectcolor=t["BG3"], highlightthickness=0, bd=0, width=28, anchor="w",
                    command=lambda: preset_sel.set("Custom"),
                ).pack(side="left")
                tk.Label(row, text=meta["desc"], font=(self._ui_font, 7), fg=t["TEXT2"], bg=t["BG2"], anchor="w").pack(side="left", fill="x", expand=True)
                tk.Label(row, text=f"{cnt:,} ({pct:.1f}%)", font=(self._mono, 8), fg=t["NOISE_ACC"] if cnt else t["TEXT2"], bg=t["BG2"], width=14, anchor="e").pack(side="right", padx=(6, 4))

            bw_frm = tk.Frame(tab_cat, bg=t["BG3"], padx=10, pady=6)
            bw_frm.pack(fill="x")
            tk.Label(bw_frm, text="Dup window (s):", font=(self._ui_font, 8, "bold"), fg=t["TEXT2"], bg=t["BG3"]).pack(side="left")
            bw_var = tk.StringVar(value=str(self.burst_window_s))
            ttk.Combobox(bw_frm, textvariable=bw_var, values=["10", "30", "60", "300", "3600"], state="readonly", width=6).pack(side="left", padx=(4, 10))
            tk.Label(bw_frm, text="Hour ticks:", font=(self._ui_font, 8, "bold"), fg=t["TEXT2"], bg=t["BG3"]).pack(side="left")
            bm_var = tk.StringVar(value=self.bucket_mode)
            ttk.Combobox(bw_frm, textvariable=bm_var, values=["summary_or_empty", "all_exact_hour"], state="readonly", width=16).pack(side="left", padx=(4, 10))
            prot_var_loc = tk.BooleanVar(value=self.protect_carved_var.get())
            tk.Checkbutton(
                bw_frm, text="Protect carved deleted", variable=prot_var_loc,
                font=(self._ui_font, 8, "bold"), fg=t["CARVE_ACC"], bg=t["BG3"],
                activebackground=t["BG3"], selectcolor=t["BG2"], highlightthickness=0, bd=0,
            ).pack(side="right")

            # Tab 2: Custom Noise Rules
            tab_cust = tk.Frame(nb, bg=t["BG2"])
            nb.add(tab_cust, text=f"Custom Rules ({len(self.custom_noise_rules)})")
            cust_lb = tk.Listbox(tab_cust, bg=t["BG3"], fg=t["TEXT"], font=(self._mono, 9), relief="flat", height=10)
            cust_lb.pack(fill="both", expand=True, padx=10, pady=(10, 6))
            local_rules = list(self.custom_noise_rules)

            def _refresh_rules():
                cust_lb.delete(0, "end")
                for r in local_rules:
                    cust_lb.insert("end", f"[{r['kind']}]  {r['pattern']}")

            _refresh_rules()
            rf = tk.Frame(tab_cust, bg=t["BG2"])
            rf.pack(fill="x", padx=10, pady=(0, 10))
            rkind = tk.StringVar(value="table")
            ttk.Combobox(rf, textvariable=rkind, values=["table", "path", "app", "content_regex"], state="readonly", width=13).pack(side="left")
            rin = tk.Entry(rf, bg=t["BG3"], fg=t["TEXT"], font=(self._mono, 9), relief="flat", highlightthickness=1, highlightbackground=t["BORDER"])
            rin.pack(side="left", fill="x", expand=True, padx=6, ipady=2)

            def _add_rule():
                p = rin.get().strip()
                if p:
                    local_rules.append({"kind": rkind.get(), "pattern": p})
                    rin.delete(0, "end")
                    _refresh_rules()

            def _rm_rule():
                for i in reversed(cust_lb.curselection()):
                    local_rules.pop(i)
                _refresh_rules()

            self._btn(rf, "Add", _add_rule, "btn_ok", padx=8, pady=2).pack(side="left", padx=2)
            self._btn(rf, "Remove", _rm_rule, "btn_warn", padx=8, pady=2).pack(side="left", padx=2)

            # Tab 3: Excluded Apps & Tables
            tab_exc = tk.Frame(nb, bg=t["BG2"])
            nb.add(tab_exc, text=f"Exclusions ({len(self.excluded_apps) + len(self.excluded_tables)})")
            tk.Label(tab_exc, text="Excluded Apps", font=(self._ui_font, 9, "bold"), fg=t["ACCENT"], bg=t["BG2"]).pack(anchor="w", padx=10, pady=(8, 2))
            alb = tk.Listbox(tab_exc, bg=t["BG3"], fg=t["TEXT"], font=(self._mono, 9), height=5, relief="flat")
            alb.pack(fill="x", padx=10)
            for a in sorted(self.excluded_apps):
                alb.insert("end", a)
            ab_row = tk.Frame(tab_exc, bg=t["BG2"])
            ab_row.pack(fill="x", padx=10, pady=3)
            self._btn(ab_row, "Remove Selected App", lambda: [alb.delete(i) for i in reversed(alb.curselection())], "btn_warn", padx=8, pady=1).pack(side="left")

            tk.Label(tab_exc, text="Excluded Tables (table or db_file::table)", font=(self._ui_font, 9, "bold"), fg=t["ACCENT"], bg=t["BG2"]).pack(anchor="w", padx=10, pady=(8, 2))
            tlb = tk.Listbox(tab_exc, bg=t["BG3"], fg=t["TEXT"], font=(self._mono, 9), height=6, relief="flat")
            tlb.pack(fill="x", padx=10)
            for tb in sorted(self.excluded_tables):
                tlb.insert("end", tb)
            tb_row = tk.Frame(tab_exc, bg=t["BG2"])
            tb_row.pack(fill="x", padx=10, pady=3)
            self._btn(tb_row, "Remove Selected Table", lambda: [tlb.delete(i) for i in reversed(tlb.curselection())], "btn_warn", padx=8, pady=1).pack(side="left")

            def _commit():
                self.hidden_noise_tags = {cid for cid, v in tag_vars.items() if v.get()}
                self.noise_preset_var.set(preset_sel.get())
                self.audit_noise_var.set(audit_var_loc.get())
                self.excluded_apps = {alb.get(i) for i in range(alb.size())}
                self.excluded_tables = {tlb.get(i) for i in range(tlb.size())}
                self.protect_carved_var.set(prot_var_loc.get())
                new_bw = int(bw_var.get())
                new_bm = bm_var.get()
                need_reclass = (new_bw != self.burst_window_s) or (new_bm != self.bucket_mode) or (local_rules != self.custom_noise_rules)
                self.burst_window_s = new_bw
                self.bucket_mode = new_bm
                self.custom_noise_rules = local_rules
                if need_reclass:
                    self._reclassify_noise()
                else:
                    self._apply_filter()
                win.destroy()

            bf = tk.Frame(win, bg=t["BG"])
            bf.pack(pady=(0, 10))
            self._btn(bf, "Apply Noise Rules", _commit, "btn_ok", padx=14, pady=5, font_size=9).pack(side="left", padx=6)
            self._btn(bf, "Cancel", win.destroy, "btn_subtle", padx=12, pady=5, font_size=9).pack(side="left", padx=6)

        # ── Deleted Data Recovery Explorer Dialog ─────────────────────────────

        def _open_recovery_dialog(self):
            t = self.T
            d = self.diagnostics
            carved_ts = [e for e in self.events if e.get("record_state") == "Deleted"]
            carved_frags = d.get("carved_fragments", [])
            stats = d.get("carve_stats", [])

            win = tk.Toplevel(self)
            win.title("Deleted Data Recovery & Carving Explorer")
            win.geometry("1020x620")
            win.configure(bg=t["BG"])
            win.bind("<Escape>", lambda _: win.destroy())

            tk.Label(win, text="☠ SQLite Deleted Data Recovery (Read-Only Binary Carving)",
                     font=(self._ui_font, 12, "bold"), fg=t["CARVE_ACC"], bg=t["BG"]).pack(anchor="w", padx=14, pady=(10, 2))
            sd = d.get("secure_delete_dbs", [])
            sub = f"Timestamped records: {len(carved_ts):,}  ·  Text fragments (no TS): {len(carved_frags):,}  ·  DBs carved: {len(stats)}"
            if sd:
                sub += f"  ·  ⚠ {len(sd)} DB(s) appear zero-wiped (secure_delete/VACUUM)"
            tk.Label(win, text=sub, font=(self._ui_font, 8), fg=t["AMBER"] if sd else t["TEXT2"], bg=t["BG"]).pack(anchor="w", padx=14, pady=(0, 8))

            nb = ttk.Notebook(win)
            nb.pack(fill="both", expand=True, padx=14, pady=(0, 8))

            # Tab 1: Carved timestamped records
            t1 = tk.Frame(nb, bg=t["BG2"])
            nb.add(t1, text=f"Timestamped Records ({len(carved_ts)})")
            cols1 = ("dt", "app", "db", "table", "method", "conf", "off", "content")
            tr1 = ttk.Treeview(t1, columns=cols1, show="headings", selectmode="browse")
            for c, l, w in (
                ("dt", "Timestamp (UTC)", 168), ("app", "App", 100), ("db", "Database", 130),
                ("table", "Table", 110), ("method", "Method", 125), ("conf", "Conf", 58),
                ("off", "Offset", 84), ("content", "Recovered Content", 260),
            ):
                tr1.heading(c, text=l)
                tr1.column(c, width=w, stretch=False)
            vs1 = ttk.Scrollbar(t1, orient="vertical", command=tr1.yview)
            tr1.config(yscrollcommand=vs1.set)
            vs1.pack(side="right", fill="y")
            tr1.pack(fill="both", expand=True)
            map1 = {}
            for ev in carved_ts:
                iid = tr1.insert("", "end", values=(
                    fmt_ms(ev["datetime"], timezone.utc), ev["app"], ev["db_file"], ev["table"],
                    ev.get("recovery_method", ""), ev["confidence"], f"0x{ev.get('carve_offset', 0):X}",
                    ev["content"][:180],
                ))
                map1[iid] = ev
            tr1.bind("<Double-1>", lambda _: self._show_row_viewer(map1[tr1.selection()[0]]) if tr1.selection() else None)

            # Tab 2: Carved text fragments without timestamp
            t2 = tk.Frame(nb, bg=t["BG2"])
            nb.add(t2, text=f"Text Fragments (No TS) ({len(carved_frags)})")
            cols2 = ("app", "db", "src", "method", "page", "off", "content")
            tr2 = ttk.Treeview(t2, columns=cols2, show="headings", selectmode="browse")
            for c, l, w in (
                ("app", "App", 105), ("db", "Database", 140), ("src", "Source", 130),
                ("method", "Method", 140), ("page", "Pg", 50), ("off", "Offset", 85),
                ("content", "Recovered Fragment", 380),
            ):
                tr2.heading(c, text=l)
                tr2.column(c, width=w, stretch=False)
            vs2 = ttk.Scrollbar(t2, orient="vertical", command=tr2.yview)
            tr2.config(yscrollcommand=vs2.set)
            vs2.pack(side="right", fill="y")
            tr2.pack(fill="both", expand=True)
            map2 = {}
            for fr in carved_frags:
                iid = tr2.insert("", "end", values=(
                    fr.get("app", ""), fr.get("db_file", ""), fr.get("carve_source_file", ""),
                    fr.get("recovery_method", ""), fr.get("carve_page", ""),
                    f"0x{fr.get('carve_offset', 0):X}", fr.get("content", "")[:240],
                ))
                map2[iid] = fr
            tr2.bind("<Double-1>", lambda _: self._show_row_viewer(map2[tr2.selection()[0]]) if tr2.selection() else None)

            # Tab 3: Carving Coverage per DB
            t3 = tk.Frame(nb, bg=t["BG2"])
            nb.add(t3, text=f"Coverage & Diagnostics ({len(stats)})")
            txt3 = tk.Text(t3, font=(self._mono, 8), fg=t["TEXT"], bg=t["BG2"], relief="flat", wrap="none")
            vs3 = ttk.Scrollbar(t3, orient="vertical", command=txt3.yview)
            hs3 = ttk.Scrollbar(t3, orient="horizontal", command=txt3.xview)
            txt3.config(yscrollcommand=vs3.set, xscrollcommand=hs3.set)
            vs3.pack(side="right", fill="y")
            hs3.pack(side="bottom", fill="x")
            txt3.pack(fill="both", expand=True)
            txt3.insert("end", f"{'DB FILE':<28} {'FL_PG':>6} {'FB':>5} {'UNALLOC':>9} {'WAL_F':>6} {'TS_REC':>6} {'FRAGS':>6}  NOTES\n")
            txt3.insert("end", "-" * 108 + "\n")
            for st in sorted(stats, key=lambda x: -(x["carved_records_ts"] + x["carved_fragments_nots"] + x["freelist_pages_scanned"])):
                notes = []
                if st.get("likely_secure_delete"):
                    notes.append("ZERO-WIPED (likely secure_delete=ON)")
                if st.get("skipped_reason"):
                    notes.append(st["skipped_reason"])
                txt3.insert(
                    "end",
                    f"{st['db_file'][:27]:<28} {st['freelist_pages_scanned']:>6} {st['freeblocks_found']:>5} "
                    f"{st['unallocated_bytes_scanned']:>8}B {st['wal_frames_scanned']:>6} "
                    f"{st['carved_records_ts']:>6} {st['carved_fragments_nots']:>6}  {'; '.join(notes)}\n",
                )
            txt3.config(state="disabled")

            bf = tk.Frame(win, bg=t["BG"])
            bf.pack(pady=(0, 10))
            self._btn(bf, "Show Deleted Only in Timeline", lambda: (self.state_filter_var.set("Deleted"), self._apply_filter(), win.destroy()), "btn_carve").pack(side="left", padx=5)
            self._btn(bf, "Export Carved CSV", self._export_carved_csv, "btn_csv").pack(side="left", padx=5)
            self._btn(bf, "Export Carved JSON", self._export_carved_json, "btn_json").pack(side="left", padx=5)
            self._btn(bf, "Close", win.destroy, "btn_subtle").pack(side="left", padx=5)

        # ── Full Interactive Density Chart Popup ──────────────────────────────

        def _show_density(self):
            if not self.filtered_events:
                messagebox.showinfo("No Data", "Load and filter data first.")
                return
            t = self.T
            tz_key = self.tz_var.get()
            tz_obj = TZ_OPTIONS.get(tz_key, timezone.utc)
            tz_short = tz_short_label(tz_key)

            win = tk.Toplevel(self)
            win.title("Interactive Timeline Density Chart")
            win.geometry("960x490")
            win.configure(bg=t["BG"])
            win.bind("<Escape>", lambda _: win.destroy())

            tk.Label(win, text=f"EVENT DENSITY ({tz_short}) — hover for breakdown · drag to zoom time range",
                     font=(self._ui_font, 10, "bold"), fg=t["ACCENT"], bg=t["BG"]).pack(pady=(10, 4))
            cv = tk.Canvas(win, bg=t["BG2"], highlightthickness=1, highlightbackground=t["BORDER"])
            cv.pack(fill="both", expand=True, padx=14, pady=(0, 6))

            sel_var = tk.StringVar(value="Drag horizontally across chart bars to select a time range.")
            ctrl = tk.Frame(win, bg=t["BG"])
            ctrl.pack(fill="x", padx=14, pady=(0, 4))
            tk.Label(ctrl, textvariable=sel_var, font=(self._ui_font, 8), fg=t["TEXT2"], bg=t["BG"]).pack(side="left")
            apply_btn = self._btn(ctrl, "Apply Selection", lambda: _apply_brush(), "btn_ok", padx=10, pady=2)
            apply_btn.config(state="disabled")
            apply_btn.pack(side="right")

            legend = tk.Frame(win, bg=t["BG"])
            legend.pack(fill="x", padx=14, pady=(0, 8))
            snap = list(self.filtered_events)
            app_tot: dict[str, int] = defaultdict(int)
            for e in snap:
                app_tot[e["app"]] += 1
            for a, _ in sorted(app_tot.items(), key=lambda kv: -kv[1])[:9]:
                tk.Label(legend, text="●", fg=APP_COLORS.get(a, "#94A3B8"), bg=t["BG"], font=(self._ui_font, 9)).pack(side="left", padx=(4, 1))
                tk.Label(legend, text=a[:16], fg=t["TEXT2"], bg=t["BG"], font=(self._ui_font, 7)).pack(side="left", padx=(0, 8))

            cs: dict = {"d_min": None, "span": 1.0, "n_b": 1, "bs": 1.0, "buckets": {}, "pad_l": 56, "cw": 1, "ch": 1, "pad_t": 18, "bx0": None, "rng": None}

            def _apply_brush():
                if not cs["rng"]:
                    return
                dt0, dt1 = cs["rng"]
                self.date_from_var.set(dt0.astimezone(tz_obj).strftime("%Y-%m-%d %H:%M:%S"))
                self.date_to_var.set(dt1.astimezone(tz_obj).strftime("%Y-%m-%d %H:%M:%S"))
                self._apply_filter()
                win.destroy()

            def _draw(_=None):
                cv.delete("all")
                W, H = cv.winfo_width(), cv.winfo_height()
                if W < 80 or H < 80:
                    return
                pad_l, pad_r, pad_t, pad_b = 56, 18, 18, 36
                d_min = min(e["datetime"] for e in snap)
                d_max = max(e["datetime"] for e in snap)
                span = max(1.0, (d_max - d_min).total_seconds())
                n_b = max(1, min(90, max(20, W // 12), len(snap)))
                bs = span / n_b
                buckets: dict[int, dict[str, int]] = defaultdict(lambda: defaultdict(int))
                del_b: dict[int, int] = defaultdict(int)
                for e in snap:
                    b = min(n_b - 1, int((e["datetime"] - d_min).total_seconds() / bs))
                    buckets[b][e["app"]] += 1
                    if e.get("record_state") == "Deleted":
                        del_b[b] += 1
                mx = max((sum(v.values()) for v in buckets.values()), default=1)
                cw, ch = W - pad_l - pad_r, H - pad_t - pad_b
                bw = max(2.0, cw / n_b - 1)
                cs.update({"d_min": d_min, "span": span, "n_b": n_b, "bs": bs, "buckets": buckets, "del_b": del_b, "cw": cw, "ch": ch})
                for i in range(5):
                    y = pad_t + ch - (ch * i // 4)
                    cv.create_line(pad_l, y, W - pad_r, y, fill=t["BORDER"], dash=(2, 4))
                    cv.create_text(pad_l - 6, y, text=str(mx * i // 4), anchor="e", fill=t["TEXT2"], font=(self._mono, 7))
                for b in range(n_b):
                    x0 = pad_l + b * (cw / n_b)
                    yb = pad_t + ch
                    for app, cnt in buckets[b].items():
                        bh = max(1, int(ch * cnt / mx))
                        cv.create_rectangle(x0, yb - bh, x0 + bw, yb, fill=APP_COLORS.get(app, "#94A3B8"), outline="")
                        yb -= bh
                    if del_b[b]:
                        cv.create_oval(x0 + bw / 2 - 3, yb - 7, x0 + bw / 2 + 3, yb - 1, fill=t["CARVE_ACC"], outline="")
                for i in range(6):
                    x = pad_l + cw * i // 5
                    dt = d_min + timedelta(seconds=span * i / 5)
                    cv.create_text(x, pad_t + ch + 10, text=dt.astimezone(tz_obj).strftime("%m-%d %H:%M"), anchor="n", fill=t["TEXT2"], font=(self._mono, 7))

            def _hover(ev):
                cv.delete("tip")
                if not cs["d_min"] or not (cs["pad_l"] <= ev.x <= cs["pad_l"] + cs["cw"]):
                    return
                b = max(0, min(cs["n_b"] - 1, int((ev.x - cs["pad_l"]) / cs["cw"] * cs["n_b"])))
                dt0 = cs["d_min"] + timedelta(seconds=b * cs["bs"])
                bmap = cs["buckets"].get(b, {})
                lines = [f"{dt0.astimezone(tz_obj).strftime('%Y-%m-%d %H:%M')} · {sum(bmap.values()):,} events"]
                if cs.get("del_b", {}).get(b):
                    lines.append(f"  ☠ Deleted: {cs['del_b'][b]}")
                lines += [f"  {a[:18]}: {c}" for a, c in sorted(bmap.items(), key=lambda x: -x[1])[:3]]
                tx = ev.x + 12 if ev.x < cs["cw"] - 160 else ev.x - 190
                tid = cv.create_text(tx + 5, max(12, ev.y - 36), text="\n".join(lines), anchor="nw", fill=t["TIP_FG"], font=(self._mono, 7), tags="tip")
                bb = cv.bbox(tid)
                if bb:
                    rid = cv.create_rectangle(bb[0] - 5, bb[1] - 4, bb[2] + 5, bb[3] + 4, fill=t["TIP_BG"], outline=t["BORDER"], tags="tip")
                    cv.tag_lower(rid, tid)

            def _bstart(ev):
                cs["bx0"] = ev.x
                cv.delete("brush")

            def _bdrag(ev):
                if cs["bx0"] is None:
                    return
                cv.delete("brush")
                x0, x1 = max(cs["pad_l"], min(cs["pad_l"] + cs["cw"], cs["bx0"])), max(cs["pad_l"], min(cs["pad_l"] + cs["cw"], ev.x))
                cv.create_rectangle(min(x0, x1), cs["pad_t"], max(x0, x1), cs["pad_t"] + cs["ch"], fill=t["BRUSH_BG"], stipple="gray25", outline=t["BRUSH_BG"], tags="brush")

            def _bend(ev):
                x0 = cs["bx0"]
                cs["bx0"] = None
                if x0 is None or not cs["d_min"] or abs(ev.x - x0) < 6:
                    return
                f0 = max(0.0, min(1.0, (min(x0, ev.x) - cs["pad_l"]) / cs["cw"]))
                f1 = max(0.0, min(1.0, (max(x0, ev.x) - cs["pad_l"]) / cs["cw"]))
                dt0 = cs["d_min"] + timedelta(seconds=f0 * cs["span"])
                dt1 = cs["d_min"] + timedelta(seconds=f1 * cs["span"])
                cs["rng"] = (dt0, dt1)
                n_in = sum(1 for e in snap if dt0 <= e["datetime"] <= dt1)
                sel_var.set(f"Selected {dt0.astimezone(tz_obj).strftime('%Y-%m-%d %H:%M')} → {dt1.astimezone(tz_obj).strftime('%H:%M')} ({n_in:,} events)")
                apply_btn.config(state="normal")

            cv.bind("<Configure>", _draw)
            cv.bind("<Motion>", _hover)
            cv.bind("<Leave>", lambda _: cv.delete("tip"))
            cv.bind("<ButtonPress-1>", _bstart)
            cv.bind("<B1-Motion>", _bdrag)
            cv.bind("<ButtonRelease-1>", _bend)
            win.after(80, _draw)

        # ── DB Health, Case Metadata, Artifact Report, App Picker, Calendar ───

        def _show_db_health(self):
            t = self.T
            d = self.diagnostics
            win = tk.Toplevel(self)
            win.title("Database Health & Triage Diagnostics")
            win.geometry("880x540")
            win.configure(bg=t["BG"])
            win.bind("<Escape>", lambda _: win.destroy())

            tk.Label(
                win,
                text=f"DBs: {d['total_dbs_scanned']} · WAL: {len(d['wal_replayed'])} · Freelist: {len(d['freelist_dbs'])} · Encrypted/Err: {len(d['encrypted_or_invalid'])} · Truncated: {len(d['truncated_tables'])} · Zero-wiped: {len(d.get('secure_delete_dbs', []))}",
                font=(self._ui_font, 9, "bold"), fg=t["ACCENT"], bg=t["BG"],
            ).pack(anchor="w", padx=14, pady=(10, 6))
            nb = ttk.Notebook(win)
            nb.pack(fill="both", expand=True, padx=14, pady=(0, 8))

            def _tab(title: str, lines: list[str], empty: str):
                frm = tk.Frame(nb, bg=t["BG2"])
                nb.add(frm, text=title)
                txt = tk.Text(frm, font=(self._mono, 8), fg=t["TEXT"], bg=t["BG2"], relief="flat", wrap="none")
                vs = ttk.Scrollbar(frm, orient="vertical", command=txt.yview)
                hs = ttk.Scrollbar(frm, orient="horizontal", command=txt.xview)
                txt.config(yscrollcommand=vs.set, xscrollcommand=hs.set)
                vs.pack(side="right", fill="y")
                hs.pack(side="bottom", fill="x")
                txt.pack(fill="both", expand=True)
                txt.insert("end", "\n".join(lines) if lines else empty)
                txt.config(state="disabled")

            _tab(f"Encrypted/Err ({len(d['encrypted_or_invalid'])})",
                 [f"{r['db_file']:<30} {r.get('size',0):>10,} B | {r['reason']}\n  {r['db_path']}" for r in d["encrypted_or_invalid"]],
                 "None detected.")
            _tab(f"WAL Replayed ({len(d['wal_replayed'])})",
                 [f"{r['db_file']:<30} {r['app']:<22} WAL: {r['wal_size']:>10,} B\n  {r['db_path']}" for r in d["wal_replayed"]],
                 "No active -wal sidecars replayed.")
            _tab(f"Freelist ({len(d['freelist_dbs'])})",
                 [f"{r['db_file']:<30} {r['app']:<20} {r['freelist_count']:>6,} pages (~{r['free_bytes']/1024:,.1f} KB)\n  {r['db_path']}" for r in sorted(d["freelist_dbs"], key=lambda x: -x["freelist_count"])],
                 "No freelist pages found.")
            _tab(f"Truncated ({len(d['truncated_tables'])})",
                 [f"{r['db_file']:<30} {r['table']:<26} cap {r['limit']:,}\n  {r['db_path']}" for r in d["truncated_tables"]],
                 "No tables truncated.")
            _tab(f"Journals ({len(d.get('journal_files', []))})",
                 [f"{r['db_file']:<30} {r['app']:<22} journal: {r['journal_size']:>10,} B\n  {r['db_path']}" for r in d.get("journal_files", [])],
                 "No non-empty rollback -journal sidecars detected.")
            _tab(f"Zero-Wiped ({len(d.get('secure_delete_dbs', []))})",
                 [f"{nm} — freed pages/freeblocks appear zero-filled (likely PRAGMA secure_delete=ON or VACUUM)" for nm in d.get("secure_delete_dbs", [])],
                 "No zero-wiped databases flagged.")
            _tab(f"Skipped Tables ({len(d.get('skipped_tables', []))})",
                 [f"{r['db_file']:<28} {r['table']:<24} | {r['reason']}\n  {r['db_path']}" for r in d.get("skipped_tables", [])],
                 "No tables skipped due to errors.")
            _tab(f"Artifact Errors ({len(d.get('artifact_errors', []))})",
                 list(d.get("artifact_errors", [])),
                 "No device artifact parsing errors logged.")

            bf = tk.Frame(win, bg=t["BG"])
            bf.pack(pady=(0, 10))
            self._btn(bf, "Export Diagnostics JSON", self._export_diag_json, "btn_ok").pack(side="left", padx=6)
            self._btn(bf, "Close", win.destroy, "btn_subtle").pack(side="left", padx=6)

        def _show_case_info(self):
            t = self.T
            win = tk.Toplevel(self)
            win.title("Evidence Source & SHA-256 Integrity")
            win.geometry("620x195")
            win.configure(bg=t["BG"])
            win.grab_set()
            win.bind("<Escape>", lambda _: win.destroy())
            tk.Label(win, text="Evidence Source & Integrity", font=(self._ui_font, 11, "bold"), fg=t["ACCENT"], bg=t["BG"]).pack(anchor="w", padx=14, pady=(12, 6))
            tk.Label(win, text=f"Source: {self.case_meta.get('source_path') or '(none)'}", font=(self._mono, 8), fg=t["TEXT"], bg=t["BG"], wraplength=580, justify="left").pack(anchor="w", padx=14, pady=3)
            sha = self.case_meta.get("sha256") or "(Computing or no DBs loaded…)"
            tk.Label(win, text=f"SHA-256: {sha}", font=(self._mono, 8), fg=t["ACCENT2"], bg=t["BG"], wraplength=580, justify="left").pack(anchor="w", padx=14, pady=3)
            bf = tk.Frame(win, bg=t["BG"])
            bf.pack(pady=(14, 10))
            if self.case_meta.get("sha256"):
                self._btn(bf, "Copy SHA-256", lambda: (self.clipboard_clear(), self.clipboard_append(self.case_meta["sha256"])), "btn_accent").pack(side="left", padx=6)
            self._btn(bf, "Close", win.destroy, "btn_subtle").pack(side="left", padx=6)

        def _show_artifact_report(self, di: dict):
            t = self.T
            win = tk.Toplevel(self)
            win.title("Device System Artifact Report")
            win.geometry("820x520")
            win.configure(bg=t["BG"])
            win.bind("<Escape>", lambda _: win.destroy())
            setup_dt = di.get("device_setup_date")
            tk.Label(win, text="Device System Artifact Report", font=(self._ui_font, 11, "bold"), fg=t["ACCENT"], bg=t["BG"]).pack(anchor="w", padx=14, pady=(10, 2))
            tk.Label(win, text=f"Estimated device setup: {setup_dt.strftime('%Y-%m-%d %H:%M:%S')} UTC" if setup_dt else "No setup date detected.",
                     font=(self._ui_font, 9, "bold"), fg=t["ACCENT2"], bg=t["BG"]).pack(anchor="w", padx=14, pady=(0, 6))
            txt = tk.Text(win, font=(self._mono, 8), fg=t["TEXT"], bg=t["BG2"], relief="flat", wrap="none")
            vs = ttk.Scrollbar(win, orient="vertical", command=txt.yview)
            txt.config(yscrollcommand=vs.set)
            vs.pack(side="right", fill="y", padx=(0, 12), pady=(0, 8))
            txt.pack(fill="both", expand=True, padx=(14, 0), pady=(0, 8))
            for s in sorted(di.get("sources", []), key=lambda x: x["date"]):
                txt.insert("end", f"{s['artifact']:<26} {s['date'].strftime('%Y-%m-%d')}  {s['detail']}\n")
            pkgs = di.get("packages", {})
            if pkgs:
                txt.insert("end", f"\nPACKAGES ({len(pkgs)})\n" + "-" * 80 + "\n")
                for pkg, info in sorted(pkgs.items(), key=lambda x: x[1].get("first_install", datetime.max.replace(tzinfo=timezone.utc)))[:200]:
                    fi = info.get("first_install")
                    txt.insert("end", f"{pkg[:48]:<50} {fi.strftime('%Y-%m-%d %H:%M') if fi else 'N/A'}\n")
            txt.config(state="disabled")
            bf = tk.Frame(win, bg=t["BG"])
            bf.pack(pady=(0, 10))
            if setup_dt:
                self._btn(bf, "Filter From Setup Date", lambda: (self._filter_from_setup_date(), win.destroy()), "btn_ok").pack(side="left", padx=6)
            self._btn(bf, "Close", win.destroy, "btn_subtle").pack(side="left", padx=6)

        def _update_app_btn_label(self):
            if not self.selected_apps:
                self._app_btn_var.set("All")
            elif len(self.selected_apps) == 1:
                self._app_btn_var.set(next(iter(self.selected_apps))[:20])
            else:
                self._app_btn_var.set(f"{len(self.selected_apps)} apps")

        def _open_app_picker(self):
            t = self.T
            apps = sorted(self.active_apps)
            win = tk.Toplevel(self)
            win.title("Filter by App")
            win.configure(bg=t["BG"])
            win.grab_set()
            win.bind("<Escape>", lambda _: win.destroy())
            bx = self.app_combo_btn.winfo_rootx()
            by = self.app_combo_btn.winfo_rooty() + self.app_combo_btn.winfo_height()
            win.geometry(f"320x460+{bx}+{by}")
            s_var = tk.StringVar()
            se = tk.Entry(win, textvariable=s_var, font=(self._ui_font, 9), bg=t["BG2"], fg=t["TEXT"], relief="flat", highlightthickness=1, highlightbackground=t["BORDER"])
            se.pack(fill="x", padx=10, pady=(10, 4), ipady=2)
            outer = tk.Frame(win, bg=t["BORDER"], bd=1)
            outer.pack(fill="both", expand=True, padx=10, pady=4)
            cv = tk.Canvas(outer, bg=t["BG2"], highlightthickness=0)
            vs = ttk.Scrollbar(outer, orient="vertical", command=cv.yview)
            cv.configure(yscrollcommand=vs.set)
            vs.pack(side="right", fill="y")
            cv.pack(side="left", fill="both", expand=True)
            inner = tk.Frame(cv, bg=t["BG2"])
            cw = cv.create_window((0, 0), window=inner, anchor="nw")
            inner.bind("<Configure>", lambda _: cv.configure(scrollregion=cv.bbox("all")))
            cv.bind("<Configure>", lambda e: cv.itemconfig(cw, width=e.width))
            _bind_mousewheel(outer, cv)
            cvars = {a: tk.BooleanVar(value=(a in self.selected_apps)) for a in apps}
            def _rebuild(*_):
                for w in inner.winfo_children():
                    w.destroy()
                ft = s_var.get().lower().strip()
                for a in apps:
                    if ft and ft not in a.lower():
                        continue
                    tk.Checkbutton(inner, text=a, variable=cvars[a], font=(self._ui_font, 8), fg=t["TEXT"], bg=t["BG2"], selectcolor=t["BG3"], anchor="w", highlightthickness=0, bd=0).pack(fill="x", padx=6, pady=1)
            s_var.trace_add("write", _rebuild)
            _rebuild()
            bf = tk.Frame(win, bg=t["BG"])
            bf.pack(fill="x", padx=10, pady=(4, 10))
            def _apply():
                self.selected_apps = {a for a, v in cvars.items() if v.get()}
                self._update_app_btn_label()
                self._apply_filter()
                win.destroy()
            self._btn(bf, "Apply", _apply, "btn_ok").pack(side="left", padx=(0, 6))
            self._btn(bf, "Clear", lambda: [v.set(False) for v in cvars.values()], "btn_subtle").pack(side="left")
            self._btn(bf, "Close", win.destroy, "btn_warn").pack(side="right")
            se.focus_set()

        def _pick_date(self, target_var: tk.StringVar):
            t = self.T
            win = tk.Toplevel(self)
            win.title("Pick Date")
            win.configure(bg=t["BG"])
            win.resizable(False, False)
            win.grab_set()
            win.bind("<Escape>", lambda _: win.destroy())
            now = datetime.now(TZ_OPTIONS.get(self.tz_var.get(), timezone.utc))
            try:
                pre = datetime.strptime(target_var.get().strip()[:10], "%Y-%m-%d")
                cy, cm = pre.year, pre.month
            except Exception:
                cy, cm = now.year, now.month
            st = {"y": cy, "m": cm, "d": None}
            hv = tk.StringVar()
            df = tk.Frame(win, bg=t["BG"])
            def _render():
                hv.set(datetime(st["y"], st["m"], 1).strftime("%B %Y"))
                for w in df.winfo_children():
                    w.destroy()
                for c, dn in enumerate(("Mo", "Tu", "We", "Th", "Fr", "Sa", "Su")):
                    tk.Label(df, text=dn, font=(self._ui_font, 8, "bold"), fg=t["ACCENT"], bg=t["BG"], width=3).grid(row=0, column=c)
                for r, wk in enumerate(calendar.monthcalendar(st["y"], st["m"]), 1):
                    for c, d in enumerate(wk):
                        if d == 0:
                            tk.Label(df, text="", bg=t["BG"], width=3).grid(row=r, column=c)
                        else:
                            sel = d == st["d"]
                            tk.Button(df, text=str(d), width=3, font=(self._mono, 8), fg="#FFFFFF" if sel else t["TEXT"], bg=t["ACCENT"] if sel else t["BG2"], relief="flat", bd=0, command=lambda dd=d: (st.__setitem__("d", dd), _render())).grid(row=r, column=c, padx=1, pady=1)
            def _step(delta: int):
                m, y = st["m"] + delta, st["y"]
                if m < 1: m, y = 12, y - 1
                elif m > 12: m, y = 1, y + 1
                st["m"], st["y"] = m, y
                _render()
            nav = tk.Frame(win, bg=t["BG"])
            nav.pack(padx=10, pady=(10, 4))
            tk.Button(nav, text="◀", command=lambda: _step(-1), fg=t["ACCENT"], bg=t["BG"], relief="flat").pack(side="left")
            tk.Label(nav, textvariable=hv, font=(self._ui_font, 9, "bold"), fg=t["TEXT"], bg=t["BG"], width=16).pack(side="left")
            tk.Button(nav, text="▶", command=lambda: _step(1), fg=t["ACCENT"], bg=t["BG"], relief="flat").pack(side="left")
            df.pack(padx=10, pady=4)
            tv_var = tk.StringVar(value="00:00:00")
            tf = tk.Frame(win, bg=t["BG"])
            tf.pack(pady=4)
            tk.Label(tf, text="Time:", fg=t["TEXT2"], bg=t["BG"], font=(self._ui_font, 8)).pack(side="left")
            tk.Entry(tf, textvariable=tv_var, width=10, bg=t["BG2"], fg=t["TEXT"], relief="flat").pack(side="left", padx=6)
            def _apply():
                if st["d"] is None:
                    return
                tv = tv_var.get().strip() or "00:00:00"
                target_var.set(f"{st['y']:04d}-{st['m']:02d}-{st['d']:02d} {tv}")
                win.destroy()
            bf = tk.Frame(win, bg=t["BG"])
            bf.pack(pady=(4, 10))
            self._btn(bf, "Set Date", _apply, "btn_ok").pack(side="left", padx=4)
            self._btn(bf, "Cancel", win.destroy, "btn_subtle").pack(side="left", padx=4)
            _render()

        # ── Exports & Session Persistence ─────────────────────────────────────

        def _export_csv(self):
            if not self.filtered_events:
                return messagebox.showinfo("No Data", "Nothing to export.")
            fp = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")], title="Export Timeline CSV")
            if fp:
                export_events_csv(self.filtered_events, fp, tz_key=self.tz_var.get(), write_audit=True, case_meta=self.case_meta, active_filters=self._active_filters_dict())
                messagebox.showinfo("Export Complete", f"Saved {len(self.filtered_events):,} events + .audit.json manifest to:\n{fp}")

        def _export_json(self):
            if not self.filtered_events:
                return messagebox.showinfo("No Data", "Nothing to export.")
            fp = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON", "*.json")], title="Export Timeline JSON")
            if fp:
                export_events_json(self.filtered_events, fp, tz_key=self.tz_var.get(), write_audit=True, case_meta=self.case_meta, active_filters=self._active_filters_dict())
                messagebox.showinfo("Export Complete", f"Saved {len(self.filtered_events):,} events + .audit.json manifest to:\n{fp}")

        def _export_html(self):
            if not self.filtered_events:
                return messagebox.showinfo("No Data", "Nothing to export.")
            fp = filedialog.asksaveasfilename(defaultextension=".html", filetypes=[("HTML Report", "*.html")], title="Export Interactive HTML Report")
            if fp:
                export_html_report(
                    self.filtered_events, self.device_info, self.diagnostics, fp,
                    tz_key=self.tz_var.get(), noise_preset=self.noise_preset_var.get(), case_meta=self.case_meta,
                )
                messagebox.showinfo("Report Saved", f"Interactive HTML report written to:\n{fp}")

        def _export_carved_csv(self):
            cts = [e for e in self.events if e.get("record_state") == "Deleted"]
            cfr = self.diagnostics.get("carved_fragments", [])
            if not cts and not cfr:
                return messagebox.showinfo("No Carved Data", "No deleted records or fragments recovered.")
            fp = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")], title="Export Carved Data CSV")
            if fp:
                export_carved_csv(cts, cfr, fp)
                messagebox.showinfo("Export Complete", f"Saved {len(cts) + len(cfr):,} carved items to:\n{fp}")

        def _export_carved_json(self):
            cts = [e for e in self.events if e.get("record_state") == "Deleted"]
            cfr = self.diagnostics.get("carved_fragments", [])
            if not cts and not cfr:
                return messagebox.showinfo("No Carved Data", "No deleted records or fragments recovered.")
            fp = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON", "*.json")], title="Export Carved Data JSON")
            if fp:
                export_carved_json(cts, cfr, fp)
                messagebox.showinfo("Export Complete", f"Saved {len(cts) + len(cfr):,} carved items to:\n{fp}")

        def _export_diag_json(self):
            fp = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON", "*.json")], title="Export Diagnostics Report")
            if fp:
                export_diagnostics_json(self.device_info, self.diagnostics, fp, case_meta=self.case_meta)
                messagebox.showinfo("Saved", f"Diagnostics written to:\n{fp}")

        def _active_filters_dict(self) -> dict:
            return {
                "noise_preset": self.noise_preset_var.get(),
                "hidden_noise_tags": sorted(self.hidden_noise_tags),
                "audit_noise": bool(self.audit_noise_var.get()),
                "protect_carved": bool(self.protect_carved_var.get()),
                "bucket_mode": self.bucket_mode,
                "state_filter": self.state_filter_var.get(),
                "min_confidence": self.min_conf_var.get(),
                "content_only": bool(self.content_only_var.get()),
                "selected_apps": sorted(self.selected_apps),
                "excluded_apps": sorted(self.excluded_apps),
                "excluded_tables": sorted(self.excluded_tables),
                "date_from": self.date_from_var.get(),
                "date_to": self.date_to_var.get(),
                "search": self.search_var.get(),
                "regex": bool(self.regex_var.get()),
            }

        def _save_session(self):
            if not self.events:
                return messagebox.showinfo("No Data", "Load an extraction first.")
            fp = filedialog.asksaveasfilename(defaultextension=".aftsession.json", filetypes=[("AFT Session", "*.aftsession.json"), ("JSON", "*.json")], title="Save Session")
            if not fp:
                return
            payload = {
                "version": __version__,
                "case_meta": self.case_meta,
                "selected_apps": sorted(self.selected_apps),
                "excluded_apps": sorted(self.excluded_apps),
                "excluded_tables": sorted(self.excluded_tables),
                "hidden_noise_tags": sorted(self.hidden_noise_tags),
                "noise_preset": self.noise_preset_var.get(),
                "audit_noise": self.audit_noise_var.get(),
                "protect_carved": self.protect_carved_var.get(),
                "bucket_mode": self.bucket_mode,
                "burst_window_s": self.burst_window_s,
                "custom_noise_rules": self.custom_noise_rules,
                "state_filter": self.state_filter_var.get(),
                "search": self.search_var.get(),
                "regex": self.regex_var.get(),
                "content_only": self.content_only_var.get(),
                "min_confidence": self.min_conf_var.get(),
                "date_from": self.date_from_var.get(),
                "date_to": self.date_to_var.get(),
                "tz": self.tz_var.get(),
                "row_cap": self.row_cap_var.get(),
                "replay_wal": self.replay_wal_var.get(),
                "carve_deleted": self.carve_deleted_var.get(),
                "show_col_lines": self.show_col_lines_var.get(),
                "theme": self._theme_name,
                "columns": {k: v.get() for k, v in self.col_visible.items()},
            }
            with open(fp, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, ensure_ascii=False)
            self._status_var.set(f"Session saved → {os.path.basename(fp)}")

        def _load_session(self):
            fp = filedialog.askopenfilename(filetypes=[("AFT Session", "*.aftsession.json"), ("JSON", "*.json"), ("All", "*.*")], title="Load Session")
            if not fp:
                return
            try:
                with open(fp, "r", encoding="utf-8") as f:
                    s = json.load(f)
            except Exception as ex:
                return messagebox.showerror("Load Error", str(ex))

            if isinstance(s.get("case_meta"), dict):
                self.case_meta.update(s["case_meta"])
            self.selected_apps = {a for a in s.get("selected_apps", []) if not self.active_apps or a in self.active_apps}
            self.excluded_apps = set(s.get("excluded_apps", []))
            self.excluded_tables = set(s.get("excluded_tables", []))
            self.hidden_noise_tags = set(s.get("hidden_noise_tags", []))
            self.noise_preset_var.set(s.get("noise_preset", "Custom" if self.hidden_noise_tags else "All (Raw)"))
            self.audit_noise_var.set(bool(s.get("audit_noise", False)))
            self.protect_carved_var.set(bool(s.get("protect_carved", True)))
            self.bucket_mode = s.get("bucket_mode", "summary_or_empty")
            self.burst_window_s = int(s.get("burst_window_s", 60))
            self.custom_noise_rules = list(s.get("custom_noise_rules", []))
            if s.get("state_filter") in ("All", "Live", "WAL", "Deleted"):
                self.state_filter_var.set(s["state_filter"])
            self.search_var.set(s.get("search", ""))
            self.regex_var.set(bool(s.get("regex", False)))
            self.content_only_var.set(bool(s.get("content_only", False)))
            if s.get("min_confidence") in ("All", "High+Med", "High only"):
                self.min_conf_var.set(s["min_confidence"])
            self.date_from_var.set(s.get("date_from", ""))
            self.date_to_var.set(s.get("date_to", ""))
            if s.get("tz") in TZ_OPTIONS:
                self.tz_var.set(s["tz"])
                ts = tz_short_label(s["tz"])
                self._from_lbl_var.set(f"From ({ts}):")
                self._to_lbl_var.set(f"To ({ts}):")
            if s.get("row_cap") in ROW_CAP_OPTIONS:
                self.row_cap_var.set(s["row_cap"])
            if "replay_wal" in s:
                self.replay_wal_var.set(bool(s["replay_wal"]))
            if "carve_deleted" in s:
                self.carve_deleted_var.set(bool(s["carve_deleted"]))
            if "show_col_lines" in s:
                self.show_col_lines_var.set(bool(s["show_col_lines"]))
                self._schedule_col_lines()
            cols = s.get("columns", {})
            for cid, var in self.col_visible.items():
                if cid in cols:
                    var.set(bool(cols[cid]))
            self._apply_column_visibility()
            legacy_theme = {"Midnight Slate": "Dark", "Cyber Teal": "Dark", "Nord Frost": "Dark", "Daylight Lab": "Light"}
            loaded_theme = legacy_theme.get(s.get("theme"), s.get("theme"))
            if loaded_theme in THEMES:
                self._set_theme(loaded_theme)
            self._update_app_btn_label()
            self._reclassify_noise()
            self._status_var.set(f"Session loaded ← {os.path.basename(fp)}")

        def destroy(self):
            cleanup_temp_dir(self.tmp_dir)
            cleanup_temp_dir(self.wal_tmp_dir)
            super().destroy()

    app = AndroidTimelineApp()
    app.mainloop()
    return 0
