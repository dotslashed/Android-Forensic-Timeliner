#!/usr/bin/env python3
"""
Android Forensic Timeline Builder
Pure Python 3.10+ stdlib + tkinter/ttk — zero pip installs required.

Run with no arguments to launch the GUI, or pass --input / --out / --no-gui
for headless CLI triage.
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
import time
import zipfile

# Ensure sibling `aft` package is importable regardless of cwd
_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from aft import __version__
from aft.constants import resolve_tz_arg
from aft.exporters import (
    export_carved_csv, export_carved_json, export_diagnostics_json,
    export_events_csv, export_events_json, export_html_report,
)
from aft.noise import ALL_NOISE_IDS, CLI_PRESET_MAP, NOISE_PRESETS
from aft.parser import (
    cleanup_temp_dir, compute_file_sha256, compute_folder_manifest_sha256, filter_events,
    register_temp_dir, run_extraction_pipeline, safe_extract_zip,
)
from aft.timestamps import parse_date_in_tz


def run_cli(args: argparse.Namespace) -> int:
    src = os.path.abspath(args.input)
    if not os.path.exists(src):
        print(f"[ERROR] Input path not found: {src}", file=sys.stderr)
        return 1

    extract_tmp = None
    wal_tmp = register_temp_dir(tempfile.mkdtemp(prefix="aft3_cli_wal_"))
    try:
        root = src
        case_meta = {"source_path": src, "sha256": "", "notes": args.notes or ""}
        if os.path.isfile(src):
            if args.hash_input:
                case_meta["sha256"] = compute_file_sha256(src) or ""
            if zipfile.is_zipfile(src):
                extract_tmp = register_temp_dir(tempfile.mkdtemp(prefix="aft3_cli_zip_"))
                print(f"[*] Extracting ZIP: {src}")
                safe_extract_zip(src, extract_tmp)
                root = extract_tmp
            else:
                single_dir = register_temp_dir(tempfile.mkdtemp(prefix="aft3_cli_db_"))
                shutil.copy2(src, os.path.join(single_dir, os.path.basename(src)))
                for side in ("-wal", "-shm"):
                    if os.path.isfile(src + side):
                        shutil.copy2(src + side, os.path.join(single_dir, os.path.basename(src) + side))
                root = single_dir

        tz_key, tz_obj = resolve_tz_arg(args.tz)
        t0 = time.monotonic()

        def _status(m: str):
            print(f"[*] {m}")

        def _prog(done: int, total: int, n_evs: int, msg: str):
            if done == total or done % 25 == 0:
                print(f"    {msg}")

        events, device_info, diag = run_extraction_pipeline(
            root=root,
            max_rows=args.max_rows,
            replay_wal=not args.no_wal,
            wal_tmp_root=wal_tmp,
            carve_deleted=not args.no_carve,
            carve_max_mb=args.carve_max_mb,
            carve_raw_fragments=not args.no_raw_fragments,
            burst_window_s=args.burst_window,
            bucket_mode=args.bucket_mode,
            status_cb=_status,
            progress_cb=_prog,
        )
        elapsed = time.monotonic() - t0

        preset_label = CLI_PRESET_MAP.get(args.noise_preset, "All (Raw)")
        hidden_noise = set(NOISE_PRESETS[preset_label])
        if args.hide_noise:
            for tag in args.hide_noise.split(","):
                t = tag.strip()
                if t in ALL_NOISE_IDS:
                    hidden_noise.add(t)
                elif t:
                    print(f"[WARN] Unknown noise tag ignored: {t}", file=sys.stderr)

        sel_apps = {a.strip() for a in args.apps.split(",") if a.strip()} if args.apps else None
        exc_apps = {a.strip() for a in args.exclude_apps.split(",") if a.strip()} if args.exclude_apps else None
        exc_tbls = {t.strip() for t in args.exclude_tables.split(",") if t.strip()} if args.exclude_tables else None

        dt_from = parse_date_in_tz(args.since, tz_obj, is_end=False) if args.since else None
        dt_to = parse_date_in_tz(args.until, tz_obj, is_end=True) if args.until else None
        if args.from_setup and device_info.get("device_setup_date"):
            s_dt = device_info["device_setup_date"]
            dt_from = max(dt_from, s_dt) if dt_from else s_dt

        filtered, rx_err = filter_events(
            events,
            selected_apps=sel_apps,
            excluded_apps=exc_apps,
            excluded_tables=exc_tbls,
            dt_from=dt_from,
            dt_to=dt_to,
            content_only=args.content_only,
            min_confidence=args.min_confidence,
            state_filter=args.state,
            hidden_noise_tags=hidden_noise,
            audit_noise_only=args.audit_noise,
            protect_carved=not args.no_protect_carved,
            search=args.search or "",
            regex_mode=bool(args.regex),
        )
        if rx_err:
            print(f"[ERROR] Invalid regex: {rx_err}", file=sys.stderr)
            return 2

        setup_str = (
            device_info["device_setup_date"].strftime("%Y-%m-%d %H:%M:%S UTC")
            if device_info.get("device_setup_date") else "Unknown"
        )
        print(
            f"[+] Parsed {len(events):,} events ({len(filtered):,} visible, preset={preset_label}) "
            f"across {diag['total_dbs_scanned']} DB(s) in {elapsed:.1f}s"
        )
        print(
            f"[+] Carved: {diag['carved_ts_count']:,} TS records + {diag['carved_frag_count']:,} fragments | "
            f"WAL: {len(diag['wal_replayed'])} | Freelist DBs: {len(diag['freelist_dbs'])} | "
            f"Zero-wiped DBs: {len(diag.get('secure_delete_dbs', []))} | Setup: {setup_str}"
        )

        if args.hash_input and not case_meta["sha256"] and diag.get("db_files"):
            case_meta["sha256"] = compute_folder_manifest_sha256(diag["db_files"], root=root) or ""
        active_filters = {
            "noise_preset": preset_label,
            "hidden_noise_tags": sorted(hidden_noise),
            "audit_noise": bool(args.audit_noise),
            "protect_carved": not args.no_protect_carved,
            "bucket_mode": args.bucket_mode,
            "state": args.state,
            "min_confidence": args.min_confidence,
            "content_only": bool(args.content_only),
            "search": args.search or "",
            "regex": bool(args.regex),
        }
        if args.out:
            fmt = (args.format or "").lower() or ("json" if args.out.lower().endswith(".json") else "csv")
            os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
            if fmt == "json":
                export_events_json(filtered, args.out, tz_key=tz_key, write_audit=not args.no_audit, case_meta=case_meta, active_filters=active_filters)
            else:
                export_events_csv(filtered, args.out, tz_key=tz_key, write_audit=not args.no_audit, case_meta=case_meta, active_filters=active_filters)
            print(f"[+] Wrote timeline ({fmt.upper()}) → {args.out}")

        if args.carved_out:
            carved_ts = [e for e in events if e.get("record_state") == "Deleted"]
            carved_fr = diag.get("carved_fragments", [])
            os.makedirs(os.path.dirname(os.path.abspath(args.carved_out)), exist_ok=True)
            if args.carved_out.lower().endswith(".json"):
                export_carved_json(carved_ts, carved_fr, args.carved_out)
            else:
                export_carved_csv(carved_ts, carved_fr, args.carved_out)
            print(f"[+] Wrote carved artifacts ({len(carved_ts)} TS + {len(carved_fr)} frags) → {args.carved_out}")

        if args.html_report:
            os.makedirs(os.path.dirname(os.path.abspath(args.html_report)), exist_ok=True)
            export_html_report(
                filtered, device_info, diag, args.html_report,
                tz_key=tz_key, noise_preset=preset_label, case_meta=case_meta,
            )
            print(f"[+] Wrote HTML report → {args.html_report}")

        if args.report:
            os.makedirs(os.path.dirname(os.path.abspath(args.report)), exist_ok=True)
            export_diagnostics_json(device_info, diag, args.report, case_meta=case_meta)
            print(f"[+] Wrote diagnostics JSON → {args.report}")

        return 0
    finally:
        cleanup_temp_dir(extract_tmp)
        cleanup_temp_dir(wal_tmp)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=f"Android Forensic Timeline Builder v{__version__} (GUI default; pass --input/--out for CLI)."
    )
    p.add_argument("--input", "-i", help="Path to Android extraction ZIP, folder, or single SQLite DB")
    p.add_argument("--out", "-o", help="Export filtered timeline to CSV or JSON")
    p.add_argument("--format", "-f", choices=("csv", "json"), help="Output format for --out")
    p.add_argument("--carved-out", help="Export carved deleted records + fragments (CSV or JSON)")
    p.add_argument("--html-report", help="Export self-contained interactive HTML forensic report")
    p.add_argument("--report", help="Export JSON diagnostics report")
    p.add_argument("--no-gui", action="store_true", help="Run headless without launching Tkinter GUI")
    p.add_argument("--tz", default="UTC", help="Timezone label or offset (e.g. UTC, IST, EET, +05:30)")
    p.add_argument("--from-setup", action="store_true", help="Keep only events on/after estimated device setup date")
    p.add_argument("--since", help="Start date/time in --tz (YYYY-MM-DD or YYYY-MM-DD HH:MM:SS)")
    p.add_argument("--until", help="End date/time in --tz (YYYY-MM-DD or YYYY-MM-DD HH:MM:SS)")
    p.add_argument("--apps", help="Comma-separated apps to include")
    p.add_argument("--exclude-apps", help="Comma-separated apps to exclude")
    p.add_argument("--exclude-tables", help="Comma-separated tables or db_file::table to exclude")
    p.add_argument("--search", help="Keyword filter (supports quotes and -exclude)")
    p.add_argument("--regex", action="store_true", help="Treat --search as regex")
    p.add_argument("--content-only", action="store_true", help="Keep only events with extracted content")
    p.add_argument("--min-confidence", choices=("all", "medium", "high"), default="all")
    p.add_argument("--state", choices=("All", "Live", "WAL", "Deleted"), default="All")
    p.add_argument("--noise-preset", choices=("all", "light", "triage", "strict"), default="all")
    p.add_argument("--hide-noise", help="Comma-separated noise tags to hide (e.g. system_telemetry,cache_temp)")
    p.add_argument("--audit-noise", action="store_true", help="Audit mode: output ONLY hidden noise events")
    p.add_argument("--burst-window", type=int, default=60, help="Near-duplicate burst window in seconds (default 60)")
    p.add_argument("--max-rows", type=int, default=0, help="Row cap per table (0 = unlimited)")
    p.add_argument("--no-wal", action="store_true", help="Disable WAL replay & WAL history carving")
    p.add_argument("--no-carve", action="store_true", help="Disable deleted data carving")
    p.add_argument("--no-raw-fragments", action="store_true", help="Disable raw fragment fallback carving")
    p.add_argument("--carve-max-mb", type=int, default=128, help="Skip carving DBs larger than N MB (0 = no cap)")
    p.add_argument("--hash-input", action="store_true", help="Compute SHA-256 hash of ZIP/DB input (or deterministic folder DB manifest)")
    p.add_argument("--no-audit", action="store_true", help="Disable .audit.json sidecar manifest creation for CSV/JSON exports")
    p.add_argument("--no-protect-carved", action="store_true", help="Allow noise presets to hide carved deleted records")
    p.add_argument("--bucket-mode", choices=("summary_or_empty", "all_exact_hour"), default="summary_or_empty", help="How to tag exact top-of-hour timestamps")
    p.add_argument("--notes", help="Optional analyst case notes for HTML/JSON reports")
    return p


def main() -> int:
    if len(sys.argv) == 1:
        from aft.gui import launch_gui
        return launch_gui()
    args = build_arg_parser().parse_args()
    if args.no_gui or args.out or args.report or args.html_report or args.carved_out:
        if not args.input:
            print("[ERROR] --input is required in CLI / headless mode.", file=sys.stderr)
            return 2
        return run_cli(args)
    from aft.gui import launch_gui
    return launch_gui(initial_path=args.input)


if __name__ == "__main__":
    raise SystemExit(main())
