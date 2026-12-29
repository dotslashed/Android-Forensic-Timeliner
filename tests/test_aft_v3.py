"""End-to-end verification suite for Android Forensic Timeline Builder v3.3."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from aft.carver import carve_sqlite_db, decode_sqlite_record, read_varint
from aft.exporters import export_carved_csv, export_carved_json, export_events_csv, export_events_json, export_html_report
from aft.noise import ALL_NOISE_IDS, NOISE_PRESETS, classify_events_noise
from aft.parser import filter_events, run_extraction_pipeline
from aft.timestamps import parse_timestamp_ex


def _build_synthetic_extraction(base: str) -> dict:
    """Create realistic Android DB layout with live, WAL, noise, freelist, freeblock & zero-wiped DBs."""
    # 1. packages.xml -> device setup ~2025-02-01
    sys_dir = os.path.join(base, "system")
    os.makedirs(sys_dir, exist_ok=True)
    setup_ms = int(datetime(2025, 2, 1, 10, 0, tzinfo=timezone.utc).timestamp() * 1000)
    with open(os.path.join(sys_dir, "packages.xml"), "w", encoding="utf-8") as f:
        f.write(
            f'<packages><package name="com.android.settings" codePath="/system/priv-app/Settings" '
            f'firstInstallTime="{setup_ms}" lastUpdateTime="{setup_ms}"/></packages>'
        )

    # 2. WhatsApp DB with DELETE'd rows (secure_delete=OFF) -> freeblocks + freelist pages
    wa_dir = os.path.join(base, "data", "data", "com.whatsapp", "databases")
    os.makedirs(wa_dir, exist_ok=True)
    wa_db = os.path.join(wa_dir, "msgstore.db")
    conn = sqlite3.connect(wa_db)
    conn.execute("PRAGMA page_size = 4096")
    conn.execute("PRAGMA secure_delete = OFF")
    conn.execute("PRAGMA journal_mode = DELETE")
    conn.execute(
        "CREATE TABLE messages (id INTEGER PRIMARY KEY, sender TEXT, body TEXT, timestamp INTEGER, updated_at INTEGER)"
    )
    t_live = int(datetime(2025, 6, 10, 12, 0, 0, tzinfo=timezone.utc).timestamp() * 1000)
    t_del = int(datetime(2025, 6, 11, 14, 30, 0, tzinfo=timezone.utc).timestamp() * 1000)
    t_old = int(datetime(2024, 1, 10, 8, 0, 0, tzinfo=timezone.utc).timestamp() * 1000)  # pre-setup

    conn.execute("INSERT INTO messages (sender, body, timestamp, updated_at) VALUES (?, ?, ?, ?)",
                 ("+15551234567", "Live chat meeting at https://example.org/docs", t_live, t_live))
    conn.execute("INSERT INTO messages (sender, body, timestamp, updated_at) VALUES (?, ?, ?, ?)",
                 ("+15551234567", "Live chat meeting at https://example.org/docs", t_live + 10_000, t_live + 10_000))  # burst dup
    conn.execute("INSERT INTO messages (sender, body, timestamp, updated_at) VALUES (?, ?, ?, ?)",
                 ("alice@example.com", "Pre-setup cloud backup message", t_old, t_old))
    conn.execute("INSERT INTO messages (sender, body, timestamp, updated_at) VALUES (?, ?, ?, ?)",
                 ("secret_contact", "SECRET_DELETED_PAYLOAD_ALPHA Meet at 26.1445, 91.7362", t_del, t_del))

    # Create a large table then drop it to guarantee freelist leaf pages with intact 0x0D cells!
    conn.execute("CREATE TABLE old_drafts (id INTEGER PRIMARY KEY, text TEXT, created_at INTEGER)")
    for i in range(60):
        conn.execute("INSERT INTO old_drafts (text, created_at) VALUES (?, ?)",
                     (f"FREELIST_DROPPED_DRAFT_{i:02d} confidential note number {i} " + "x" * 90, t_del + i * 1000))
    conn.commit()
    conn.execute("DELETE FROM messages WHERE sender = 'secret_contact'")
    conn.execute("DROP TABLE old_drafts")
    conn.commit()
    conn.close()

    # 3. WAL DB with superseded historical frame (row updated/deleted inside WAL!)
    tg_dir = os.path.join(base, "data", "data", "org.telegram.messenger", "databases")
    os.makedirs(tg_dir, exist_ok=True)
    tg_db = os.path.join(tg_dir, "tgnet.db")
    conn = sqlite3.connect(tg_db)
    conn.execute("PRAGMA page_size = 4096")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA wal_autocheckpoint = 0")
    conn.execute("CREATE TABLE chats (id INTEGER PRIMARY KEY, title TEXT, msg_time INTEGER)")
    conn.execute("INSERT INTO chats (title, msg_time) VALUES (?, ?)", ("Initial WAL msg", t_live))
    conn.commit()
    conn.execute("UPDATE chats SET title = 'WAL_HISTORY_SECRET_BEFORE_EDIT' WHERE id = 1")
    conn.commit()
    conn.execute("UPDATE chats SET title = 'WAL_CURRENT_LIVE_TEXT' WHERE id = 1")
    conn.commit()
    # Keep -wal intact without checkpointing (close directly after wal_autocheckpoint=0? Wait: sqlite closes/checkpoints on last conn unless prevented)
    # Use a second connection trick or verify WAL file directly:
    wal_exists = os.path.isfile(tg_db + "-wal")
    wal_copy = None
    if wal_exists:
        with open(tg_db + "-wal", "rb") as _wf:
            wal_copy = _wf.read()
    conn.close()
    if wal_copy and (not os.path.isfile(tg_db + "-wal") or os.path.getsize(tg_db + "-wal") == 0):
        with open(tg_db + "-wal", "wb") as wf:
            wf.write(wal_copy)

    # 4. Zero-wiped DB (secure_delete = ON) with freelist pages
    sd_dir = os.path.join(base, "data", "data", "org.thoughtcrime.securesms", "databases")
    os.makedirs(sd_dir, exist_ok=True)
    sd_db = os.path.join(sd_dir, "signal.db")
    conn = sqlite3.connect(sd_db)
    conn.execute("PRAGMA page_size = 4096")
    conn.execute("PRAGMA secure_delete = ON")
    conn.execute("CREATE TABLE sms (id INTEGER PRIMARY KEY, body TEXT, date INTEGER)")
    for i in range(40):
        conn.execute("INSERT INTO sms (body, date) VALUES (?, ?)", (f"Wiped row {i} " + "Z" * 120, t_live + i * 1000))
    conn.commit()
    conn.execute("DELETE FROM sms")
    conn.commit()
    conn.close()

    # 5. Noise-heavy DB (telemetry, cache, sync metadata, hashes, expiry, sentinel epoch)
    noise_dir = os.path.join(base, "data", "data", "com.google.android.gms", "databases")
    os.makedirs(noise_dir, exist_ok=True)
    tel_db = os.path.join(noise_dir, "firebase_analytics.db")
    conn = sqlite3.connect(tel_db)
    conn.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, payload TEXT, timestamp INTEGER)")
    conn.execute("CREATE TABLE disk_cache (id INTEGER PRIMARY KEY, data TEXT, expires_at INTEGER)")
    conn.execute("CREATE TABLE room_master_table (id INTEGER PRIMARY KEY, identity_hash TEXT, updated_at INTEGER)")
    conn.execute("INSERT INTO events (payload, timestamp) VALUES (?, ?)", ("550e8400-e29b-41d4-a716-446655440000", t_live))
    conn.execute("INSERT INTO events (payload, timestamp) VALUES (?, ?)", ("", int(datetime(2000, 1, 1, tzinfo=timezone.utc).timestamp() * 1000)))
    future_ms = int(datetime(2030, 5, 1, tzinfo=timezone.utc).timestamp() * 1000)
    conn.execute("INSERT INTO disk_cache (data, expires_at) VALUES (?, ?)", ("cache_blob", future_ms))
    conn.execute("INSERT INTO room_master_table (identity_hash, updated_at) VALUES (?, ?)", ("a" * 32, t_live))
    conn.commit()
    conn.close()

    # 6. Encrypted / invalid DB header
    with open(os.path.join(wa_dir, "encrypted_backup.db"), "wb") as f:
        f.write(b"\x99\x11\x22\x33" * 256)

    return {"wa_db": wa_db, "tg_db": tg_db, "sd_db": sd_db, "tel_db": tel_db}


class TestAndroidTimelineV3(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="aft3_test_")
        self.wal_tmp = tempfile.mkdtemp(prefix="aft3_test_wal_")
        self.paths = _build_synthetic_extraction(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)
        shutil.rmtree(self.wal_tmp, ignore_errors=True)

    def test_timestamp_parsing(self):
        self.assertEqual(parse_timestamp_ex(1700000000)[1], "unix_s")
        self.assertEqual(parse_timestamp_ex(1700000000000)[1], "unix_ms")
        self.assertEqual(parse_timestamp_ex("2025-06-10 12:30:00")[1], "iso_str")

    def test_varint_and_record_decoder(self):
        val, pos = read_varint(b"\x81\x00", 0)
        self.assertEqual((val, pos), (128, 2))
        # Valid synthetic record: hdr_len=3, col0=serial 13+2*5=23 ('hello'), col1=serial 9 (int 1)
        buf = bytes([3, 23, 9]) + b"hello"
        res = decode_sqlite_record(buf, 0)
        self.assertIsNotNone(res)
        vals, consumed = res
        self.assertEqual(vals, ["hello", 1])
        self.assertEqual(consumed, 8)

    def test_carver_recovers_deleted_freelist_and_freeblock(self):
        cts, cfr, stats = carve_sqlite_db(self.paths["wa_db"], "WhatsApp")
        all_txt = " ".join(e.get("content", "") for e in cts + cfr)
        self.assertIn("FREELIST_DROPPED_DRAFT", all_txt, f"Expected freelist recovery! Stats={stats}")
        self.assertIn("SECRET_DELETED_PAYLOAD_ALPHA", all_txt, f"Expected freeblock deleted row! Stats={stats}")
        self.assertGreater(stats["freelist_pages_scanned"], 0)
        self.assertTrue(any(e.get("carve_hex") for e in cts))

    def test_carver_detects_secure_delete_zero_wipe(self):
        _cts, _cfr, stats = carve_sqlite_db(self.paths["sd_db"], "Signal")
        self.assertTrue(stats["likely_secure_delete"], f"Expected zero-wipe detection! Stats={stats}")

    def test_pipeline_wal_noise_and_exports(self):
        events, di, diag = run_extraction_pipeline(
            self.tmp, wal_tmp_root=self.wal_tmp, carve_deleted=True, burst_window_s=60
        )
        self.assertIsNotNone(di["device_setup_date"])
        self.assertEqual(di["device_setup_date"].strftime("%Y-%m-%d"), "2025-02-01")
        self.assertGreater(diag["carved_ts_count"], 0)
        self.assertGreaterEqual(len(diag["encrypted_or_invalid"]), 1)

        # Noise tags check
        nc = diag["noise_counts"]
        for expected_tag in ("system_telemetry", "cache_temp", "sync_metadata", "default_epoch", "future_expiry", "pre_setup", "near_duplicate", "auto_hash_blobs", "empty_content"):
            self.assertGreater(nc.get(expected_tag, 0), 0, f"Expected noise tag {expected_tag} > 0, got {nc}")

        # Preset filtering + audit mode check
        raw_cnt = len(events)
        triage_evs, err = filter_events(events, hidden_noise_tags=NOISE_PRESETS["Triage"], protect_carved=False)
        self.assertIsNone(err)
        self.assertLess(len(triage_evs), raw_cnt)

        audit_evs, _ = filter_events(events, hidden_noise_tags=NOISE_PRESETS["Triage"], audit_noise_only=True, protect_carved=False)
        self.assertEqual(len(triage_evs) + len(audit_evs), raw_cnt)

        # Deleted only filter
        del_evs, _ = filter_events(events, state_filter="Deleted")
        self.assertTrue(len(del_evs) > 0 and all(e["record_state"] == "Deleted" for e in del_evs))

        # Ensure noise classifier did not attach removed signal_score bloat
        self.assertTrue(all("signal_score" not in e for e in events))

        # Check WAL historical recovery if -wal stayed present
        all_contents = " ".join(e.get("content", "") for e in events)
        if os.path.isfile(self.paths["tg_db"] + "-wal") and os.path.getsize(self.paths["tg_db"] + "-wal") > 0:
            self.assertIn("WAL_HISTORY_SECRET_BEFORE_EDIT", all_contents)

        # Exports smoke test
        out_dir = os.path.join(self.tmp, "out")
        os.makedirs(out_dir, exist_ok=True)
        export_events_csv(triage_evs, os.path.join(out_dir, "tl.csv"))
        export_events_json(triage_evs, os.path.join(out_dir, "tl.json"))
        export_carved_csv(del_evs, diag["carved_fragments"], os.path.join(out_dir, "carved.csv"))
        export_carved_json(del_evs, diag["carved_fragments"], os.path.join(out_dir, "carved.json"))
        html_p = os.path.join(out_dir, "report.html")
        export_html_report(events, di, diag, html_p, noise_preset="Triage", case_meta={"source_path": self.tmp, "notes": "Unit test"})
        self.assertGreater(os.path.getsize(html_p), 2000)

    def test_cli_headless_end_to_end(self):
        out_csv = os.path.join(self.tmp, "cli_out.csv")
        out_carved = os.path.join(self.tmp, "cli_carved.json")
        out_html = os.path.join(self.tmp, "cli_report.html")
        out_diag = os.path.join(self.tmp, "cli_diag.json")
        cmd = [
            sys.executable, os.path.join(ROOT_DIR, "android_timeline.py"),
            "--input", self.tmp, "--out", out_csv,
            "--carved-out", out_carved, "--html-report", out_html,
            "--report", out_diag, "--noise-preset", "triage", "--no-gui",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        self.assertEqual(res.returncode, 0, f"CLI failed:\n{res.stdout}\n{res.stderr}")
        self.assertTrue(os.path.isfile(out_csv) and os.path.getsize(out_csv) > 100)
        self.assertTrue(os.path.isfile(out_carved) and os.path.getsize(out_carved) > 100)
        self.assertTrue(os.path.isfile(out_html) and os.path.getsize(out_html) > 2000)
        with open(out_diag, "r", encoding="utf-8") as f:
            dj = json.load(f)
        self.assertEqual(dj["version"], "3.3.0")



    def test_v3_hardening_clipped_freeblock_journal_noise_audit_ambig(self):
        import struct
        from aft.carver import _decode_clipped_freeblock_record, _scan_nearby_be_timestamp
        from aft.parser import carve_single_db, compute_folder_manifest_sha256
        from aft.timestamps import is_ambiguous_epoch

        # 1. Epoch ambiguity & Unix priority over Apple CoreData
        ms_2000 = int(datetime(2000, 1, 1, tzinfo=timezone.utc).timestamp() * 1000)
        dt_2000, fmt_2000 = parse_timestamp_ex(ms_2000)
        self.assertEqual((dt_2000.year, fmt_2000), (2000, "unix_ms"))
        self.assertTrue(is_ambiguous_epoch(ms_2000, "unix_ms"))
        self.assertFalse(is_ambiguous_epoch(int(datetime(2025, 6, 1, tzinfo=timezone.utc).timestamp() * 1000), "unix_ms"))

        # 2. Clipped 4-byte freeblock suffix decoder
        schema = {
            "table": "messages",
            "cols": ["id", "sender", "body", "timestamp"],
            "ts_idx": [3],
            "content_idx": [1, 2],
            "ipk_idx": 0,
        }
        sender = b"alice"
        body = b"SECRET_CLIPPED_FREEBLOCK_MSG_999"
        ts_val = int(datetime(2025, 6, 11, 14, 30, 0, tzinfo=timezone.utc).timestamp() * 1000)
        # Remaining cols [1:] = sender (st=23), body (st=13+2*32=77), timestamp (st=5, 6B big-endian)
        clipped_buf = b"\x00\x00\x00\x40" + bytes([23, 77, 5]) + sender + body + ts_val.to_bytes(6, "big")
        dec = _decode_clipped_freeblock_record(clipped_buf, 4, len(clipped_buf), schema, encoding="utf-8")
        self.assertIsNotNone(dec, "Expected clipped 4-byte freeblock decoder to recover row!")
        vals, _cons = dec
        self.assertEqual(vals[1], "alice")
        self.assertEqual(vals[2], "SECRET_CLIPPED_FREEBLOCK_MSG_999")
        self.assertEqual(vals[3], ts_val)

        # 3. Tightened nearby BE timestamp rejects future bytes (e.g. 2031)
        future_ms = int(datetime(2031, 5, 8, 17, 37, 35, tzinfo=timezone.utc).timestamp() * 1000)
        raw_blob = b"hello world" + future_ms.to_bytes(8, "big") + b"junk"
        self.assertIsNone(_scan_nearby_be_timestamp(raw_blob, 0))

        # 4. Mid-row freeblock deleted chat recovered via carve_single_db()
        mid_db = os.path.join(self.tmp, "mid_fb.db")
        c = sqlite3.connect(mid_db)
        c.execute("PRAGMA page_size = 4096")
        c.execute("PRAGMA secure_delete = OFF")
        c.execute("CREATE TABLE chats (id INTEGER PRIMARY KEY, sender TEXT, body TEXT, timestamp INTEGER)")
        t_b = int(datetime(2025, 7, 1, 9, 0, 0, tzinfo=timezone.utc).timestamp() * 1000)
        for i in range(1, 6):
            c.execute("INSERT INTO chats (id, sender, body, timestamp) VALUES (?, ?, ?, ?)",
                      (i, f"u{i}", f"MID_ROW_BODY_{i} " + "A" * 35, t_b + i * 60_000))
        c.commit()
        c.execute("DELETE FROM chats WHERE id = 3")
        c.commit()
        c.close()
        c_ts, c_fr, c_stat = carve_single_db(mid_db)
        self.assertTrue(any("MID_ROW_BODY_3" in (e.get("content") or "") for e in c_ts + c_fr),
                        f"Expected mid-row deleted chat! ts={c_ts} fr={c_fr} st={c_stat}")
        self.assertTrue(any(e.get("recovery_method") == "btree_freeblock_clipped" for e in c_ts),
                        f"Expected btree_freeblock_clipped hit! got {[e.get('recovery_method') for e in c_ts]}")

        # 5. Rollback journal (-journal) detection + skipped table logging + folder manifest SHA-256
        with open(self.paths["wa_db"] + "-journal", "wb") as jf:
            jf.write(b"\xd9\xd5\x05\xf9" * 64)
        # Create DB with real overview.JPG-style noise patterns
        ov_db = os.path.join(self.tmp, "data", "data", "com.google.android.gms", "databases", "ov_noise.db")
        conn = sqlite3.connect(ov_db)
        conn.execute("CREATE TABLE historic_buckets (id INTEGER PRIMARY KEY, start_time INTEGER, body TEXT)")
        conn.execute("CREATE TABLE Logging (id INTEGER PRIMARY KEY, timestamp INTEGER, text TEXT)")
        conn.execute("CREATE TABLE AbnormalReset (id INTEGER PRIMARY KEY, timestamp INTEGER, text TEXT)")
        conn.execute("CREATE TABLE votes (id INTEGER PRIMARY KEY, votes_last_seen INTEGER, body TEXT)")
        t_hr = int(datetime(2025, 6, 10, 22, 0, 0, tzinfo=timezone.utc).timestamp() * 1000)
        conn.execute("INSERT INTO historic_buckets (start_time, body) VALUES (?, ?)", (t_hr, "bucket data"))
        conn.execute("INSERT INTO Logging (timestamp, text) VALUES (?, ?)", (t_hr + 123, "Not frequent : 0"))
        conn.execute("INSERT INTO AbnormalReset (timestamp, text) VALUES (?, ?)", (t_hr + 456, "reset"))
        conn.execute("INSERT INTO votes (votes_last_seen, body) VALUES (?, ?)", (t_hr + 789, "Vote msg"))
        conn.commit()
        conn.close()

        events, di, diag = run_extraction_pipeline(self.tmp, wal_tmp_root=self.wal_tmp, carve_deleted=True)
        self.assertGreaterEqual(len(diag["journal_files"]), 1, "Expected -journal file flagged in DB Health!")
        nc = diag["noise_counts"]
        self.assertGreater(nc.get("metadata_columns", 0), 0, f"Expected metadata_columns > 0, got {nc}")
        self.assertGreater(nc.get("exact_hour_bucket", 0), 0, f"Expected exact_hour_bucket > 0, got {nc}")
        # Ensure "Not frequent : 0" triggered auto_hash_blobs
        self.assertTrue(
            any("Not frequent" in e.get("content", "") and "auto_hash_blobs" in e.get("noise_tags", []) for e in events),
            "Expected boilerplate 'Not frequent : 0' to be tagged as auto_hash_blobs!"
        )
        # Folder manifest SHA-256 deterministic check
        h1 = compute_folder_manifest_sha256(diag["db_files"], root=self.tmp)
        h2 = compute_folder_manifest_sha256(list(reversed(diag["db_files"])), root=self.tmp)
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1), 64)

        # 6. protect_carved safeguard keeps Deleted events visible even under Strict preset
        strict_prot, _ = filter_events(events, hidden_noise_tags=NOISE_PRESETS["Strict"], protect_carved=True)
        del_in_all = sum(1 for e in events if e.get("record_state") == "Deleted")
        del_in_prot = sum(1 for e in strict_prot if e.get("record_state") == "Deleted")
        self.assertEqual(del_in_prot, del_in_all)
        self.assertGreater(del_in_prot, 0)

        # 7. .audit.json sidecar manifest created alongside CSV & JSON exports
        csv_p = os.path.join(self.tmp, "audited.csv")
        json_p = os.path.join(self.tmp, "audited.json")
        export_events_csv(strict_prot, csv_p, write_audit=True, case_meta={"source_path": self.tmp, "sha256": h1})
        export_events_json(strict_prot, json_p, write_audit=True, case_meta={"source_path": self.tmp, "sha256": h1})
        for mp in (csv_p + ".audit.json", json_p + ".audit.json"):
            self.assertTrue(os.path.isfile(mp), f"Missing audit manifest {mp}")
            with open(mp, "r", encoding="utf-8") as mf:
                mj = json.load(mf)
            self.assertEqual(mj["version"], "3.3.0")
            self.assertEqual(len(mj["export_sha256"]), 64)
            self.assertEqual(mj["source_sha256"], h1)

if __name__ == "__main__":
    unittest.main(verbosity=2)
