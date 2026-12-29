"""CSV, JSON, .audit.json manifests, Carved Artifacts, Diagnostics, and standalone HTML Report exporters."""

from __future__ import annotations

import csv
import hashlib
import html
import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from . import __version__
from .constants import APP_COLORS, TZ_OPTIONS, fmt_ms, tz_short_label


def _json_default(obj):
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, (bytes, bytearray)):
        return f"<BLOB {len(obj)}B>"
    raise TypeError(f"Not JSON serializable: {type(obj)}")




def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def write_audit_manifest(
    export_path: str,
    row_count: int,
    tz_key: str = "UTC+0  (UTC)",
    case_meta: dict | None = None,
    active_filters: dict | None = None,
) -> str:
    """Write `<export_path>.audit.json` provenance manifest for forensic reproducibility."""
    manifest_path = export_path + ".audit.json"
    meta = case_meta or {}
    payload = {
        "tool": "Android Forensic Timeline Builder",
        "version": __version__,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "export_file": export_path,
        "export_sha256": _sha256_file(export_path),
        "exported_rows": row_count,
        "timezone": tz_key,
        "source_path": meta.get("source_path", ""),
        "source_sha256": meta.get("sha256", ""),
        "case_notes": meta.get("notes", ""),
        "active_filters": active_filters or {},
    }
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False, default=_json_default)
    return manifest_path

def export_events_csv(events: list[dict], filepath: str, tz_key: str = "UTC+0  (UTC)", write_audit: bool = False, case_meta: dict | None = None, active_filters: dict | None = None) -> None:
    tz_obj = TZ_OPTIONS.get(tz_key, timezone.utc)
    tz_short = tz_short_label(tz_key)
    fields = [
        "datetime", "datetime_display", "timezone", "record_state", "noise_tags", "app", "db_file", "table", "column", "ts_format", "ambiguous_epoch", "confidence",
        "wal_replayed", "recovery_method", "carve_page", "carve_offset",
        "content", "db_path", "raw_value",
    ]
    with open(filepath, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for e in events:
            co = e.get("carve_offset")
            w.writerow({
                "datetime":         fmt_ms(e["datetime"], timezone.utc),
                "datetime_display": fmt_ms(e["datetime"], tz_obj),
                "timezone":         tz_short,
                "record_state":     e.get("record_state", "Live"),
                "noise_tags":       ",".join(e.get("noise_tags", [])),
                "app":              e["app"],
                "db_file":          e["db_file"],
                "table":            e["table"],
                "column":           e["column"],
                "ts_format":        e["ts_format"],
                "ambiguous_epoch":  "yes" if e.get("ambiguous_epoch") else "no",
                "confidence":       e["confidence"],
                "wal_replayed":     "yes" if e.get("wal_replayed") else "no",
                "recovery_method":  e.get("recovery_method", ""),
                "carve_page":       e.get("carve_page", ""),
                "carve_offset":     f"0x{co:X}" if isinstance(co, int) else "",
                "content":          e["content"],
                "db_path":          e["db_path"],
                "raw_value":        e["raw_value"],
            })
    if write_audit:
        write_audit_manifest(filepath, len(events), tz_key=tz_key, case_meta=case_meta, active_filters=active_filters)


def export_events_json(events: list[dict], filepath: str, tz_key: str = "UTC+0  (UTC)", write_audit: bool = False, case_meta: dict | None = None, active_filters: dict | None = None) -> None:
    out = [
        {
            "datetime":          e["datetime"].isoformat(timespec="milliseconds"),
            "record_state":      e.get("record_state", "Live"),
            "noise_tags":        e.get("noise_tags", []),
            "app":               e["app"],
            "db_file":           e["db_file"],
            "db_path":           e["db_path"],
            "table":             e["table"],
            "column":            e["column"],
            "ts_format":         e["ts_format"],
            "ambiguous_epoch":   bool(e.get("ambiguous_epoch")),
            "confidence":        e["confidence"],
            "wal_replayed":      bool(e.get("wal_replayed")),
            "recovery_method":   e.get("recovery_method", ""),
            "carve_page":        e.get("carve_page"),
            "carve_offset":      e.get("carve_offset"),
            "carved_fields":     e.get("carved_fields"),
            "content":           e["content"],
            "raw_value":         e["raw_value"],
        }
        for e in events
    ]
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, ensure_ascii=False, default=_json_default)
    if write_audit:
        write_audit_manifest(filepath, len(events), tz_key=tz_key, case_meta=case_meta, active_filters=active_filters)


def export_carved_csv(carved_ts: list[dict], carved_frags: list[dict], filepath: str) -> None:
    fields = [
        "kind", "datetime_utc", "app", "db_file", "carve_source_file", "table",
        "recovery_method", "schema_matched", "confidence", "carve_page",
        "carve_offset_hex", "content", "carved_fields_json", "db_path",
    ]
    with open(filepath, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for kind, items in (("timestamped_record", carved_ts), ("fragment_no_ts", carved_frags)):
            for e in items:
                co = e.get("carve_offset")
                dt = e.get("datetime")
                w.writerow({
                    "kind":               kind,
                    "datetime_utc":       fmt_ms(dt, timezone.utc) if dt else "",
                    "app":                e.get("app", ""),
                    "db_file":            e.get("db_file", ""),
                    "carve_source_file":  e.get("carve_source_file", ""),
                    "table":              e.get("table", ""),
                    "recovery_method":    e.get("recovery_method", ""),
                    "schema_matched":     "yes" if e.get("schema_matched") else "no",
                    "confidence":         e.get("confidence", "Low"),
                    "carve_page":         e.get("carve_page", ""),
                    "carve_offset_hex":   f"0x{co:X}" if isinstance(co, int) else "",
                    "content":            e.get("content", ""),
                    "carved_fields_json": json.dumps(e.get("carved_fields", {}), ensure_ascii=False, default=str),
                    "db_path":            e.get("db_path", ""),
                })


def export_carved_json(carved_ts: list[dict], carved_frags: list[dict], filepath: str) -> None:
    payload = {
        "version": __version__,
        "timestamped_count": len(carved_ts),
        "fragment_count": len(carved_frags),
        "timestamped_records": carved_ts,
        "fragments_without_timestamp": carved_frags,
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False, default=_json_default)


def export_diagnostics_json(device_info: dict, diagnostics: dict, filepath: str, case_meta: dict | None = None) -> None:
    diag_copy = {k: v for k, v in diagnostics.items() if k not in ("carved_fragments", "db_files")}
    payload = {
        "version": __version__,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "case_metadata": case_meta or {},
        "device_setup_date": device_info.get("device_setup_date"),
        "artifact_signals": device_info.get("sources", []),
        "packages_count": len(device_info.get("packages", {})),
        "packages": device_info.get("packages", {}),
        "diagnostics": diag_copy,
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False, default=_json_default)


def _svg_density_chart(events: list[dict], tz_obj: timezone) -> str:
    if not events:
        return "<p class='muted'>No events to plot.</p>"
    W, H = 920, 190
    pad_l, pad_r, pad_t, pad_b = 46, 16, 16, 30
    cw, ch = W - pad_l - pad_r, H - pad_t - pad_b
    dates = [e["datetime"] for e in events]
    d_min, d_max = min(dates), max(dates)
    span = max(1.0, (d_max - d_min).total_seconds())
    n = min(64, max(12, len(events)))
    bs = span / n
    tot = [0] * n
    dels = [0] * n
    for e in events:
        b = min(n - 1, int((e["datetime"] - d_min).total_seconds() / bs))
        tot[b] += 1
        if e.get("record_state") == "Deleted":
            dels[b] += 1
    mx = max(tot) or 1
    bw = max(2.0, cw / n - 1.5)
    parts = [f'<svg viewBox="0 0 {W} {H}" class="chart-svg">']
    for i in range(4):
        y = pad_t + ch - (ch * i / 3)
        parts.append(f'<line x1="{pad_l}" y1="{y:.1f}" x2="{W - pad_r}" y2="{y:.1f}" stroke="#263349" stroke-dasharray="3,3"/>')
        parts.append(f'<text x="{pad_l - 6}" y="{y + 4:.1f}" fill="#8B9BB4" font-size="10" text-anchor="end">{int(mx * i / 3)}</text>')
    for b in range(n):
        x = pad_l + b * (cw / n)
        bh = (ch * tot[b] / mx) if tot[b] else 0
        dh = (ch * dels[b] / mx) if dels[b] else 0
        y_live = pad_t + ch - bh
        parts.append(f'<rect x="{x:.1f}" y="{y_live:.1f}" width="{bw:.1f}" height="{bh:.1f}" fill="#38BDF8" rx="1"/>')
        if dh > 0:
            y_del = pad_t + ch - dh
            parts.append(f'<rect x="{x:.1f}" y="{y_del:.1f}" width="{bw:.1f}" height="{max(2.0, dh):.1f}" fill="#FB7185" rx="1"/>')
    for i in range(5):
        x = pad_l + cw * i / 4
        lbl = (d_min + timedelta(seconds=span * i / 4)).astimezone(tz_obj).strftime("%Y-%m-%d %H:%M")
        parts.append(f'<text x="{x:.1f}" y="{H - 8}" fill="#8B9BB4" font-size="10" text-anchor="middle">{lbl}</text>')
    parts.append("</svg>")
    return "\n".join(parts)


def export_html_report(
    events: list[dict],
    device_info: dict,
    diagnostics: dict,
    filepath: str,
    tz_key: str = "UTC+0  (UTC)",
    noise_preset: str = "All (Raw)",
    case_meta: dict | None = None,
    max_rows_embed: int = 8_000,
) -> None:
    """Write a self-contained offline interactive HTML forensic triage report."""
    tz_obj = TZ_OPTIONS.get(tz_key, timezone.utc)
    tz_short = tz_short_label(tz_key)
    meta = case_meta or {}
    setup_dt = device_info.get("device_setup_date")
    setup_str = fmt_ms(setup_dt, tz_obj) + f" {tz_short}" if setup_dt else "Not detected"

    n_total = len(events)
    n_del = sum(1 for e in events if e.get("record_state") == "Deleted")
    n_wal = sum(1 for e in events if e.get("wal_replayed") or e.get("record_state") == "WAL")
    n_frags = diagnostics.get("carved_frag_count", 0)
    n_noise = sum(1 for e in events if e.get("is_noise"))

    app_counts: dict[str, int] = defaultdict(int)
    for e in events:
        app_counts[e["app"]] += 1
    top_apps = sorted(app_counts.items(), key=lambda x: -x[1])[:12]
    max_app_cnt = max((c for _, c in top_apps), default=1)

    app_bars_html = "\n".join(
        f'<div class="bar-row"><span class="bar-lbl">{html.escape(a)}</span>'
        f'<div class="bar-track"><div class="bar-fill" style="width:{c*100/max_app_cnt:.1f}%;background:{APP_COLORS.get(a, "#38BDF8")}"></div></div>'
        f'<span class="bar-cnt">{c:,}</span></div>'
        for a, c in top_apps
    )

    sec_del = diagnostics.get("secure_delete_dbs", [])
    sec_warn = (
        f'<div class="banner-warn">Zero-wiped freed pages/freeblocks detected in {len(sec_del)} DB(s) '
        f'({html.escape(", ".join(sec_del[:8]))}{"…" if len(sec_del) > 8 else ""}) — likely PRAGMA secure_delete=ON or VACUUM.</div>'
        if sec_del else ""
    )

    shown_events = events[:max_rows_embed]
    trunc_note = (
        f'<p class="muted">Showing first {max_rows_embed:,} of {n_total:,} filtered events inline. Use CSV/JSON export for complete dump.</p>'
        if n_total > max_rows_embed else ""
    )

    # Embed compact JSON rows for client-side filtering
    embed_rows = [
        [
            fmt_ms(e["datetime"], tz_obj),
            e.get("record_state", "Live"),
            e["app"],
            e["db_file"],
            e["table"],
            e["column"],
            e["confidence"],
            ",".join(e.get("noise_tags", [])),
            (e.get("content") or "")[:240],
            e.get("recovery_method", ""),
        ]
        for e in shown_events
    ]
    rows_json = json.dumps(embed_rows, ensure_ascii=False).replace("</", r"<\/")

    noise_counts = diagnostics.get("noise_counts", {})
    noise_chips = " ".join(
        f'<span class="pill">{html.escape(k)}: <b>{v:,}</b></span>'
        for k, v in sorted(noise_counts.items(), key=lambda x: -x[1]) if v > 0
    )

    svg = _svg_density_chart(events, tz_obj)
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Android Forensic Timeline Report — v{html.escape(__version__)}</title>
<style>
  :root{{--bg:#1E1F22;--card:#25272C;--card2:#2B2D32;--bd:#4A515E;--tx:#DFE1E5;--mu:#9AA0A8;--ac:#4E8EE9;--ok:#57A773;--dl:#CF5B61;--am:#C9953B;}}
  *{{box-sizing:border-box}} body{{margin:0;background:var(--bg);color:var(--tx);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;font-size:13px;line-height:1.45}}
  header{{background:#090E16;border-bottom:2px solid var(--ac);padding:16px 24px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px}}
  header h1{{margin:0;font-size:18px;letter-spacing:.3px}} header .meta{{color:var(--mu);font-size:12px}}
  main{{max-width:1400px;margin:0 auto;padding:18px 20px}}
  .kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:16px}}
  .kpi{{background:var(--card);border:1px solid var(--bd);border-left:4px solid var(--ac);border-radius:6px;padding:12px 14px}}
  .kpi.del{{border-left-color:var(--dl)}} .kpi.ok{{border-left-color:var(--ok)}} .kpi.am{{border-left-color:var(--am)}}
  .kpi .v{{font-size:22px;font-weight:700}} .kpi .l{{color:var(--mu);font-size:11px;text-transform:uppercase;letter-spacing:.5px}}
  .card{{background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:16px;margin-bottom:16px}}
  .card h2{{margin:0 0 10px 0;font-size:14px;color:var(--ac);text-transform:uppercase;letter-spacing:.5px}}
  .grid2{{display:grid;grid-template-columns:2fr 1fr;gap:16px}} @media(max-width:900px){{.grid2{{grid-template-columns:1fr}}}}
  .chart-svg{{width:100%;height:auto;background:#0F1622;border-radius:6px;border:1px solid var(--bd)}}
  .bar-row{{display:flex;align-items:center;gap:8px;margin-bottom:6px;font-size:12px}}
  .bar-lbl{{width:130px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
  .bar-track{{flex:1;height:10px;background:var(--card2);border-radius:4px;overflow:hidden}}
  .bar-fill{{height:100%;border-radius:4px}} .bar-cnt{{width:56px;text-align:right;color:var(--mu)}}
  .pill{{display:inline-block;background:var(--card2);border:1px solid var(--bd);padding:3px 8px;border-radius:12px;margin:2px;font-size:11px}}
  .banner-warn{{background:#2A1D12;border:1px solid var(--am);color:#FDE68A;padding:10px 12px;border-radius:6px;margin-bottom:14px;font-size:12px}}
  .controls{{display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap}}
  input,select{{background:var(--card2);border:1px solid var(--bd);color:var(--tx);padding:6px 10px;border-radius:5px;font-size:12px}}
  input{{min-width:260px}} .tbl-wrap{{overflow:auto;max-height:560px;border:1px solid var(--bd);border-radius:6px}}
  table{{width:100%;border-collapse:collapse;font-family:ui-monospace,Consolas,monospace;font-size:11.5px}}
  th{{position:sticky;top:0;background:var(--card2);color:var(--ac);text-align:left;padding:7px 8px;border-bottom:1px solid var(--bd)}}
  td{{padding:5px 8px;border-bottom:1px solid #30343C;border-right:1px solid #4A515E;vertical-align:top}}
  tr.st-Deleted td{{background:#311E22;color:#ECA0A5}} tr.st-WAL td{{background:#192B2E;color:#82C6CE}}
  .muted{{color:var(--mu);font-size:12px}}
</style></head><body>
<header>
  <div><h1>⬡ Android Forensic Timeline Report</h1>
  <div class="meta">AFT v{html.escape(__version__)} · Generated {generated} · TZ: {html.escape(tz_short)} · Preset: {html.escape(noise_preset)}</div></div>
  <div class="meta">Source: {html.escape(meta.get("source_path","N/A"))}{(" · SHA-256: " + html.escape(meta["sha256"][:16]) + "…") if meta.get("sha256") else ""}</div>
</header><main>
  <div class="kpis">
    <div class="kpi"><div class="v">{n_total:,}</div><div class="l">Filtered Events</div></div>
    <div class="kpi del"><div class="v">{n_del:,}</div><div class="l">Deleted Carved (TS)</div></div>
    <div class="kpi del"><div class="v">{n_frags:,}</div><div class="l">Carved Frags (No TS)</div></div>
    <div class="kpi ok"><div class="v">{n_wal:,}</div><div class="l">WAL Events</div></div>
    <div class="kpi am"><div class="v">{n_noise:,}</div><div class="l">Tagged Noise</div></div>
    <div class="kpi"><div class="v">{diagnostics.get("total_dbs_scanned", 0)}</div><div class="l">SQLite DBs Scanned</div></div>
  </div>
  {sec_warn}
  <section class="card"><h2>Case &amp; Device Overview</h2>
    <p><b>Estimated Device Setup Date:</b> {html.escape(setup_str)} &nbsp;·&nbsp; <b>Artifact Signals:</b> {len(device_info.get("sources",[]))} &nbsp;·&nbsp; <b>Encrypted/Unreadable DBs:</b> {len(diagnostics.get("encrypted_or_invalid",[]))} &nbsp;·&nbsp; <b>Rollback Journals (-journal):</b> {len(diagnostics.get("journal_files",[]))} &nbsp;·&nbsp; <b>Skipped Tables:</b> {len(diagnostics.get("skipped_tables",[]))}</p>
    {f"<p><b>Analyst Notes:</b> {html.escape(meta['notes'])}</p>" if meta.get("notes") else ""}
    <div><b>Detected Noise Breakdown:</b> {noise_chips or '<span class="muted">None</span>'}</div>
  </section>
  <div class="grid2">
    <section class="card"><h2>Event Density Timeline (Cyan = All, Rose = Deleted)</h2>{svg}</section>
    <section class="card"><h2>Top Apps</h2>{app_bars_html or '<p class="muted">No data</p>'}</section>
  </div>
  <section class="card"><h2>Interactive Timeline ({len(shown_events):,} embedded rows)</h2>
    {trunc_note}
    <div class="controls">
      <input id="q" placeholder="Search app, table, content, recovery method…"/>
      <select id="st"><option value="">All States</option><option>Live</option><option>WAL</option><option>Deleted</option></select>
      <span id="cnt" class="muted" style="align-self:center"></span>
    </div>
    <div class="tbl-wrap"><table><thead><tr>
      <th>Timestamp ({html.escape(tz_short)})</th><th>State</th><th>App</th><th>DB / Table</th><th>Conf</th><th>Noise</th><th>Content</th><th>Recovery</th>
    </tr></thead><tbody id="tb"></tbody></table></div>
  </section>
  <p class="muted">Manual forensic verification required. Carved records originate from freelist pages, B-tree freeblocks/unallocated space, or superseded WAL frames and should be corroborated in an independent hex viewer.</p>
</main>
<script>
const ROWS = {rows_json};
const tb = document.getElementById('tb'), q = document.getElementById('q'), st = document.getElementById('st'), cnt = document.getElementById('cnt');
function esc(s){{return String(s).replace(/[&<>]/g,c=>({{'&':'&amp;','<':'&lt;','>':'&gt;'}}[c]));}}
function render(){{
  const term = q.value.trim().toLowerCase(), sv = st.value;
  let out = [], shown = 0, limit = 1500;
  for(const r of ROWS){{
    if(sv && r[1] !== sv) continue;
    if(term && !r.join(' ').toLowerCase().includes(term)) continue;
    if(shown < limit){{
      out.push('<tr class="st-'+esc(r[1])+'"><td>'+esc(r[0])+'</td><td>'+esc(r[1])+'</td><td>'+esc(r[2])+'</td><td>'+esc(r[3])+' / '+esc(r[4])+'</td><td>'+esc(r[6])+'</td><td>'+esc(r[7])+'</td><td>'+esc(r[8])+'</td><td>'+esc(r[9])+'</td></tr>');
    }}
    shown++;
  }}
  tb.innerHTML = out.join('');
  cnt.textContent = shown.toLocaleString() + ' matches' + (shown > limit ? ' (displaying first ' + limit + ')' : '');
}}
q.addEventListener('input', render); st.addEventListener('change', render); render();
</script></body></html>"""

    with open(filepath, "w", encoding="utf-8") as f:
        f.write(doc)
