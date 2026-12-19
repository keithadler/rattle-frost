# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0

"""A single-file HTML audit report: everything the terminal says, laid out for a reviewer."""

from __future__ import annotations

import html
from pathlib import Path

from . import core

CSS = """
:root{--bg:#fbfaf7;--fg:#1d1d1b;--mute:#6b6a65;--line:#e4e1d8;--card:#fff;--ok:#1f7a4d;--okbg:#e6f4ec;
--bad:#a3271b;--badbg:#fbe9e6;--warn:#8a5a00;--warnbg:#fdf3dc;--chip:#f1efe8;--accent:#2b4c7e}
@media (prefers-color-scheme:dark){:root{--bg:#141413;--fg:#ecebe6;--mute:#9a988f;--line:#2c2b28;--card:#1c1c1a;
--ok:#6fcf97;--okbg:#16281e;--bad:#f28b7d;--badbg:#2e1815;--warn:#e8b75a;--warnbg:#2b2210;--chip:#262522;--accent:#8fb0e6}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif}
main{max-width:980px;margin:0 auto;padding:40px 24px 80px}
h1{font-size:28px;margin:0 0 4px;letter-spacing:-.01em}h2{font-size:18px;margin:36px 0 12px}
.sub{color:var(--mute);font-size:13px}.sub code{font-size:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px 20px;margin:12px 0}
.verdict{display:flex;gap:12px;align-items:center;font-weight:600}
.pill{display:inline-block;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:600}
.ok{background:var(--okbg);color:var(--ok)}.bad{background:var(--badbg);color:var(--bad)}
.warn{background:var(--warnbg);color:var(--warn)}
ul{margin:6px 0;padding-left:20px}li{margin:3px 0}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:8px 10px;
border-bottom:1px solid var(--line);vertical-align:top}th{font-weight:600;color:var(--mute);font-size:12px;
text-transform:uppercase;letter-spacing:.04em}
code{font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--chip);padding:1px 5px;border-radius:5px}
.chip{display:inline-block;font:12px ui-monospace,Menlo,monospace;background:var(--chip);border-radius:6px;
padding:1px 7px;margin:2px 3px 2px 0}.chip.unused{background:var(--warnbg);color:var(--warn);
text-decoration:line-through}.chip.missing{background:var(--badbg);color:var(--bad)}
.note{color:var(--mute);font-size:13px}.src{font-size:11px;color:var(--mute)}
footer{margin-top:40px;color:var(--mute);font-size:12px}
"""


def e(x) -> str:
    return html.escape(str(x))


def render(manifest: dict, rows: dict, analysis=None, findings=None, applied=None, diff=None) -> str:
    m = manifest
    prog = m["program"]
    out = [f"<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport "
           f"content='width=device-width,initial-scale=1'><title>rattle-frost: {e(m['crate'])}</title>"
           f"<style>{CSS}</style></head><body><main>"]
    w = out.append
    w(f"<h1>{e(m['crate'])}</h1><div class=sub>rattle-frost {e(core.VERSION)} · fingerprint "
      f"<code>{e(m['fingerprint'])}</code>" + (f" · commit <code>{e(m['commit'][:12])}</code>" if m.get("commit") else "")
      + "</div>")

    if findings is not None:
        bad = [f for f in findings if f.proved]
        soft = [f for f in findings if not f.proved]
        cls, word = ("ok", "Every policy rule holds") if not findings else \
            (("bad", f"{len(bad)} policy finding{'s' * (len(bad) != 1)}") if bad else
             ("warn", f"{len(soft)} finding{'s' * (len(soft) != 1)} from source"))
        w(f"<div class='card verdict'><span class='pill {cls}'>{e(word)}</span>"
          f"<span class=note>{e(', '.join(Path(a.split(' ')[0]).name + ' ' + a.split(' ')[-1] for a in applied or []))}</span></div>")
    if diff is not None:
        wider, narrower = diff
        cls = "bad" if wider else "ok"
        w(f"<h2>Compared with the approved version</h2><div class=card><span class='pill {cls}'>"
          f"{'Wider' if wider else 'No wider'}</span><ul>")
        for line in wider:
            w(f"<li><b>+</b> {e(line)}</li>")
        for line in narrower:
            w(f"<li class=note>− {e(line)}</li>")
        w("</ul></div>")

    w("<h2>Program</h2><div class=card>")
    if prog["kind"] == "library":
        w("<p>A library. Nothing is proved about a program until one links it; below is the crate's own theorem.</p>")
    else:
        proved = prog["kind"] in ("limited", "total")
        w(f"<p><span class='pill {'ok' if proved else 'bad'}'>{'Proved limit' if proved else 'No readable limit'}"
          f"</span> <code>{e(prog.get('where'))}</code></p>")
        src = prog.get("source")
        if isinstance(src, list):
            for s in src:
                w(f"<p><code>{e(' '.join(s.split())[:400])}</code></p>")
        elif src:
            w(f"<p><code>{e(src)}</code></p>")
        w("<b>It may</b><ul>" + "".join(f"<li>{e(x)}</li>" for x in core.describe_atoms(prog["atoms"], rows)) + "</ul>")
        never = [core.FLAGS[f] for f in ("panic", "heap_abort") if f not in prog["atoms"]] if proved else []
        if never:
            w("<b>It never does these, and that is proved</b><ul>" + "".join(f"<li>{e(x)}</li>" for x in never) + "</ul>")
        for n in prog.get("notes", []):
            w(f"<p class=note>{e(n)}</p>")
    w("</div>")

    t = m["table"]
    w("<h2>Crate table</h2>")
    if not t["present"]:
        w("<div class=card><p>No <code>specs/Allows.antt</code>.</p></div>")
    else:
        if not t.get("covers_whole_crate"):
            w("<p class=note>No <code>\"\"</code> entry, so a function under no listed path may do anything.</p>")
        w("<div class=card><table><tr><th>Path</th><th>Allowance</th><th>Calls</th></tr>")
        paths = analysis.paths if analysis else {}
        for entry in t["entries"]:
            calls = sorted(a[4:] for a in entry["atoms"] if a.startswith("sys:"))
            info = paths.get(entry["path"], {})
            unused = {c[4:] for c in info.get("unused", [])}
            missing = [c[4:] for c in info.get("missing", [])]
            if entry["path"] in m["unrestricted_paths"]:
                chips = "<span class='pill bad'>anything</span>"
            else:
                chips = "".join(f"<span class='chip{' unused' if c in unused else ''}'>{e(c)}</span>" for c in calls)
                chips += "".join(f"<span class='chip missing'>{e(c)}?</span>" for c in missing)
            w(f"<tr><td><code>{e(entry['path'])}</code><div class=src>line {e(entry.get('line'))}</div></td>"
              f"<td>{e(entry['allowance'] if len(entry['allowance']) < 40 else entry['allowance'].split('[')[0] + '[…]')}</td>"
              f"<td>{chips or '<span class=note>none</span>'}</td></tr>")
        w("</table>")
        if analysis:
            w("<p class=note>Struck through: no call in that path matched it (read from source, not proved).</p>")
        w("</div>")

    if analysis:
        rowsout = []
        for p, info in analysis.paths.items():
            for atom, reasons in sorted(info["reasons"].items()):
                fn, text, line, std, strength, through = reasons[0]
                rowsout.append(f"<tr><td><code>{e(p)}</code></td><td><code>{e(atom[4:])}</code></td>"
                               f"<td><code>{e(fn)}</code>{' via <code>' + e(through) + '</code>' if through else ''} → "
                               f"<code>{e(text)}</code> <span class=src>line {e(line)}</span><div class=src>{e(std)}</div></td>"
                               f"<td><span class='pill {'ok' if strength == 'strong' else 'warn'}'>{e(strength)}</span></td></tr>")
        if rowsout:
            w("<h2>Why each call is allowed</h2><div class=card><table><tr><th>Path</th><th>Call</th>"
              "<th>Reached by</th><th>Match</th></tr>" + "".join(rowsout) + "</table></div>")
        w("<h2>Named in the source</h2><div class=card>")
        if analysis.resources:
            w("<table><tr><th>Kind</th><th>Value</th><th>Call</th><th>Where</th></tr>")
            for r in analysis.resources:
                val = e(r["value"]) if r["literal"] else "<span class='pill warn'>computed</span>"
                w(f"<tr><td>{e(r['kind'])}</td><td><code>{val}</code></td><td><code>{e(r['call'])}</code></td>"
                  f"<td><code>{e(r['function'])}</code> <span class=src>{e(r['where'])}</span></td></tr>")
            w("</table>")
        else:
            w("<p>No file, host or environment variable is named in a call.</p>")
        w("<p class=note>Not proved. Rattle's limits fix a call's name and number arguments only, so "
          "no proof says which file or host.</p></div>")

    if findings:
        w("<h2>Policy</h2><div class=card><table><tr><th>Rule</th><th>Finding</th></tr>")
        for f in findings:
            tag = "" if f.proved else " <span class='pill warn'>source</span>"
            w(f"<tr><td><code>{e(f.rule.text)}</code><div class=src>{e(Path(f.rule.source).name)}:{e(f.rule.line)}</div></td>"
              f"<td>{e(f.message)}{tag}" + (f"<div class=src>{e(f.where)}</div>" if f.where else "")
              + (f"<div class=note>because: {e(f.rule.because)}</div>" if f.rule.because else "")
              + (f"<div class=note>{e(f.repair)}</div>" if f.repair else "") + "</td></tr>")
        w("</table></div>")

    if m["outside_table"]:
        w("<h2>Not covered by the table</h2><div class=card><ul>")
        for o in m["outside_table"]:
            w(f"<li><code>{e(o['function'])}</code> <span class=src>{e(o['where'])}</span>: {e(o['reason'])}</li>")
        w("</ul></div>")

    w("<h2>What this report can't tell you</h2><div class=card><ul>"
      "<li>Which files, paths, hosts or ports: Rattle's limits don't reach text arguments.</li>"
      "<li>The runtime's own calls (memory, threads, startup, exit), which are outside every limit.</li>"
      "<li>Whether foreign functions keep their contracts: they are taken at their word.</li>"
      "<li>Whether the build passed. A limit is proved only when the crate's proofs check.</li></ul></div>")
    w(f"<footer>Generated by rattle-frost {e(core.VERSION)}. Not affiliated with Anthropic.</footer></main></body></html>")
    return "".join(out)
