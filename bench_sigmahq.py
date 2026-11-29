"""SigmaHQ regresyon verisi üzerinde eşleştirici doğruluğu ölçümü.

Ne ÖLÇER: RuleKit'in Sigma kuralını, o kuralın kendi regresyon EVTX'ine
         uygulayıp yakalayıp yakalamadığını.
Ne ÖLÇMEZ: yanlış pozitif oranı. SigmaHQ regresyon korpusunda yalnızca
           "Positive Detection Test" örnekleri vardır (negatif örnek yok),
           bu yüzden FPR bu veriyle hesaplanamaz.

Kullanım:
    python bench_sigmahq.py /yol/sigma-master            # rapor üret
    python bench_sigmahq.py /yol/sigma-master --tree rules

Çıktı: reports/sigmahq-bench.json + reports/sigmahq-bench.html
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from rulekit.core.engine import LogEvent, evaluate_rule, flatten_event, load_rules
from rulekit.core.evtx import read_evtx

ID_RE = re.compile(r"^id:\s*([0-9a-fA-F-]{36})\s*$", re.M)


def index_rules(root: Path, tree: str = "rules") -> Dict[str, Path]:
    """uuid -> kural yolu indeksi (yalnızca verilen ağaç)."""
    base = root / tree
    index: Dict[str, Path] = {}
    if not base.is_dir():
        return index
    for p in base.rglob("*.yml"):
        try:
            head = p.read_text(encoding="utf-8", errors="replace")[:4000]
        except OSError:
            continue
        m = ID_RE.search(head)
        if m:
            index[m.group(1).lower()] = p
    return index


def regression_cases(root: Path) -> List[Tuple[str, Path]]:
    """(uuid, evtx yolu) listesi."""
    out = []
    reg = root / "regression_data"
    if not reg.is_dir():
        return out
    for evp in sorted(reg.rglob("*.evtx")):
        out.append((evp.stem.lower(), evp))
    return out


def run(root: Path, tree: str = "rules", limit: int = 0) -> Dict[str, Any]:
    index = index_rules(root, tree)
    cases = regression_cases(root)
    results: List[Dict[str, Any]] = []
    skipped: List[Dict[str, str]] = []

    for i, (uuid, evp) in enumerate(cases):
        if limit and i >= limit:
            break
        rule_path = index.get(uuid)
        if rule_path is None:
            skipped.append({"uuid": uuid, "reason": f"kural {tree}/ altında yok"})
            continue
        infos = load_rules([rule_path])
        if not infos:
            skipped.append({"uuid": uuid, "reason": "kural yüklenemedi"})
            continue
        info = infos[0]
        if info.parse_error:
            skipped.append({"uuid": uuid, "reason": f"ayrıştırma: {info.parse_error}"})
            continue
        try:
            raws = read_evtx(str(evp))
        except Exception as exc:
            skipped.append({"uuid": uuid, "reason": f"evtx: {exc}"})
            continue
        if not raws:
            skipped.append({"uuid": uuid, "reason": "evtx boş"})
            continue

        tp = fn = 0
        misses: List[str] = []
        unsupported: set = set()
        out_of_scope = 0
        for j, raw in enumerate(raws):
            ev = LogEvent(rid=f"{uuid}#{j}", data=flatten_event(raw),
                          malicious=True, label=uuid)
            res = evaluate_rule(info, ev)
            unsupported.update(res.unsupported)
            if res.out_of_scope:
                out_of_scope += 1
                continue
            if res.matched:
                tp += 1
            else:
                fn += 1
                misses.append(ev.rid)

        applicable = out_of_scope < len(raws)
        results.append({
            "title": info.title,
            "rule_id": info.rule_id,
            "level": info.level,
            "path": str(rule_path),
            "regression_evtx": str(evp),
            "tp": tp, "fn": fn,
            "tpr": round(tp / (tp + fn), 4) if (tp + fn) else 0.0,
            "misses": misses[:20],
            "unsupported_modifiers": sorted(unsupported),
            "out_of_scope": out_of_scope,
            "applicable": applicable,
        })

    evaluated = [r for r in results if r["applicable"]]
    caught = [r for r in evaluated if r["tp"] > 0]
    perfect = [r for r in evaluated if r["tp"] > 0 and r["fn"] == 0]
    missed = [r for r in evaluated if r["tp"] == 0]
    partial = [r for r in evaluated if r["tp"] > 0 and r["fn"] > 0]
    avg_tpr = (sum(r["tpr"] for r in caught) / len(caught)) if caught else 0.0

    from collections import Counter
    by_level = Counter(r["level"] for r in perfect)

    stats = {
        "regression_cases": len(cases),
        "rules_found": sum(1 for u, _ in cases if u in index),
        "evaluated": len(evaluated),
        "perfect": len(perfect),
        "perfect_pct": round(100 * len(perfect) / len(evaluated), 1) if evaluated else 0.0,
        "caught_any": len(caught),
        "missed_all": len(missed),
        "partial": len(partial),
        "avg_tpr": round(avg_tpr, 4),
        "skipped": len(skipped),
        "perfect_by_level": dict(by_level),
        "fpr_measured": False,
        "fpr_note": ("SigmaHQ regresyon korpusunda negatif örnek yok; "
                     "FPR bu veriyle ölçülemez"),
    }
    return {"stats": stats, "results": results, "skipped": skipped}


def render_html(data: Dict[str, Any], title: str = "RuleKit — SigmaHQ bench") -> str:
    s = data["stats"]
    rows = []
    for r in sorted(data["results"], key=lambda x: (x["tpr"], x["title"]))[:400]:
        cls = "ok" if r["fn"] == 0 and r["tp"] else ("bad" if r["tp"] == 0 else "warn")
        rows.append(
            f"<tr class='{cls}'><td>{r['tpr']:.2f}</td><td>{r['tp']}</td>"
            f"<td>{r['fn']}</td><td>{esc(r['title'])}</td>"
            f"<td>{esc(r['level'])}</td></tr>")
    return f"""<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8">
<title>{esc(title)}</title><style>
body{{font:14px/1.5 ui-sans-serif,system-ui,sans-serif;background:#0b0f16;color:#d5dee8;margin:0;padding:28px}}
h1{{font-size:20px;margin:0 0 16px}}
.cards{{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:22px}}
.card{{background:#131b26;border:1px solid #20303f;border-radius:10px;padding:12px 16px;min-width:130px}}
.card b{{display:block;font-size:22px;color:#36d6b4}}
.card span{{color:#6b7d92;font-size:12px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{text-align:left;padding:5px 8px;border-bottom:1px solid #1b2836}}
th{{color:#6b7d92;font-weight:600}}
tr.ok td:first-child{{color:#36d6b4}} tr.warn td:first-child{{color:#ffb03a}}
tr.bad td:first-child{{color:#ff5c5c}}
.note{{color:#8fa2b5;font-size:12px;margin:14px 0}}
</style></head><body>
<h1>{esc(title)}</h1>
<div class="cards">
<div class="card"><b>{s['evaluated']}</b><span>değerlendirilen kural</span></div>
<div class="card"><b>{s['perfect']}</b><span>tam yakalayan ({s['perfect_pct']}%)</span></div>
<div class="card"><b>{s['missed_all']}</b><span>hiç yakalamayan</span></div>
<div class="card"><b>{s['avg_tpr']}</b><span>ortalama TPR (yakalayanlar)</span></div>
</div>
<p class="note">{esc(s['fpr_note'])}</p>
<table><thead><tr><th>TPR</th><th>TP</th><th>FN</th><th>Kural</th><th>Seviye</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
</body></html>"""


def esc(x) -> str:
    return (str(x).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;"))


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sigma_root", help="SigmaHQ deposunun kökü")
    ap.add_argument("--tree", default="rules",
                    help="ölçülecek kural ağacı (varsayılan: rules)")
    ap.add_argument("--limit", type=int, default=0, help="ilk N vaka (0 = hepsi)")
    ap.add_argument("--json", default="reports/sigmahq-bench.json")
    ap.add_argument("--html", default="reports/sigmahq-bench.html")
    args = ap.parse_args(argv)

    root = Path(args.sigma_root)
    if not (root / "regression_data").is_dir():
        print(f"hata: {root}/regression_data yok", file=sys.stderr)
        return 2
    data = run(root, tree=args.tree, limit=args.limit)
    Path(args.json).parent.mkdir(parents=True, exist_ok=True)
    Path(args.json).write_text(json.dumps(data, ensure_ascii=False, indent=1),
                               encoding="utf-8")
    Path(args.html).write_text(render_html(data), encoding="utf-8")
    s = data["stats"]
    print(f"regresyon vakası : {s['regression_cases']}")
    print(f"kural bulunan    : {s['rules_found']}")
    print(f"değerlendirilen  : {s['evaluated']}")
    print(f"tam yakalayan    : {s['perfect']} ({s['perfect_pct']}%)")
    print(f"hiç yakalamayan  : {s['missed_all']}")
    print(f"ortalama TPR     : {s['avg_tpr']}")
    print(f"atlanan          : {s['skipped']}")
    print(f"FPR              : ölçülmedi (negatif örnek yok)")
    print(f"\nyazıldı: {args.json} , {args.html}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
