"""İstatistikler, yapısal bulgu avı ve rapor üretimi."""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List, Sequence

from .engine import RuleInfo


def compute_stats(results: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    # kapsam dışı kurallar (hiçbir olayda uygulanamayan) istatistiğe girmez
    results = [r for r in results if r.get("applicable", True)] or list(results)
    n = len(results)
    if not n:
        return {"rules": 0}
    perfect = [r for r in results if r["fp"] == 0 and r["tp"] > 0]
    noisy = [r for r in results if r["fp"] > 0]
    blind = [r for r in results if r["fn"] > 0 and r["tp"] == 0]
    caught = [r for r in results if r["tp"] > 0]
    avg_tpr = sum(r["tpr"] for r in caught) / len(caught) if caught else 0.0
    avg_f1 = sum(r["f1"] for r in caught) / len(caught) if caught else 0.0
    by_level = Counter()
    for r in results:
        if r["fp"] == 0 and r["fn"] == 0:
            by_level[r.get("level") or "unknown"] += 1
    return {
        "rules": n,
        "perfect": len(perfect),
        "perfect_pct": round(100 * len(perfect) / n, 1),
        "noisy": len(noisy),          # yanlış alarm veren
        "blind": len(blind),          # hiçbir şeyi yakalamayan
        "avg_tpr": round(avg_tpr, 4),
        "avg_f1": round(avg_f1, 4),
        "perfect_by_level": dict(by_level),
    }


def structural_findings(rules: Sequence[RuleInfo]) -> List[Dict[str, Any]]:
    """Kural havuzunda yapısal sağlık bulguları arar (SIEM'e girmeden)."""
    from sigma.rule import SigmaDetection, SigmaDetectionItem

    def items(det, out):
        if isinstance(det, SigmaDetection):
            for it in det.detection_items:
                items(it, out)
        elif isinstance(det, SigmaDetectionItem):
            out.append(det)

    field_counter: Counter = Counter()
    findings: List[Dict[str, Any]] = []
    for r in rules:
        if r.rule is None:
            findings.append({"kind": "parse_error", "title": r.path,
                             "detail": r.parse_error or ""})
            continue
        dets = r.rule.detection.detections
        its: List[Any] = []
        for d in dets.values():
            items(d, its)
        for i in its:
            if i.field:
                field_counter[i.field] += 1

        # 1) Koşul referansı tanımsız blok (wildcard'ı hesaba katarak)
        cond = r.rule.detection.condition
        conds = cond if isinstance(cond, (list, tuple)) else [cond]
        cond_text = " ".join(str(c) for c in conds).lower()
        import fnmatch
        import re as _re
        # koşuldaki aday adları çek (of'suz düz adlar ve of sonrası desenler)
        tokens = _re.findall(r"[a-z0-9_.\-*?]+", cond_text)
        referenced = set()
        for t in tokens:
            for name in dets:
                if fnmatch.fnmatchcase(name.lower(), t):
                    referenced.add(name)
                elif t in name.lower():
                    referenced.add(name)
        for name in dets:
            if name not in referenced and name.lower() not in cond_text:
                findings.append({
                    "kind": "unused_block",
                    "title": r.title,
                    "detail": f"blok '{name}' koşulda kullanılmıyor: {cond_text}",
                })

        # 2) 'all of' + OR blok (mantık karışıklığı adayı)
        if "all of" in cond_text:
            for name, d in dets.items():
                if isinstance(d, SigmaDetection) and "OR" in d.item_linking.__name__.upper():
                    if name.startswith("selection"):
                        findings.append({
                            "kind": "all_of_or",
                            "title": r.title,
                            "detail": f"'all of' ile birlikte OR'lu blok: {name}",
                        })
                        break

        # 3) tamamen alansız (keyword) seçim → yüksek gürültü riski
        if its and all(i.field is None for i in its):
            findings.append({
                "kind": "keyword_only",
                "title": r.title,
                "detail": "seçimlerin tamamı alansız keyword; gürültü riski yüksek",
            })
    return findings


def render_console(results: Sequence[Dict[str, Any]], stats: Dict[str, Any]) -> None:
    print("\n=== SONUÇ ===")
    print(f"kural: {stats['rules']}")
    print(f"temiz yakalayan (TP>0 ve yanlış alarm yok): {stats['perfect']} ({stats['perfect_pct']}%)")
    print(f"yanlış alarm veren : {stats['noisy']}")
    print(f"kapsam içi ama yakalamadı : {stats['blind']} (olay türü uyuyor, hiç eşleşmedi)")
    print(f"ortalama TPR       : {stats['avg_tpr']}")
    print(f"ortalama F1        : {stats['avg_f1']}")
    # ayrıştırma hatalarını göster
    broken = [r for r in results if r.get("errors")]
    if broken:
        print(f"\n!! AYRIŞTIRILAMAYAN / HATALI KURAL: {len(broken)}")
        for r in broken[:5]:
            print(f"   {r['title'][:50]} -> {str(r['errors'][0])[:90]}")
    applicable = [r for r in results if r.get("applicable", True)]
    print(f"bu olaylarla ilgisiz (kapsam dışı): {len(results) - len(applicable)}")
    caught = [r for r in applicable if r["tp"] > 0]
    loud = [r for r in applicable if r["fp"] > 0]
    print(f"\nen az bir saldırı yakalayan : {len(caught)}")
    for r in caught[:12]:
        print(f"  [{r.get('level') or '?'}] TPR={r['tpr']:.2f} FP={r['fp']}  {r['title'][:60]}")
    print(f"\nYANLIŞ ALARM veren : {len(loud)}")
    for r in loud[:12]:
        print(f"  [{r.get('level') or '?'}] FP={r['fp']} TP={r['tp']}  {r['title'][:60]}")


def render_html(results: Sequence[Dict[str, Any]], stats: Dict[str, Any],
                title: str = "RuleKit raporu") -> str:
    rows = []
    for r in sorted(results, key=lambda x: (x["tpr"], -x["fp"])):
        cls = "ok" if (r["fp"] == 0 and r["fn"] == 0) else ("bad" if r["tpr"] < 1 else "warn")
        rows.append(
            f"<tr class='{cls}'><td>{_esc(r['title'])}</td>"
            f"<td>{_esc(r.get('level') or '')}</td>"
            f"<td class='n'>{r['tp']}</td><td class='n'>{r['fp']}</td>"
            f"<td class='n'>{r['fn']}</td>"
            f"<td class='n'>{r['tpr']:.2f}</td><td class='n'>{r['f1']:.2f}</td></tr>")
    return f"""<!DOCTYPE html>
<html lang="tr"><head><meta charset="utf-8"><title>{_esc(title)}</title>
<style>
body{{font:13px/1.5 ui-sans-serif,system-ui,-apple-system,sans-serif;background:#0b0f16;color:#d5dee8;margin:0;padding:28px}}
h1{{font-size:20px;margin:0 0 4px}} .sub{{color:#6b7d92;margin-bottom:22px}}
.cards{{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:22px}}
.card{{background:#131b26;border:1px solid #20303f;border-radius:10px;padding:14px 18px;min-width:140px}}
.card .k{{color:#6b7d92;font-size:11px;text-transform:uppercase;letter-spacing:.5px}}
.card .v{{font-size:26px;font-weight:700;color:#fff;margin-top:4px}}
.card .v small{{font-size:12px;font-weight:400;color:#6b7d92}}
table{{width:100%;border-collapse:collapse;background:#131b26;border-radius:10px;overflow:hidden}}
th{{text-align:left;padding:9px 10px;background:#0f1721;color:#6b7d92;font-size:11px;text-transform:uppercase}}
td{{padding:7px 10px;border-top:1px solid #1b2735}}
td.n{{text-align:right;font-variant-numeric:tabular-nums}}
tr.ok td:first-child{{border-left:3px solid #36d6b4}}
tr.warn td:first-child{{border-left:3px solid #ffb03a}}
tr.bad td:first-child{{border-left:3px solid #ff5c5c}}
.foot{{color:#6b7d92;font-size:11px;margin-top:18px}}
</style></head><body>
<h1>{_esc(title)}</h1>
<div class="sub">Sigma kuralları gerçek log olaylarına karşı çalıştırıldı — kural × olay matrisi</div>
<div class="cards">
<div class="card"><div class="k">kural</div><div class="v">{stats['rules']}</div></div>
<div class="card"><div class="k">temiz yakalayan</div><div class="v">{stats['perfect']} <small>%{stats['perfect_pct']}</small></div></div>
<div class="card"><div class="k">yanlış alarm</div><div class="v">{stats['noisy']}</div></div>
<div class="card"><div class="k">hiç yakalamayan</div><div class="v">{stats['blind']}</div></div>
<div class="card"><div class="k">ortalama TPR</div><div class="v">{stats['avg_tpr']}</div></div>
<div class="card"><div class="k">ortalama F1</div><div class="v">{stats['avg_f1']}</div></div>
</div>
<table><thead><tr><th>kural</th><th>seviye</th><th>TP</th><th>FP</th><th>FN</th><th>TPR</th><th>F1</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
<div class="foot">RuleKit — savunma tarafı kural doğrulama</div>
</body></html>"""


def _esc(s: Any) -> str:
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))
