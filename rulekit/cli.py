"""RuleKit komut satırı."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core.engine import load_rules
from .core.stats import render_console, render_html
from .core.runner import EventSet, load_event_set, run_rules
from .core.stats import compute_stats


def _rules(spec: str):
    p = Path(spec)
    files = [p] if p.is_file() else sorted(p.rglob("*.yml"))
    return load_rules(files)


def cmd_run(args) -> int:
    rules = _rules(args.rules)
    events = load_event_set(args.events)
    print(f"kural: {len(rules)} | olay: {len(events.events)} "
          f"(saldırı: {events.malicious}, zararsız: {events.benign})")
    results = run_rules(rules, events)
    stats = compute_stats(results)
    render_console(results, stats)
    if args.html:
        Path(args.html).write_text(render_html(results, stats, args.title))
        print(f"\nHTML rapor: {args.html}")
    if args.json:
        Path(args.json).write_text(json.dumps(
            {"stats": stats, "results": results}, indent=1, default=str))
        print(f"JSON: {args.json}")
    # eşiği geçemeyen kural varsa hata kodu
    if args.min_tpr is not None:
        bad = [r for r in results if r["tpr"] < args.min_tpr]
        if bad:
            print(f"\n{len(bad)} kural TPR eşiğini ({args.min_tpr}) geçemedi")
            return 1
    return 0


def cmd_hunt(args) -> int:
    rules = _rules(args.rules)
    from .core.stats import structural_findings
    findings = structural_findings(rules)
    for f in findings:
        print(f"[{f['kind']}] {f['title']}")
        print(f"    {f['detail']}")
    print(f"\n{len(findings)} bulgu / {len(rules)} kural")
    return 0


def cmd_doctor(args) -> int:
    print("rulekit doctor")
    try:
        import sigma
        print("  pySigma: ok")
    except Exception as exc:
        print(f"  pySigma: YOK ({exc}) — pip install pysigma")
        return 1
    try:
        import Evtx  # noqa: F401
        print("  python-evtx: ok (EVTX okuyabilir)")
    except Exception:
        print("  python-evtx: yok — EVTX gerekirse pip install python-evtx")
    return 0


def cmd_lab(args) -> int:
    """Gerçek komutları çalıştırıp olay toplar (gerçek olay lab'ı)."""
    from .lab.collector import LabRunner
    lab = LabRunner(args.out)
    print("gerçek komutlar çalıştırılıyor...")
    lab.run_all(include_attacks=not args.only_normal,
                include_normal=not args.only_attack,
                extra_normal=bool(getattr(args, "extra_normal", False)))
    lab.write()
    print(f"\nolaylar yazıldı: {args.out}/  (manifest.json + sysmon/ + raw/)")
    if args.run:
        events = load_event_set(str(Path(args.out) / "manifest.json"))
        rules = _rules(args.rules)
        results = run_rules(rules, events)
        stats = compute_stats(results)
        render_console(results, stats)
        if args.html:
            Path(args.html).write_text(render_html(results, stats, "Gerçek lab ölçümü"))
            print(f"HTML rapor: {args.html}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="rulekit", description="Sigma kural doğrulama ve ölçüm")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="kuralları olaylara karşı ÇALIŞTIR ve ölç")
    r.add_argument("--rules", required=True, help="kural dosyası veya dizini")
    r.add_argument("--events", required=True, help="olay dosyası/dizini (json/evtx) veya manifest")
    r.add_argument("--html", help="HTML rapor çıktısı")
    r.add_argument("--json", help="JSON çıktısı")
    r.add_argument("--title", default="RuleKit raporu")
    r.add_argument("--min-tpr", type=float, default=None,
                   help="altına düşerse hata kodu döndür (CI kapısı)")

    h = sub.add_parser("hunt", help="kural havuzunda yapısal bulgu avı")
    h.add_argument("--rules", required=True)

    sub.add_parser("doctor", help="ortam kontrolü")

    l = sub.add_parser("lab", help="gerçek komutlarla olay topla")
    l.add_argument("--out", default="lab/real", help="olay çıktı dizini")
    l.add_argument("--rules", help="(--run ile) bu kuralları hemen çalıştır")
    l.add_argument("--run", action="store_true", help="toplandıktan sonra ölç")
    l.add_argument("--html", help="(--run ile) HTML rapor")
    l.add_argument("--only-attack", action="store_true")
    l.add_argument("--only-normal", action="store_true")
    l.add_argument("--extra-normal", action="store_true",
                   help="genişletilmiş zararsız senaryo kümesini de çalıştır "
                        "(FPR örneklemini büyütür)")

    args = p.parse_args(argv)
    return {"run": cmd_run, "hunt": cmd_hunt, "doctor": cmd_doctor,
            "lab": cmd_lab}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
