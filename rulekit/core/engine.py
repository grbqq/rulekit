"""Sigma kural yükleme, olay normalizasyonu ve metrik hesaplama."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from sigma.collection import SigmaCollection
from sigma.rule import SigmaRule

from .condition import evaluate_condition
from .matcher import evaluate as eval_detection


# ---------------------------------------------------------------------------
# olay normalizasyonu
# ---------------------------------------------------------------------------
def flatten_event(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Windows Event JSON/EVTX-json veya düz JSON'u flat sözlüğe çevirir.

    Windows Event formatı:
        {"Event": {"System": {...}, "EventData": {...}}}
    →  "EventData.CommandLine", "EventID", "Channel" ...

    Düz JSON olduğu gibi bırakılır.
    """
    if "Event" in raw and isinstance(raw["Event"], dict):
        ev = raw["Event"]
        flat: Dict[str, Any] = {}
        system = ev.get("System", {}) or {}
        for key, val in system.items():
            if key == "#attributes":
                continue
            if isinstance(val, dict):
                # ör. TimeCreated: {"#attributes": {"SystemTime": ...}}
                attrs = val.get("#attributes") or {}
                for ak, av in attrs.items():
                    flat["EventData.%s" % ak] = av
                for ak, av in val.items():
                    if ak != "#attributes" and not isinstance(av, dict):
                        flat["EventData.%s" % ak] = av
            else:
                flat[key] = val
        for key, val in (ev.get("EventData") or {}).items():
            if key == "#attributes":
                continue
            if isinstance(val, (dict,)):
                flat["EventData.%s" % key] = json.dumps(val, ensure_ascii=False)
            elif isinstance(val, list):
                flat["EventData.%s" % key] = [str(x) for x in val]
            else:
                flat["EventData.%s" % key] = val
        # bazı kurallar doğrudan alanı bekler (CommandLine), tam eşleşme için
        for k, v in list(flat.items()):
            if k.startswith("EventData."):
                short = k[len("EventData."):]
                flat.setdefault(short, v)
        return flat
    return dict(raw)


@dataclass
class LogEvent:
    """Niteliği bilinen tek bir log olayı."""

    rid: str
    data: Dict[str, Any]
    # beklenen: True → bu olay bir saldırı (kural yakalamalı)
    #           False → bu olay zararsız (kural yakalamamalı)
    malicious: bool = True
    label: str = ""
    source: str = ""


# ---------------------------------------------------------------------------
# kural
# ---------------------------------------------------------------------------
@dataclass
class RuleInfo:
    path: str
    title: str
    rule_id: str
    level: str
    tags: List[str]
    rule: SigmaRule
    parse_error: Optional[str] = None


def load_rules(paths: Iterable[Path]) -> List[RuleInfo]:
    out: List[RuleInfo] = []
    for p in paths:
        try:
            text = p.read_text(encoding="utf-8")
        except Exception as exc:
            out.append(RuleInfo(str(p), p.stem, "", "", [], None, str(exc)))
            continue
        try:
            col = SigmaCollection.from_yaml(text)
        except Exception as exc:  # bozuk YAML / eksik logsource
            # yine de raporla: sessizce düşürmeyelim
            title = p.stem
            for line in text.splitlines()[:30]:
                if line.strip().lower().startswith("title:"):
                    title = line.split(":", 1)[1].strip()
                    break
            out.append(RuleInfo(str(p), title, "", "", [], None, str(exc)))
            continue
        for r in col.rules:
            out.append(RuleInfo(
                path=str(p),
                title=r.title or p.stem,
                rule_id=str(r.id) if r.id else "",
                level=str(r.level) if r.level else "unknown",
                tags=[str(t) for t in (r.tags or [])],
                rule=r,
            ))
    return out


@dataclass
class RuleEval:
    """Tek kural × tek olay değerlendirmesi."""

    matched: bool
    unsupported: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    out_of_scope: bool = False
    scope_reason: str = ""


def evaluate_rule(info: RuleInfo, event: LogEvent, *, strict_scope: bool = True) -> RuleEval:
    errors: List[str] = []
    unsupported: List[str] = []
    if info.rule is None:
        return RuleEval(False, unsupported, ["kural ayrıştırılamadı"])

    # kapsam kontrolü: RDP ağı kuralını process olayında çalıştırmayalım
    if strict_scope:
        from .logsource import check_scope
        sc = check_scope(info.rule, event.data)
        if not sc.in_scope:
            return RuleEval(False, unsupported, [], out_of_scope=True,
                            scope_reason=sc.reason)

    detection = info.rule.detection
    blocks: Dict[str, bool] = {}
    for name, det in detection.detections.items():
        blocks[name] = eval_detection(det, event.data, unsupported)

    condition = detection.condition
    if isinstance(condition, (list, tuple)):
        conditions = list(condition)
    else:
        conditions = [condition] if condition else []
    # listede birden çok koşul desteklenir (herhangi biri) — Sigma semantiği
    matched = False
    for cond in conditions:
        if evaluate_condition(str(cond), blocks, errors):
            matched = True
            break
    return RuleEval(matched, unsupported, errors)


# ---------------------------------------------------------------------------
# metrikler
# ---------------------------------------------------------------------------
@dataclass
class Metrics:
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0

    @property
    def total(self) -> int:
        return self.tp + self.fp + self.tn + self.fn

    @property
    def tpr(self) -> float:
        """Saldırıları yakalama oranı (recall)."""
        denom = self.tp + self.fn
        return self.tp / denom if denom else 0.0

    @property
    def fpr(self) -> float:
        """Zararsız olayları yanlış alarm sayma oranı."""
        denom = self.fp + self.tn
        return self.fp / denom if denom else 0.0

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return self.tp / denom if denom else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.tpr
        return 2 * p * r / (p + r) if (p + r) else 0.0


def score_rule(info: RuleInfo, events: List[LogEvent]) -> Dict[str, Any]:
    """Bir kuralı olay kümesi üzerinde çalıştırır ve metrikleri döndürür."""
    m = Metrics()
    misses: List[str] = []
    false_alarms: List[str] = []
    unsupported: set = set()
    errors: List[str] = []
    out_of_scope = 0
    for ev in events:
        res = evaluate_rule(info, ev)
        unsupported.update(res.unsupported)
        errors.extend(res.errors[:3])
        # kapsam dışı olay: metrik kümesine HİÇ girmez
        if res.out_of_scope:
            out_of_scope += 1
            continue
        if ev.malicious:
            if res.matched:
                m.tp += 1
            else:
                m.fn += 1
                misses.append(ev.rid)
        else:
            if res.matched:
                m.fp += 1
                false_alarms.append(ev.rid)
            else:
                m.tn += 1
    return {
        "rule_id": info.rule_id,
        "title": info.title,
        "level": info.level,
        "tags": info.tags,
        "path": info.path,
        "tp": m.tp, "fp": m.fp, "tn": m.tn, "fn": m.fn,
        "tpr": round(m.tpr, 4),
        "fpr": round(m.fpr, 4),
        "precision": round(m.precision, 4),
        "f1": round(m.f1, 4),
        "misses": misses[:50],
        "false_alarms": false_alarms[:50],
        "unsupported_modifiers": sorted(unsupported),
        "errors": errors[:10],
        "out_of_scope": out_of_scope,
        # uygulanabilir = en az bir olayda kapsam içinde değerlendirildi
        "applicable": out_of_scope < len(events),
    }
