"""Olay kümesi yükleme (JSON / EVTX / manifest) ve kuralları çalıştırma."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from .engine import LogEvent, flatten_event, score_rule, RuleInfo


@dataclass
class EventSet:
    events: List[LogEvent] = field(default_factory=list)

    @property
    def malicious(self) -> int:
        return sum(1 for e in self.events if e.malicious)

    @property
    def benign(self) -> int:
        return sum(1 for e in self.events if not e.malicious)


def _read_any(path: Path) -> List[Dict[str, Any]]:
    if path.suffix.lower() == ".evtx":
        from .evtx import read_evtx
        return read_evtx(str(path))
    if path.suffix.lower() == ".json":
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, list):
            return raw
        return [raw]
    return []


def load_event_set(spec: str) -> EventSet:
    """Olaya yükleme.

    İki biçim:
      1. Manifest JSON: {"events": [{"path": ..., "malicious": true, "label": ...}]}
      2. Dizin/dosya: yoldaki her olay "saldırı" sayılır (sadece yakalama
         ölçümü için kullanışlı).
    """
    p = Path(spec)
    if p.is_file() and p.suffix.lower() == ".json":
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            data = None
        if isinstance(data, dict) and "events" in data:
            out = EventSet()
            base = p.parent
            for i, item in enumerate(data["events"]):
                q = (base / item["path"]) if not Path(item["path"]).is_absolute() else Path(item["path"])
                for j, raw in enumerate(_read_any(q)):
                    out.events.append(LogEvent(
                        rid=f"{item.get('label', q.stem)}#{j}",
                        data=flatten_event(raw),
                        malicious=bool(item.get("malicious", True)),
                        label=str(item.get("label", q.stem)),
                        source=str(q),
                    ))
            return out

    files: List[Path] = [p] if p.is_file() else sorted(
        list(p.rglob("*.json")) + list(p.rglob("*.evtx")))
    out = EventSet()
    for f in files:
        try:
            raws = _read_any(f)
        except Exception:
            continue
        for i, raw in enumerate(raws):
            out.events.append(LogEvent(
                rid=f"{f.stem}#{i}", data=flatten_event(raw),
                malicious=True, label=f.stem, source=str(f)))
    return out


def run_rules(rules: Sequence[RuleInfo], events: EventSet) -> List[Dict[str, Any]]:
    out = []
    for info in rules:
        if info.parse_error:
            out.append({
                "rule_id": info.rule_id, "title": info.title, "level": "",
                "tags": [], "path": info.path,
                "tp": 0, "fp": 0, "tn": len([e for e in events.events if not e.malicious]),
                "fn": len([e for e in events.events if e.malicious]),
                "tpr": 0.0, "fpr": 0.0, "precision": 0.0, "f1": 0.0,
                "misses": [], "false_alarms": [],
                "unsupported_modifiers": [], "errors": [info.parse_error],
            })
            continue
        out.append(score_rule(info, events.events))
    return out
