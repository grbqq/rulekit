"""EVTX → düz sözlük dönüştürücüsü.

Windows olay görüntüleyici XML'ini (aynı şemayı paylaşan JSON gibi)
`{"System": {...}, "EventData": {...}}` biçimine çevirir; ardından
`engine.flatten_event` ile düzleştirilir.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any, Dict, List

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def _local(tag: str) -> str:
    return tag[len(_NS):] if tag.startswith(_NS) else tag


def xml_to_event(xml_text: str) -> Dict[str, Any]:
    """Tek bir EVTX kaydının XML'ini olay sözlüğüne çevirir."""
    root = ET.fromstring(xml_text)
    system: Dict[str, Any] = {}
    eventdata: Dict[str, Any] = {}

    sys_node = root.find(_NS + "System")
    if sys_node is not None:
        for child in sys_node:
            name = _local(child.tag)
            if child.attrib:
                if sys_node.find(_NS + "EventID") is child or name == "EventID":
                    system[name] = (child.text or "").strip()
                else:
                    attrs = {}
                    for k, v in child.attrib.items():
                        key = k.split("}")[-1] if "}" in k else k
                        attrs[key] = v
                    system[name] = attrs
            else:
                system[name] = (child.text or "").strip()

    data_node = root.find(_NS + "EventData")
    if data_node is not None:
        for child in data_node:
            name = child.attrib.get("Name") or _local(child.tag)
            eventdata[name] = (child.text or "")

    return {"Event": {"System": system, "EventData": eventdata}}


def read_evtx(path: str) -> List[Dict[str, Any]]:
    """EVTX dosyasındaki tüm kayıtları olay sözlükleri olarak döndürür."""
    import Evtx.Evtx as evtx

    out: List[Dict[str, Any]] = []
    with evtx.Evtx(path) as log:
        for rec in log.records():
            try:
                out.append(xml_to_event(rec.xml()))
            except Exception:
                continue
    return out
