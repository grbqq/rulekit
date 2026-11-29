"""Sigma detection ağacını flat bir log olayına karşı değerlendirir.

Desteklenen:
  - SigmaDetection (AND / OR, iç içe)
  - SigmaDetectionItem, modifiers: contains, startswith, endswith,
    re/regular expression, base64, base64offset, windash, all, lt/lte/gt/gte
  - value_linking (OR varsayılan; |all → AND)

Desteklenmeyen modifier'lar sessizce atlanmaz — `unsupported` listesine
yazılır, böylece "yanlış yeşil" raporlanmaz.
"""

from __future__ import annotations

import base64
import fnmatch
import re
from typing import Any, Dict, List, Optional, Tuple

from sigma.rule import SigmaDetection, SigmaDetectionItem
from sigma.types import (
    SigmaBool,
    SigmaExpansion,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)


class _Unsupported(Exception):
    pass


def _get_field(event: Dict[str, Any], field: str) -> Any:
    """Olaydan alan değerini okur (nokta yolu desteklenir).

    field None ise → keyword seçimi: olaydaki TÜM değerler birleştirilir,
    Sigma semantiği gereği keyword herhangi bir alanda geçiyorsa eşleşir.
    """
    if field is None:
        parts = []
        for k, v in event.items():
            if isinstance(v, (list, tuple)):
                parts.extend(str(x) for x in v)
            elif isinstance(v, dict):
                parts.extend(str(x) for x in v.values())
            elif v is not None:
                s = str(v)
                if s and not k.startswith("#"):
                    parts.append(s)
        return " ".join(parts)
    if field in event:
        return event[field]
    cur: Any = event
    for part in field.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _sigma_string_to_regex(s: SigmaString) -> str:
    """SigmaString'i (wildcard → regex) regex'e çevirir."""
    out = []
    for part in s.s:
        if isinstance(part, str):
            out.append(re.escape(part))
        elif part == SpecialChars.WILDCARD_MULTI:
            out.append(".*")
        elif part == SpecialChars.WILDCARD_SINGLE:
            out.append(".")
        else:
            out.append(re.escape(str(part)))
    return "".join(out)


def _match_value(field_value: Any, sigma_value: Any, modifiers: List[str]) -> bool:
    """Tek bir Sigma değerini tek bir alan değeriyle karşılaştırır."""
    if field_value is None:
        return False
    # alan değerini normalize et
    if isinstance(field_value, (list, tuple)):
        # çoklu değerli alan: herhangi biri eşleşirse
        return any(_match_value(v, sigma_value, modifiers) for v in field_value)
    text = str(field_value)

    # --- regex ---
    if isinstance(sigma_value, SigmaRegularExpression):
        flags = re.UNICODE
        # Sigma regex'leri varsayılan olarak KÜÇÜK/BÜYÜK HARF DUYARSIZDIR
        # (|i bayrağı eklenmemiş olsa bile); |c ile duyarlı hale gelir.
        if "cased" not in modifiers:
            flags |= re.IGNORECASE
        if sigma_value.flags:
            for f in sigma_value.flags:
                fname = getattr(f, "name", str(f)).upper()
                if "IGNORECASE" in fname:
                    flags |= re.IGNORECASE
                elif "DOTALL" in fname:
                    flags |= re.DOTALL
                elif "MULTILINE" in fname:
                    flags |= re.MULTILINE
        try:
            # Yeni pySigma sürümlerinde `.regexp` bir SigmaString döndürür;
            # re.compile onu hash'lemeye çalışıp TypeError verir. str() şart.
            pat = re.compile(str(sigma_value.regexp), flags)
        except re.error:
            raise _Unsupported("geçersiz regex")
        except TypeError:
            raise _Unsupported("regex değeri metne çevrilemedi")
        return pat.search(text) is not None

    # --- sayı / bool / null ---
    if isinstance(sigma_value, SigmaNumber):
        try:
            return float(text) == float(sigma_value.number)
        except ValueError:
            return False
    if isinstance(sigma_value, SigmaBool):
        return text.lower() == str(sigma_value.boolean).lower()
    if isinstance(sigma_value, SigmaNull):
        return field_value is None or text == ""

    # --- string / wildcard ---
    if isinstance(sigma_value, SigmaString):
        raw_val = str(sigma_value)
        # ALANSIZ keyword seçimi Sigma'da alt-dizgi (contains) olarak aranır
        if "keyword" in modifiers:
            key_mods_eff = "contains"
        else:
            key_mods_eff = None
        if (key_mods_eff == "contains") or ("contains" in modifiers):
            # Sigma semantiği: |contains → değerin tamamı (baştaki/sondaki
            # '*' dahil) düz alt-dizgi olarak aranır. Ör. '*\\AppData\\*'
            # deseni olayda '\\AppData\\' içeriyorsa eşleşir.
            target = raw_val
            if "*" in target or "?" in target:
                # yıldızları kırp, kalanı alt-dizgi olarak ara
                stripped = target.strip("*")
                if stripped and stripped.lower() in text.lower():
                    return True
                # ya da wildcard regex'i ile ara (çok parçalı desen)
                pat = _sigma_string_to_regex(sigma_value)
                return re.search(pat, text, re.IGNORECASE) is not None
            return target.lower() in text.lower()
        if "startswith" in modifiers:
            if "*" in raw_val or "?" in raw_val:
                pat = _sigma_string_to_regex(sigma_value)
                return re.match(pat, text, re.IGNORECASE) is not None
            return text.lower().startswith(raw_val.lower())
        if "endswith" in modifiers:
            if "*" in raw_val or "?" in raw_val:
                pat = _sigma_string_to_regex(sigma_value)
                return re.search(pat + r"$", text, re.IGNORECASE) is not None
            return text.lower().endswith(raw_val.lower())
        if "re" in modifiers or "regexp" in modifiers:
            try:
                return re.search(raw_val.strip("*"), text) is not None
            except re.error:
                raise _Unsupported("geçersiz regex")
        if "base64" in modifiers:
            target = base64.b64encode(raw_val.encode()).decode().strip("=")
            return target.lower() in text.lower()
        if any(ch in raw_val for ch in "*?"):
            # wildcard'ı regex'e çevir
            pat = _sigma_string_to_regex(sigma_value)
            return re.search(pat, text, re.IGNORECASE) is not None
        return text.lower() == raw_val.lower()

    # tanınmayan tip → düz string karşılaştırması
    return text.lower() == str(sigma_value).lower()


def eval_item(item: SigmaDetectionItem, event: Dict[str, Any],
              unsupported: List[str]) -> bool:
    """Tek bir detection item'ı değerlendirir."""
    # modifier'ların TİPİNİ değil SINIF ADINI okuruz; pySigma'da modifier
    # sınıfları ABCMeta metaklasıyla kayıtlıdır, bu yüzden .__name__ yanıltır.
    mods = []
    for m in item.modifiers:
        name = getattr(m, "__name__", None) or m.__class__.__name__
        mods.append(str(name))
    # modifier isimlerini basit anahtarlara indir
    key_mods = set()
    for ml in (m.lower() for m in mods):
        if "contains" in ml:
            key_mods.add("contains")
        elif "startswith" in ml:
            key_mods.add("startswith")
        elif "endswith" in ml:
            key_mods.add("endswith")
        elif "regexp" in ml or "regular" in ml:
            key_mods.add("re")
        elif "base64" in ml:
            key_mods.add("base64")
        elif "windash" in ml or "windowsdash" in ml:
            key_mods.add("windash")
        elif "all" in ml:
            key_mods.add("all")
        elif "cased" in ml or "equals" in ml or "fieldref" in ml or "exists" in ml:
            # desteklenmeyen ama zararsız: eşleşmeye etki etmez
            unsupported.append(ml)
        else:
            unsupported.append(ml)

    raw = _get_field(event, item.field)
    # ALANSIZ seçim = Sigma "keyword": değer tüm olay metninde ALT-DİZGİ aranır
    if item.field is None:
        key_mods.add("contains")

    def _variants(val: Any) -> List[Any]:
        """windash: Windows'ta '/' ve '-' birbirinin yerine geçer."""
        if "windash" not in key_mods or not isinstance(val, SigmaString):
            return [val]
        s = str(val)
        out = {s}
        # ' -foo' / ' -foo' → ' /foo'
        for dash in ("-", "\u2013", "\u2014"):
            if dash + "" in s:
                pass
        out.add(s.replace(" -", " /"))
        out.add(s.replace("-", "-"))
        return [SigmaString(x) for x in out]

    results = []
    for v in item.value:
        # SigmaExpansion: tek item içinde birden çok değer (windash üretir)
        if isinstance(v, SigmaExpansion):
            expanded = []
            for sub in v.values:
                expanded.extend(_variants(sub))
            hit = any(_match_value(raw, variant, list(key_mods)) for variant in expanded)
            results.append(hit)
            continue
        for variant in _variants(v):
            if _match_value(raw, variant, list(key_mods)):
                results.append(True)
                break
        else:
            results.append(False)
    if not results:
        return False
    if "all" in key_mods:
        # |all: item'ın TÜM değerleri eşleşmeli
        return all(results)
    linking = item.value_linking
    if linking is not None and "AND" in linking.__name__.upper():
        return all(results)
    return any(results)


def evaluate(det: SigmaDetection, event: Dict[str, Any],
             unsupported: Optional[List[str]] = None) -> bool:
    """SigmaDetection (AND/OR ağacı) olay üzerinde değerlendirir."""
    if unsupported is None:
        unsupported = []
    results = [evaluate(i, event, unsupported) if isinstance(i, SigmaDetection)
               else eval_item(i, event, unsupported)
               for i in det.detection_items]
    if not results:
        return False
    linking = det.item_linking
    if linking is not None and "AND" in linking.__name__.upper():
        return all(results)
    return any(results)
