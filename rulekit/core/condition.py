"""Sigma condition (koşul) ifadelerini değerlendirir.

Örnek koşullar:
    selection
    selection and not filter
    selection1 or selection2 and not 1 of filter_main_*
    (selection_a or selection_b) and not 2 of filter_*

pySigma koşulu ayıkladığında `SigmaCondition` verir; biz burada onu
`detection block` sonuçları üzerinde değerlendiren basit bir yorumlayıcı
yazıyoruz. Sözdizimi hatası → koşul False + hata listesine yazılır.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Set

TOKEN_RE = re.compile(
    r"\s*(?:(?P<paren>[()])|(?P<quant>all|any|\d+)|(?P<of>of)|"
    r"(?P<not>not)|(?P<and>and)|(?P<or>or)|(?P<wild>[\w.\-*\[\]]+))",
    re.IGNORECASE,
)


class ConditionError(Exception):
    pass


def _match_wildcard(name: str, blocks: Dict[str, bool]) -> List[str]:
    if "*" in name or "?" in name:
        import fnmatch
        return [b for b in blocks if fnmatch.fnmatchcase(b, name)]
    return [name] if name in blocks else []


def evaluate_condition(condition: str, block_results: Dict[str, bool],
                       errors: Optional[List[str]] = None) -> bool:
    """Koşul ifadesini block sonuçları üzerinde değerlendirir."""
    if errors is None:
        errors = []
    tokens = []
    try:
        pos = 0
        while pos < len(condition):
            m = TOKEN_RE.match(condition, pos)
            if not m or m.end() == pos:
                if condition[pos:].strip() == "":
                    break
                raise ConditionError("ayrıştırılamayan koşul: ...%s" % condition[pos:pos + 40])
            pos = m.end()
            if m.group("paren"):
                tokens.append(("paren", m.group("paren")))
            elif m.group("quant"):
                tokens.append(("quant", m.group("quant").lower()))
            elif m.group("of"):
                tokens.append(("of", "of"))
            elif m.group("not"):
                tokens.append(("not", "not"))
            elif m.group("and"):
                tokens.append(("and", "and"))
            elif m.group("or"):
                tokens.append(("or", "or"))
            elif m.group("wild"):
                tokens.append(("name", m.group("wild")))
    except ConditionError as exc:
        errors.append(str(exc))
        return False

    idx = 0

    def peek():
        return tokens[idx] if idx < len(tokens) else (None, None)

    def take():
        nonlocal idx
        t = tokens[idx]
        idx += 1
        return t

    def parse_or():
        left = parse_and()
        while peek() == ("or", "or"):
            take()
            right = parse_and()
            left = ("bool", left[1] or right[1])
        return left

    def parse_and():
        left = parse_not()
        while peek() == ("and", "and"):
            take()
            right = parse_not()
            left = ("bool", left[1] and right[1])
        return left

    def parse_not():
        if peek() == ("not", "not"):
            take()
            inner = parse_not()
            return ("bool", not inner[1])
        return parse_unary()

    def parse_unary():
        nonlocal idx
        tok = peek()
        if tok[0] == "paren" and tok[1] == "(":
            take()
            inner = parse_or()
            if peek() == ("paren", ")"):
                take()
            return inner
        if tok[0] == "quant" and idx + 1 < len(tokens) and tokens[idx + 1][0] == "of":
            quant = take()[1]
            take()  # 'of'
            if peek()[0] != "name":
                raise ConditionError("'of' sonrası blok adı bekleniyordu")
            pattern = take()[1]
            names = _match_wildcard(pattern, block_results)
            if not names:
                errors.append("koşulda tanımsız blok: %s" % pattern)
                return ("bool", False)
            matches = sum(1 for n in names if block_results.get(n))
            if quant == "all":
                return ("bool", matches == len(names))
            if quant == "any":
                return ("bool", matches >= 1)
            need = int(quant)
            return ("bool", matches >= need)
        if tok[0] == "name":
            name = take()[1]
            names = _match_wildcard(name, block_results)
            if not names:
                errors.append("koşulda tanımsız blok: %s" % name)
                return ("bool", False)
            if len(names) == 1:
                return ("bool", bool(block_results.get(names[0])))
            # pattern birkaç bloğa denk geliyorsa herhangi biri yeter
            return ("bool", any(block_results.get(n) for n in names))
        raise ConditionError("beklenmeyen belirteç: %r" % (tok,))

    try:
        result = parse_or()
    except ConditionError as exc:
        errors.append(str(exc))
        return False
    if idx < len(tokens):
        errors.append("koşul sonunda artık belirteç: %r" % (tokens[idx:],))
    return bool(result[1])
