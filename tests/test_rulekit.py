"""RuleKit testleri."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rulekit.core.condition import evaluate_condition
from rulekit.core.engine import LogEvent, flatten_event, load_rules, score_rule
from rulekit.core.matcher import eval_item
from sigma.rule import SigmaDetection, SigmaDetectionItem


# ---- koşul motoru ----------------------------------------------------------
def test_condition_simple():
    assert evaluate_condition("selection", {"selection": True}) is True
    assert evaluate_condition("selection", {"selection": False}) is False


def test_condition_and_not():
    b = {"selection": True, "filter": False}
    assert evaluate_condition("selection and not filter", b) is True
    b["filter"] = True
    assert evaluate_condition("selection and not filter", b) is False


def test_condition_wildcard_of():
    b = {"selection": True, "filter_main_env": False, "filter_main_x": False}
    assert evaluate_condition("selection and not 1 of filter_main_*", b) is True
    b["filter_main_x"] = True
    assert evaluate_condition("selection and not 1 of filter_main_*", b) is False


def test_condition_all_of():
    b = {"selection_a": True, "selection_b": True}
    assert evaluate_condition("all of selection_*", b) is True
    b["selection_b"] = False
    assert evaluate_condition("all of selection_*", b) is False


def test_condition_parentheses():
    b = {"a": True, "b": False, "c": True}
    assert evaluate_condition("(a or b) and c", b) is True


def test_condition_undefined_block_reports_error():
    errs = []
    evaluate_condition("selection and missing", {"selection": True}, errs)
    assert errs


# ---- olay normalizasyonu ---------------------------------------------------
def test_flatten_windows_event():
    raw = {"Event": {"System": {"EventID": 1, "Channel": "Sysmon"},
                     "EventData": {"Image": "C:\\x.exe", "CommandLine": "x -y"}}}
    flat = flatten_event(raw)
    assert flat["EventID"] == 1
    assert flat["EventData.Image"] == "C:\\x.exe"
    assert flat["Image"] == "C:\\x.exe"          # kısa ad da var


def test_flatten_plain_json():
    assert flatten_event({"a": 1}) == {"a": 1}


# ---- matcher ---------------------------------------------------------------
def _rule_yaml(tmp_path, yaml_text):
    p = tmp_path / "r.yml"
    p.write_text(yaml_text)
    return load_rules([p])[0]


def test_matcher_contains_wildcard(tmp_path):
    info = _rule_yaml(tmp_path, """
title: t
logsource: {category: process_creation, product: windows}
detection:
  selection:
    TargetFilename|contains: '*\\AppData\\Roaming\\AnyDesk\\user.conf*'
  condition: selection
""")
    ev = LogEvent("1", {"TargetFilename":
                        "C:\\Users\\a\\AppData\\Roaming\\AnyDesk\\user.conf.new"})
    assert score_rule(info, [ev])["tp"] == 1
    ev2 = LogEvent("2", {"TargetFilename": "C:\\Windows\\x.exe"})
    assert score_rule(info, [ev2])["tp"] == 0


def test_matcher_regex_is_case_insensitive(tmp_path):
    info = _rule_yaml(tmp_path, """
title: t
logsource: {category: process_creation, product: windows}
detection:
  selection:
    CommandLine|re: 'hklm'
  condition: selection
""")
    res = score_rule(info, [LogEvent("1", {"CommandLine": "reg export HKLM\\sam"})])
    assert res["tp"] == 1


def test_matcher_endswith(tmp_path):
    info = _rule_yaml(tmp_path, """
title: t
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: '\\certutil.exe'
  condition: selection
""")
    assert score_rule(info, [LogEvent("1", {"Image": "C:\\Windows\\System32\\certutil.exe"})])["tp"] == 1


def test_matcher_all_modifier(tmp_path):
    info = _rule_yaml(tmp_path, """
title: t
logsource: {category: process_creation, product: windows}
detection:
  selection:
    CommandLine|contains|all:
      - 'Get-Module'
      - 'ListAvailable'
  condition: selection
""")
    WIN = {"Channel": "Microsoft-Windows-Sysmon/Operational"}
    ok = LogEvent("1", {**WIN, "CommandLine": "Get-Module -ListAvailable"})
    partial = LogEvent("2", {**WIN, "CommandLine": "Get-Module"})
    assert score_rule(info, [ok])["tp"] == 1
    assert score_rule(info, [partial])["tp"] == 0


# ---- metrikler -------------------------------------------------------------
def test_metrics_tpr_fpr():
    from rulekit.core.engine import Metrics
    m = Metrics(tp=8, fn=2, fp=1, tn=9)
    assert m.tpr == 0.8
    assert m.fpr == pytest.approx(0.1)
    assert m.f1 == pytest.approx(2 * (8 / 9) * 0.8 / ((8 / 9) + 0.8))


def test_metrics_zero_safe():
    from rulekit.core.engine import Metrics
    m = Metrics()
    assert m.tpr == 0.0 and m.fpr == 0.0 and m.f1 == 0.0


# ---- uçtan uca: gerçek format ---------------------------------------------
def test_end_to_end_windows_event(tmp_path):
    info = _rule_yaml(tmp_path, """
title: Powershell Token Obfuscation
logsource: {category: process_creation, product: windows}
detection:
  selection:
    CommandLine|re: '\\w+`(?:\\w+|-|.)`[\\w+|\\s]'
  condition: selection
""")
    raw = {"Event": {"System": {"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational"},
                     "EventData": {"CommandLine": 'powershell IN`V`o`Ke-eXp`ResSIOn'}}}
    ev = LogEvent("1", flatten_event(raw))
    assert score_rule(info, [ev])["tp"] == 1


# ---- logsource kapsam kontrolü --------------------------------------------
def test_scope_windows_rule_not_run_on_posix():
    from rulekit.core.logsource import check_scope
    from rulekit.core.engine import load_rules
    from pathlib import Path
    import tempfile
    d = Path(tempfile.mkdtemp())
    (d / "r.yml").write_text("""
title: win
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: '\\x.exe'
  condition: selection
""")
    info = load_rules([d / "r.yml"])[0]
    sc = check_scope(info.rule, {"Image": "/usr/bin/ls", "CommandLine": "ls"})
    assert sc.in_scope is False


def test_scope_posix_rule_on_posix():
    from rulekit.core.logsource import check_scope
    from rulekit.core.engine import load_rules
    from pathlib import Path
    import tempfile
    d = Path(tempfile.mkdtemp())
    (d / "r.yml").write_text("""
title: mac
logsource: {category: process_creation, product: macos}
detection:
  selection:
    Image|endswith: '/ls'
  condition: selection
""")
    info = load_rules([d / "r.yml"])[0]
    assert check_scope(info.rule, {"Image": "/bin/ls", "CommandLine": "ls"}).in_scope is True


# ---- gerçek lab: zararsız komut sınıflandırması ---------------------------
def test_lab_collector_marks_malicious():
    from rulekit.lab.collector import run_and_capture
    ev = run_and_capture("test", "echo merhaba", malicious=False)
    assert ev.exit_code == 0
    assert ev.malicious is False
    syn = ev.to_sysmon()
    assert syn["Event"]["System"]["EventID"] == 1
    assert syn["Event"]["EventData"]["CommandLine"] == "echo merhaba"


# ---- lab: genişletilmiş zararsız senaryolar --------------------------------
def test_benign_extra_scenarios_defined():
    """--extra-normal genişletilmiş zararsız kümesi dolu ve zararsız."""
    from rulekit.lab.collector import BENIGN_EXTRA, NORMAL_SCENARIOS
    assert len(BENIGN_EXTRA) >= 10
    for label, cmd, cat in BENIGN_EXTRA:
        assert label and cmd
        assert cat == "normal"


def test_run_all_extra_normal_adds_events(monkeypatch):
    """extra_normal=True çalıştırılan senaryo sayısını artırır (varsayılanı bozmaz)."""
    from rulekit.lab import collector

    seen = []

    class FakeEvent:
        def __init__(self, label, malicious):
            self.exit_code = 0
            self.duration_ms = 1
            self.malicious = malicious
            self.label = label
            self.category = "normal"
            self.to_sysmon = lambda: {}

    def fake_run(label, cmd, malicious=True, category="normal"):
        seen.append((label, malicious))
        return FakeEvent(label, malicious)

    monkeypatch.setattr(collector, "run_and_capture", fake_run)
    import tempfile, pathlib

    with tempfile.TemporaryDirectory() as d:
        lab = collector.LabRunner(pathlib.Path(d))
        lab.run_all(include_attacks=False, include_normal=True)
        default_n = len(seen)

        seen.clear()
        lab2 = collector.LabRunner(pathlib.Path(d))
        lab2.run_all(include_attacks=False, include_normal=True, extra_normal=True)
        extra_n = len(seen)

    assert default_n == len(collector.NORMAL_SCENARIOS)
    assert extra_n == default_n + len(collector.BENIGN_EXTRA)
    assert all(mal is False for _l, mal in seen)
