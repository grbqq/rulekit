"""Gerçek olay toplayıcı (lab).

Bu modül GERÇEK komutları çalıştırır ve her komutun gerçek process
bilgisini (image yolu, komut satırı, kullanıcı, pid, ebeveyn) kaydeder;
ardından Sysmon process-creation benzeri olaylara dönüştürür.

Amaç: RuleKit'i SADECE sentetik değil, gerçekten bu makinede koşmuş
komutlarla test etmek.

GÜVENLİK: çalıştırılan komutlar bilerek zararsızdır (echo, id, ls gibi).
Gerçek zararlı payload çalıştırılmaz; saldırı DAVRANIŞI taklit edilir.
"""

from __future__ import annotations

import json
import os
import pwd
import shlex
import subprocess
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class RealEvent:
    """Gerçek bir komut çalıştırmasının kaydı."""

    label: str
    argv: List[str]
    exit_code: int
    duration_ms: int
    ts: str
    user: str
    parent_image: str
    image: str
    command_line: str
    stdout_len: int
    stderr_len: int
    malicious: bool
    category: str = ""

    def to_sysmon(self) -> Dict[str, Any]:
        """Sysmon EventID 1 (ProcessCreate) benzeri formata çevirir."""
        return {
            "Event": {
                "System": {
                    "Provider": {"#attributes": {"Name": "Microsoft-Windows-Sysmon"}},
                    "EventID": 1,
                    "Channel": "Microsoft-Windows-Sysmon/Operational",
                    "Computer": os.uname().nodename,
                    "TimeCreated": {"#attributes": {"SystemTime": self.ts}},
                },
                "EventData": {
                    "_platform": "macos" if os.uname().sysname == "Darwin" else "linux",
                    "Image": self.image,
                    "CommandLine": self.command_line,
                    "User": self.user,
                    "ParentImage": self.parent_image,
                    "RuleName": self.category,
                    "UtcTime": self.ts,
                },
            }
        }


def _resolve_image(argv: List[str]) -> str:
    """argv[0]'ı tam yola çözer."""
    exe = argv[0]
    if os.path.isabs(exe):
        return exe
    from shutil import which
    found = which(exe)
    return found or exe


def run_and_capture(label: str, command: str, *, malicious: bool,
                    category: str = "", timeout: int = 20) -> RealEvent:
    """Gerçek komutu çalıştırır ve olay kaydını döndürür."""
    argv = shlex.split(command)
    t0 = time.time()
    started = datetime.now(timezone.utc)
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=timeout,
                              text=True, errors="replace")
        code, out, err = proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        code, out, err = 127, "", "komut bulunamadı"
    except subprocess.TimeoutExpired:
        code, out, err = 124, "", "zaman aşımı"
    duration = int((time.time() - t0) * 1000)

    try:
        user = pwd.getpwuid(os.getuid()).pw_name
    except Exception:
        user = os.environ.get("USER", "?")

    return RealEvent(
        label=label,
        argv=argv,
        exit_code=code,
        duration_ms=duration,
        ts=started.isoformat(timespec="milliseconds"),
        user=user,
        parent_image=_resolve_image([os.environ.get("SHELL", "/bin/sh")]),
        image=_resolve_image(argv),
        command_line=command,
        stdout_len=len(out or ""),
        stderr_len=len(err or ""),
        malicious=malicious,
        category=category,
        )


# ---------------------------------------------------------------------------
# Senaryolar — gerçek komutlar
# ---------------------------------------------------------------------------
# Her komut kendi makinesinde ZARARSIZ çalışır; ama shell geçmişinde ve
# process listesinde görülen davranış, saldırganın kullandığıyla aynıdır.

ATTACK_SCENARIOS = [
    ("base64 kodlama ile veri paketleme (T1140)",
     "base64 /etc/hosts", "attack.defense_evasion"),
    ("kimlik tespiti (T1033)",
     "id", "attack.discovery"),
    ("kullanıcı adı kesfi",
     "whoami", "attack.discovery"),
    ("ağ bağlantıları kesfi (T1049)",
     "netstat -an", "attack.discovery"),
    ("calisan process listesi (T1057)",
     "ps aux", "attack.discovery"),
    ("base64 8-bit kodlama (certutil benzeri)",
     "base64 -i /etc/hosts -o /tmp/rk_probe.b64", "attack.defense_evasion"),
    ("dosya özeti (T1083)",
     "ls -la /tmp", "attack.discovery"),
    ("hex dump (veri inceleme)",
     "xxd -l 64 /etc/hosts", "attack.discovery"),
]

NORMAL_SCENARIOS = [
    ("sürüm kontrolü",
     "python3 --version", "normal"),
    ("disk kullanımı",
     "df -h", "normal"),
    ("dizin listesi",
     "ls /Users", "normal"),
    ("güncel saat",
     "date", "normal"),
]

#: `--extra-normal` ile eklenen genişletilmiş zararsız küme.
#: FPR istatistiği 4 zararsız olayla anlamlı olmaz; bu küme örneklemi
#: büyütmek içindir (varsayılan lab davranışını DEĞİŞTİRMEZ).
BENIGN_EXTRA = [
    ("ortam değişkenleri listesi", "env", "normal"),
    ("çekirdek sürümü", "uname -a", "normal"),
    ("süreç üst ağacı", "ps -o pid,ppid,comm -A", "normal"),
    ("disk bölümleri", "df -k /", "normal"),
    ("açık dosya sayısı", "ulimit -n", "normal"),
    ("geçerli dizin", "pwd", "normal"),
    ("hostname", "hostname", "normal"),
    ("kullanıcı kimliği (zararsız)", "id -un", "normal"),
    ("dizin içeriği sayımı", "ls -1 /tmp | head -5", "normal"),
    ("sistem uptime", "uptime", "normal"),
    ("ağ arayüz adları", "ifconfig -l", "normal"),
    ("python yolu", "which python3", "normal"),
    ("takvim (bu ay)", "cal", "normal"),
    ("dosya boyutu özeti", "du -sh /tmp", "normal"),
    ("toplam bellek", "sysctl -n hw.memsize", "normal"),
    ("ortam kabuğu", "echo $SHELL", "normal"),
]


class LabRunner:
    """Gerçek komutları çalıştırıp olayları kaydeder."""

    def __init__(self, out_dir: str | Path) -> None:
        self.out = Path(out_dir)
        self.out.mkdir(parents=True, exist_ok=True)
        self.events: List[RealEvent] = []

    def run_all(self, include_attacks: bool = True, include_normal: bool = True,
                extra_normal: bool = False) -> List[RealEvent]:
        scenarios = []
        if include_attacks:
            scenarios += [(l, c, cat, True) for l, c, cat in ATTACK_SCENARIOS]
        if include_normal:
            scenarios += [(l, c, cat, False) for l, c, cat in NORMAL_SCENARIOS]
            if extra_normal:
                scenarios += [(l, c, cat, False) for l, c, cat in BENIGN_EXTRA]
        for label, cmd, cat, mal in scenarios:
            ev = run_and_capture(label, cmd, malicious=mal, category=cat)
            self.events.append(ev)
            print(f"  [{'SALDIRI' if mal else 'normal '}] {label:<45} "
                  f"exit={ev.exit_code:<3} {ev.duration_ms}ms")
        return self.events

    def write(self) -> None:
        """Olaya kayıtları diske yazar."""
        raw_dir = self.out / "raw"
        norm_dir = self.out / "sysmon"
        raw_dir.mkdir(exist_ok=True)
        norm_dir.mkdir(exist_ok=True)

        manifest = {"events": []}
        for i, ev in enumerate(self.events):
            stem = f"{i:02d}_{ev.category.replace('.', '_')}"
            raw = raw_dir / f"{stem}.json"
            raw.write_text(json.dumps(asdict(ev), ensure_ascii=False, indent=1))
            syn = norm_dir / f"{stem}.json"
            syn.write_text(json.dumps(ev.to_sysmon(), ensure_ascii=False, indent=1))
            manifest["events"].append({
                "path": str(syn.relative_to(self.out)),
                "malicious": ev.malicious,
                "label": ev.label,
            })

        (self.out / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=1))
        (self.out / "summary.json").write_text(json.dumps({
            "total": len(self.events),
            "malicious": sum(1 for e in self.events if e.malicious),
            "benign": sum(1 for e in self.events if not e.malicious),
            "platform": os.uname().sysname + " " + os.uname().machine,
            "kernel": os.uname().release,
            "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }, ensure_ascii=False, indent=1))
