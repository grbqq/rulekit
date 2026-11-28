"""Logsource — olay türü ile Sigma kuralının kapsamını eşleştirir.

Problem: Sigma kural havuzu heterojendir. Bir kural `product: zeek,
service: rdp` (ağ trafiği) beklerken, elimizde Sysmon process event'i
varsa o kural ÇALIŞTIRILMAMALIDIR. Çalıştırılırsa özellikle `not selection`
tipi negatif kurallar her olayda alarm verir (alan yok → seçim yanlış →
not seçim → doğru). Bu, yanlış pozitif fabrikası olur.

Bu modül olay üzerinde bir `observation` (gözlem türü) türetir ve kuralın
logsource'uyla karşılaştırır.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional

# Kural logsource'larında görülen yaygın product değerleri
WINDOWS_EVENT_PRODUCTS = {"windows", "microsoft365", "azure", "office365", "m365"}
LINUX_PRODUCTS = {"linux", "unix", "auditd"}
MACOS_PRODUCTS = {"macos", "macos-uma"}
NETWORK_PRODUCTS = {
    "zeek", "suricata", "squid", "firewall", "dns", "proxy", "paloalto",
    "fortinet", "cisco", "iptables", "netflow",
}
WEB_PRODUCTS = {"apache", "nginx", "iis", "webserver", "tomcat"}
DB_PRODUCTS = {"mssql", "mysql", "postgresql", "oracle", "sqlite"}
WEB_SSC = {"wsus"}
CLOUD_PRODUCTS = {
    "aws", "azure", "gcp", "okta", "github", "m365", "office365", "bitbucket",
    "gitlab", "jira", "confluence", "zoom", "slack", "teams", "dropbox",
    "box", "salesforce", "onelogin", "kubernetes", "docker", "onelogin_2",
}

# olayın gözlemlediği katman
OBS_PROCESS = "process"
OBS_NETWORK = "network"
OBS_WEB = "web"
OBS_CLOUD = "cloud"
OBS_FILE = "file"
OBS_DATABASE = "database"


def observation_of(event: Dict[str, Any]) -> str:
    """Olay sözlüğünden gözlem katmanını çıkarır."""
    # Sysmon: EventID 1/5 = process
    eid = event.get("EventID")
    channel = str(event.get("Channel") or "")
    if "Sysmon" in channel or str(eid) in {"1", "5", "4688"}:
        return OBS_PROCESS
    if "Image" in event or "CommandLine" in event or "ProcessName" in event:
        return OBS_PROCESS
    if any(k in event for k in ("id.orig_h", "id.resp_h", "dest_ip", "src_ip")):
        return OBS_NETWORK
    if "ScriptBlockText" in event or "ScriptBlock" in event:
        return OBS_PROCESS
    if any(k in event for k in ("user_agent", "request_uri", "url")):
        return OBS_WEB
    return OBS_PROCESS


@dataclass
class Scope:
    """Kural kapsamı ve karar."""

    logsource_product: Optional[str]
    logsource_service: Optional[str]
    logsource_category: Optional[str]
    observation: str
    in_scope: bool
    reason: str = ""


def rule_scope_list(rule) -> tuple:
    ls = getattr(rule, "logsource", None)
    if ls is None:
        return None, None, None
    return (getattr(ls, "product", None),
            getattr(ls, "service", None),
            getattr(ls, "category", None))


def platform_of(event: Dict[str, Any]) -> str:
    """Olayın geldiği platformu tahmin eder: windows / linux / macos / ?"""
    img = str(event.get("Image") or event.get("ParentImage") or "")
    cmd = str(event.get("CommandLine") or "")
    chan = str(event.get("Channel") or "")
    # Windows yolları: C:\... veya ters bölü içerir
    if ":\\" in img or "\\" in img or ":\\" in cmd or "\\" in cmd:
        return "windows"
    if "Sysmon" in chan or "Microsoft-Windows" in chan:
        return "windows"
    # macOS yolları
    if img.startswith(("/usr/bin/", "/bin/", "/System/", "/Applications/")):
        if any(k in img for k in ("/usr/bin/", "/bin/", "/System/", "/sbin/")):
            return "unposix"  # pozitif sistem; linux/macos ayrımı için daha fazla kanıt
    if "darwin" in str(event.get("Computer", "")).lower():
        return "macos"
    return ""


def check_scope(rule, event: Dict[str, Any]) -> Scope:
    """Kural bu olay türünde çalıştırılmalı mı?"""
    product, service, category = rule_scope_list(rule)
    obs = observation_of(event)
    prod = (product or "").lower()

    # --- PLATFORM KAPISI: windows kuralı posix olayında çalışmaz -----------
    plat = str(event.get("_platform") or event.get("EventData._platform") or "").lower()
    if not plat:
        img = str(event.get("Image") or "")
        cmd = str(event.get("CommandLine") or "")
        chan = str(event.get("Channel") or "")
        # Windows'a özgü kanıtlar (bir tanesi yeter):
        #   - ters bölü içeren yol
        #   - Sysmon / Microsoft-Windows kanalı
        #   - Windows'a has alan adları
        win_fields = {"EventRecordID", "ProcessGuid", "ParentProcessGuid",
                      "TargetObject", "TargetFilename", "ScriptBlockText",
                      "NewValue", "Details", "IntegrityLevel", "LogonId",
                      "OriginalFileName", "GrantedAccess", "CallTrace",
                      "Device", "Hashes", "UtcTime", "ProcessId"}
        if ("\\" in img or "\\" in cmd
                or "Sysmon" in chan or "Microsoft-Windows" in chan
                or "Sysmon" in img or "System32" in img or "C:" in img
                or win_fields & set(event.keys())):
            plat = "windows"
        else:
            plat = "posix"
    # posix = Windows OLMAYAN her platform (linux, macos, darwin, ...)
    is_posix = plat in {"posix", "linux", "macos", "unix", "darwin"}
    if prod == "windows" and is_posix:
        return Scope(product, service, category, obs, False,
                     f"windows kuralı, {plat} olayında çalıştırılmadı")
    if prod in {"linux", "macos", "unix"} and plat == "windows":
        return Scope(product, service, category, obs, False,
                     f"{prod} kuralı, windows olayında çalıştırılmadı")

    # product yoksa: kategoriye bak. process_creation → process
    if not product and not category and not service:
        return Scope(product, service, category, obs, True, "logsource yok")

    cat = (category or "").lower()
    svc = (service or "").lower()

    # kategori bazlı kesin eşleşme
    if cat:
        if "process_creation" in cat or "process_access" in cat:
            ok = (obs == OBS_PROCESS)
            return Scope(product, service, category, obs, ok,
                         "" if ok else f"kategori {cat} ≠ {obs}")
        if "network" in cat or "firewall" in cat:
            ok = (obs == OBS_NETWORK)
            return Scope(product, service, category, obs, ok,
                         "" if ok else f"kategori {cat} ≠ {obs}")
        if "webserver" in cat:
            ok = (obs == OBS_WEB)
            return Scope(product, service, category, obs, ok, "")
        # uygulama/http/veritabanı günlükleri: process olayında uygulanmaz
        if cat in {"application", "web", "http", "database", "proxy",
                   "antivirus", "firewall", "dns", "network_connection"}:
            ok = (cat == "network_connection" and obs == OBS_NETWORK) or \
                 (cat in {"web", "http"} and obs == OBS_WEB) or \
                 (cat == "proxy" and obs in (OBS_WEB, OBS_NETWORK))
            return Scope(product, service, category, obs, ok,
                         "" if ok else f"kategori {cat} '{obs}' olayında kapsam dışı")

    # product bazlı — bulut önce (azure/aws/gcp hem ağ hem bulut olabilir)
    if prod:
        if prod in CLOUD_PRODUCTS:
            ok = (obs == OBS_CLOUD)
            return Scope(product, service, category, obs, ok,
                         "" if ok else f"{prod} kuralı {obs} olayında değil")
        if prod in WINDOWS_EVENT_PRODUCTS | LINUX_PRODUCTS | MACOS_PRODUCTS:
            # işletim sistemi kuralları: process/file olayları bekler
            if obs in (OBS_PROCESS, OBS_FILE):
                # alt-servis uyumu: sshd kuralı process event'inde çalıştırılmaması
                if svc in {"sshd", "auditd", "endpoint"}:
                    return Scope(product, service, category, obs, False,
                                 f"servis {svc} '{obs}' olayında kapsam dışı")
                return Scope(product, service, category, obs, True, "")
            return Scope(product, service, category, obs, False,
                         f"{prod} kuralı {obs} olayında değil")
        if prod in NETWORK_PRODUCTS:
            ok = (obs == OBS_NETWORK)
            return Scope(product, service, category, obs, ok,
                         "" if ok else f"{prod} kuralı {obs} olayında değil")
        if prod in WEB_PRODUCTS:
            ok = (obs == OBS_WEB)
            return Scope(product, service, category, obs, ok, "")
        if prod in DB_PRODUCTS:
            ok = (obs == OBS_DATABASE)
            return Scope(product, service, category, obs, ok, "")

    # servis bazlı (product yok)
    if svc and svc in {"rdp", "dns", "dns_server", "dhcp", "ntlm", "kerberos",
                       "smb", "ssh", "tls", "http", "proxy", "ftp", "rdp"}:
        # bu alan ağ/oturum olaylarını bekler
        if svc in {"http", "proxy"}:
            ok = obs in (OBS_WEB, OBS_NETWORK)
        else:
            ok = obs in (OBS_NETWORK,)
        return Scope(product, service, category, obs, ok,
                     "" if ok else f"servis {svc} '{obs}' olayında kapsam dışı")

    # bilinmeyen product: yalnızca sahibi bilinen gözlem katmanıysa çalıştır
    if prod not in {"", "any"}:
        return Scope(product, service, category, obs, False,
                     f"bilinmeyen/uygulama product: {prod}")
    return Scope(product, service, category, obs, True, "bilinmeyen kapsam")
