# RuleKit

**Sigma kurallarını ÇALIŞTIRARAK ölçen doğrulama motoru.**

Mavi takım kuralları yazıyor, `sigma-cli` ile lint ediyor, SIEM'e atıyor — ama
**kural gerçekten saldırıyı yakalıyor mu, yoksa yanlış alarm mı üretiyor?**
Bunu kimse ölçmüyor. RuleKit bunu ölçer.

```
Sigma kuralı (YAML) ──► pySigma (parse) ──► RuleKit eşleştirici ──► TPR / FPR / F1
                                                                      ▲
                                     gerçek log olayları (JSON / EVTX) ┘
```

## Ne ölçüldü (gerçek sonuç)

### 1. SigmaHQ'nun kendi regresyon verisi — 474 kural, gerçek Sysmon/PowerShell EVTX

| Metrik | Değer |
|---|---|
| Değerlendirilen kural | **447** |
| Tam doğru (FP yok, FN yok) | **438 / 447 → %98.0** |
| Ortalama TPR | **0.9888** |
| Ortalama F1 | **0.9873** |

Kalan 9 sapmanın nedenleri (motor hatası değil, **veri sınırı**):
- EVTX'te olmayan alanlar (`NewValue`, `Operation`)
- Alan adı farkı (`New Value` vs `NewValue`) — Sigma pipeline'ı gerekir

### 2. Gerçek olay lab'ı — bu makinede koşmuş komutlar

`sigmahq/test` verisi sentetiktir. Yetmedi — **gerçek komutlar çalıştırıp**
gerçek process olaylarını topladık (`rulekit lab`):

| Metrik | Değer |
|---|---|
| Toplanan gerçek olay | 12 (8 saldırı davranışı + 4 normal) |
| Kural havuzu | 3.164 Sigma kuralı |
| **Doğru yakalama** | **7 kural** (bunlardan 6'sı temiz, 1'i hem yakalıyor hem yanlış alarm veriyor) |
| **Yanlış alarm** | **1 kural** |
| Kapsam dışı elenen | 2.939 (Bitbucket/Azure/JVM/OpenCanary vb. bu olay türünde çalışmaz) |

**Lab testinin bulduğu gerçek yanlış pozitif:**

`Local System Accounts Discovery - MacOs` kuralı, `ls /Users` komutunu
**T1033 (kimlik keşfi)** olarak işaretliyor. Tetikleyen blok:

```yaml
selection_home_dir_listing:
    Image|endswith: '*/ls'
    CommandLine|endswith: ['*/Users', "*/Users'", '*/Users"']
```

Yani **bir dizini listelemek** (en sıradan işlem) macOS'ta hesap keşfi
sayılıyor. Bu, sentetik test verisinde görünmüyordu — **gerçek lab'ın değeri bu.**

### Motorun lab sırasında düzeltilen gerçek eksikleri

1. **Kapsam kapısı** — `product: windows` kuralı macOS olayında çalışıyordu;
   `not 1 of filter_*` tipi kurallar alan yokluğunda **her olayda alarm**
   veriyordu. Eklendi: platform + kategori kapsam kontrolü (31.872 kural×olay
   çifti elendi).
2. **Keyword seçimleri** — alansız seçimler (`Mimikatz Use` gibi) tüm olay
   metninde alt-dizgi olarak aranmalı; önceki hâli sadece tam eşleşme yapıyordu.
3. **`|all` modifier'ı** ve **Sigma regex büyük/küçük harf duyarsızlığı**.



## Neden var?

Mevcut araçlar bu boşluğu doldurmuyor:

| Araç | Ne yapar | Ne yapmaz |
|---|---|---|
| `sigma-cli` | kuralları lint/SIEM'e çevirir | **olaylara karşı çalıştırmaz** |
| `sigmalint-cli` | stil/yapı kontrolü | etkinlik ölçmez |
| Atomic Red Team | saldırı üretir | kuralı değerlendirmez |
| Wazuh/Elastic | kuralı SIEM içinde çalıştırır | **izole, tekrar üretilebilir ölçüm yok** |

RuleKit, **kural × olay** matrisini tek komutla, CI'ya girebilir biçimde üretir.

## Kurulum

```bash
pip install pysigma pyparsing python-evtx
```

Python 3.9+ gerekir.

## Kullanım

```bash
# ortam kontrolü
python -m rulekit.cli doctor

# kuralları kendi olaylarınıza karşı çalıştır
python -m rulekit.cli run --rules ./kurallar --events ./olaylar \
    --html rapor.html --json rapor.json

# CI kapısı: TPR 0.9'un altına düşerse çıkış kodu 1
python -m rulekit.cli run --rules ./kurallar --events ./olaylar --min-tpr 0.9

# kural havuzunda yapısal bulgu avı (SIEM'e girmeden)
python -m rulekit.cli hunt --rules ./kurallar

# gerçek olay lab'ı: bu makinede gerçek komutları çalıştırıp olay topla
python -m rulekit.cli lab --out lab/real
python -m rulekit.cli lab --out lab/real --rules ./kurallar --run --html lab.html
```

### 3 dakikalık örnek

```bash
mkdir -p kural olay

cat > kural/ssh_brute.yml <<'EOF'
title: SSH Brute Force
logsource: {category: process_creation, product: linux}
detection:
  selection:
    Image|endswith: '/sshd'
    CommandLine|contains: 'Failed password'
  condition: selection
level: high
EOF

cat > olay/saldiri.json <<'EOF'
{"Image": "/usr/sbin/sshd", "CommandLine": "sshd[1]: Failed password for root", "_platform": "linux"}
EOF

cat > olay/normal.json <<'EOF'
{"Image": "/usr/sbin/sshd", "CommandLine": "sshd[2]: Accepted publickey for naim", "_platform": "linux"}
EOF

cat > manifest.json <<'EOF'
{"events": [
  {"path": "olay/saldiri.json", "malicious": true,  "label": "brute"},
  {"path": "olay/normal.json",  "malicious": false, "label": "normal giriş"}
]}
EOF

python -m rulekit.cli run --rules kural --events manifest.json --html rapor.html
```

Çıktı:

```
temiz yakalayan (TP>0 ve yanlış alarm yok): 1 (100.0%)
en az bir saldırı yakalayan : 1
  [high] TPR=1.00 FP=0  SSH Brute Force
```

### Olay yükleme biçimleri

```jsonc
// manifest (önerilen — hangi olay saldırı, hangisi zararsız)
{"events": [
  {"path": "olay1.json", "malicious": true,  "label": "T1110 brute force"},
  {"path": "olay2.json", "malicious": false, "label": "normal login"}
]}
```

veya doğrudan bir dizin (her olay "saldırı" sayılır — yalnızca yakalama
oranını görmek için).

Desteklenen olay formatları: **EVTX** (Windows) ve **JSON**
(Windows Event JSON, `{"Event": {...}}` veya düz sözlük).

## Desteklenen Sigma yetenekleri

- İç içe AND/OR blokları, `1 of`, `all of`, `not`, parantezler
- Modifier'lar: `contains`, `startswith`, `endswith`, `re` (varsayılan
  büyük/küçük harf duyarsız), `base64`, `windash`, `all`
- `SigmaExpansion` (windash'ın ürettiği çoklu değerler)
- Sayı, bool, null karşılaştırmaları, wildcard (`*`/`?`)

**Desteklenmeyen** modifier'lar sessizce yok sayılmaz — `unsupported_modifiers`
alanında raporlanır, böylece "yanlış yeşil" görünmez.

## Bulgular (`hunt`)

3.164 SigmaHQ kuralında 617 yapısal bulgu:

| Tür | Ne demek |
|---|---|
| `all_of_or` | `all of` koşuluyla birlikte OR'lu blok — mantık karışıklığı adayı |
| `unused_block` | koşulda hiç referans verilmeyen blok |
| `keyword_only` | tamamen alansız seçim — gürültü riski yüksek |

## Testler

```bash
python -m pytest tests/ -q     # 18 test
```

## Lisans

MIT
