# RuleKit

**Sigma kurallarını gerçek olaylara karşı ÇALIŞTIRIP sayı üretir — sadece lint etmez.**

[![CI](https://github.com/grbqq/rulekit/actions/workflows/ci.yml/badge.svg)](https://github.com/grbqq/rulekit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%20%7C%203.11%20%7C%203.12-blue.svg)](pyproject.toml)

English: [README.md](README.md)

```
Sigma kuralı (YAML) ──► pySigma (parse) ──► RuleKit eşleştirici ──► TPR / FPR / F1
                                                                      ▲
                                     gerçek log olayları (JSON / EVTX) ┘
```

## Neden?

Mavi takım kuralı yazar, `sigma-cli` ile lint eder, SIEM'e atar. Ama kimse şu
soruyu sormaz: **bu kural saldırıyı gerçekten yakalıyor mu, normal trafikte
susuyor mu?**

Mevcut araçlar bu noktada durur:

| Araç | Ne yapar | Ne yapmaz |
|---|---|---|
| `sigma-cli` | kuralı lint eder / SIEM'e çevirir | **olaylara karşı çalıştırmaz** |
| `sigmalint-cli` | stil/yapı kontrolü | etkinlik ölçmez |
| Atomic Red Team | saldırı üretir | kuralı değerlendirmez |
| Wazuh / Elastic | kuralı SIEM içinde çalıştırır | **izole, tekrar üretilebilir ölçüm yok** |

RuleKit, "bence bu kural çalışıyor"u CI'ya girebilir bir sayıya çevirir.

### Önce / sonra

| RuleKit olmadan | RuleKit ile |
|---|---|
| "Lint'ten geçti, gönder." | `[high] TPR=0.12 FP=0  Suspicious Activity in Shell Commands` |
| Yanlış alarmlar üretimde ortaya çıkar | Yanlış alarmlar SIEM'e gitmeden, dizüstünde bulunur |
| "Kurallarımız iyi." | 441 kuralın 434'ü kendi regresyon örneğini birebir üretiyor (%98,4) |

## Hızlı başlangıç

```bash
pip install .
rulekit doctor
rulekit run --rules ./kurallar --events ./olaylar --html rapor.html
```

`python -m rulekit.cli ...` kullanımı aynen çalışmaya devam eder.

## Ne ölçüldü (gerçek çalıştırma, tahmin değil)

### 1. SigmaHQ regresyon verisi — eşleştirici doğruluğu

SigmaHQ her kural için bir EVTX örneği yayınlar (`regression_data`). RuleKit her
kuralı kendi örneğine karşı çalıştırır:

| Metrik | Değer |
|---|---|
| SigmaHQ'daki regresyon vakası | **474** |
| `rules/` altında bulunan kural | **445** |
| Değerlendirilen | **441** |
| Örneği birebir üreten (TP>0, FN=0) | **434 → %98,4** |
| En az bir olayı yakalayan | 438 |
| Hiçbirini yakalayamayan | 3 |
| Kısmi (bazı olayları kaçıran) | 4 |
| Ortalama TPR (yakalayanlar üzerinden) | **0.9949** |

Kendin üret:

```bash
git clone --depth 1 https://github.com/SigmaHQ/sigma /tmp/sigma
python bench_sigmahq.py /tmp/sigma
```

**474 → 441 nasıl oluyor?** Bu bir kapsam kararı, sessiz bir filtre değil:

| Adım | Sayı | Neden |
|---|---|---|
| Regresyon örneği | 474 | her kural için bir `.evtx` |
| `rules/` altında kuralı bulunan | 445 | 29 örnek, `rules-emerging-threats/` veya `rules-threat-hunting/` altındaki kuralları hedefliyor — bu bench'in kapsamı dışında |
| Değerlendirilen | 441 | 4 kural `network_connection` kategorisinde; process olayına uygulanamaz (`out_of_scope`) |

**Bu sayı neyi ölçer, neyi ölçmez.** Ölçtüğü şey **eşleştirici doğruluğu**:
kuralın yazıldığı olay verildiğinde RuleKit'in yazarın amaçladığı sonuca varıp
varmadığı. **Kural kalitesi hakkında hiçbir şey söylemez.** Bir kural kendi
örneğini kusursuz üretip üretimde yine de işe yaramaz olabilir — sonraki bölüme
bakın.

**Ölçmediği şey: FPR.** SigmaHQ regresyon korpusunda yalnızca "Positive
Detection Test" örnekleri var; negatif veri yok. Yanlış pozitif oranı bu veriyle
hesaplanamaz ve bu README öyle olduğunu iddia etmiyor.

### 2. Gerçek komut lab'ı — yanlış alarmların ortaya çıktığı yer

Sentetik örneklerde normal trafik hiç yok. Bu yüzden RuleKit'in ikinci işi var:
`rulekit lab` bu makinede gerçek, zararsız komutları çalıştırıp gerçek process
olaylarını kaydeder. Kurallar sonra gerçek zararsız olaylarla birlikte ölçülür.

Varsayılan lab (8 saldırı davranışı + **4 zararsız** olay, 225 kapsam içi kural):

| Metrik | Değer |
|---|---|
| En az bir saldırı yakalayan kural | **7** |
| Temiz yakalayan (TP>0, yanlış alarm yok) | **6** |
| Yanlış alarm veren kural | **1** |
| Kapsam içi ama hiç eşleşmeyen | 218 |
| Ortalama TPR / F1 | 0.125 / 0.219 |
| Bu olaylarla ilgisiz (kapsam dışı) | 2 939 |

Genişletilmiş lab — aynı saldırılar, **20 zararsız** olay (`--extra-normal`):

| Metrik | Varsayılan (4 zararsız) | Genişletilmiş (20 zararsız) |
|---|---|---|
| Temiz yakalayan | 6 | **3** |
| Yanlış alarm veren kural | **1** | **6** |

**Asıl mesele bu fark.** Dört zararsız olay FPR için istatistiksel olarak
anlamsız: altı gürültülü kuralın beşini gizledi. Zararsız örneklem büyüyünce
yanlış alarmlar ortaya çıktı. Bir avuç normal olayla ölçülen "FPR %0" sonucu
"henüz ölçülmedi" diye okunmalıdır.

Genişletilmiş lab'ı kendin çalıştır:

```bash
rulekit lab --out lab/genis --extra-normal
rulekit lab --out lab/genis --extra-normal --rules ./kurallar --run --html lab.html
```

### Lab'ın bulduğu gerçek yanlış pozitif

`Local System Accounts Discovery - MacOs` kuralı, `ls /Users` komutunu
**T1033 (kimlik keşfi)** olarak işaretliyor. Tetikleyen blok:

```yaml
selection_home_dir_listing:
    Image|endswith: '*/ls'
    CommandLine|endswith: ['*/Users', "*/Users'", '*/Users"']
```

Yani bir dizini listelemek — dizüstünde en sıradan işlem — hesap keşfi sayılıyor.
Sentetik korpus bunu göstermiyordu; gerçek lab gösterdi.

### Lab yapılırken bulunan ve düzeltilen motor eksikleri

1. **Kapsam kapısı** — `product: windows` kuralı macOS olayında çalışıyordu;
   `not 1 of filter_*` tipi kurallar alan yokluğunda her olayda alarm veriyordu.
   Eklendi: platform + kategori kapsam kontrolü (37.956 kural×olay çiftinin 35.268'i bu olay kümesi için kapsam dışı sayıldı).
2. **Keyword seçimleri** — alansız seçimler (`Mimikatz Use` gibi) tüm olay
   metninde alt-dizgi olarak aranmalı; önceki hâli sadece tam eşleşme yapıyordu.
3. **`|all` modifier'ı** ve Sigma regex'lerinin büyük/küçük harf duyarsızlığı.

## Kullanım

```bash
# ortam kontrolü
rulekit doctor

# kuralları kendi olaylarınıza karşı çalıştır
rulekit run --rules ./kurallar --events ./olaylar --html rapor.html --json rapor.json

# CI kapısı: ortalama TPR 0.9'un altına düşerse çıkış kodu 1
rulekit run --rules ./kurallar --events ./olaylar --min-tpr 0.9

# kural havuzunda yapısal bulgu avı (SIEM'e girmeden)
rulekit hunt --rules ./kurallar

# gerçek olay lab'ı: bu makinede gerçek komutları çalıştırıp olay topla
rulekit lab --out lab/real
rulekit lab --out lab/real --extra-normal --rules ./kurallar --run --html lab.html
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

rulekit run --rules kural --events manifest.json --html rapor.html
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

Veya doğrudan bir dizin (her olay "saldırı" sayılır — yalnızca yakalama oranını
görmek için). Desteklenen: **EVTX** (Windows) ve **JSON** (Windows Event JSON,
`{"Event": {...}}` veya düz sözlük).

## Desteklenen Sigma yetenekleri

- İç içe AND/OR blokları, `1 of`, `all of`, `not`, parantezler
- Modifier'lar: `contains`, `startswith`, `endswith`, `re` (varsayılan
  büyük/küçük harf duyarsız), `base64`, `windash`, `all`
- `SigmaExpansion` (windash'ın ürettiği çoklu değerler)
- Sayı, bool, null karşılaştırmaları, wildcard (`*`/`?`)

**Desteklenmeyen** modifier'lar sessizce yok sayılmaz — `unsupported_modifiers`
alanında raporlanır, böylece "yanlış yeşil" görünmez.

## Bulgular (`hunt`)

3.164 SigmaHQ kuralında yapısal bulgular:

| Tür | Ne demek |
|---|---|
| `all_of_or` | `all of` koşuluyla birlikte OR'lu blok — mantık karışıklığı adayı |
| `unused_block` | koşulda hiç referans verilmeyen blok |
| `keyword_only` | tamamen alansız seçim — gürültü riski yüksek |

## Sınırlar

RuleKit yapamadığı şeylerde dürüst:

- **SigmaHQ korpusundan FPR çıkarılamaz** — korpusta negatif örnek yok. Zararsız
  olayı yalnızca lab verir, lab da küçük (varsayılan 4, `--extra-normal` ile 20).
  İkisi de üretim baseline'ının çok altında.
- **Lab tek makine, tek işletim sistemi.** Tüm zararsız olaylar tek bir macOS
  arm64 makinesinden; Windows ve Linux normal trafiği temsil edilmiyor.
- Kural değerlendirme bir **SIEM değildir**. Korelasyon, toplama penceresi, durum
  yok. Bilinçli olarak "bu kural bu olayla eşleşiyor mu" sorusunu cevaplar.
- Her Sigma modifier'ı uygulanmadı; desteklenmeyenler raporlanır ama onlara
  dayanan kural muhafazakâr puanlanır.
- `regression_data` yalnızca eşleştirici doğruluğunu ölçer. %98,4 skoru
  "kurallarımızın %98,4'ü iyi" demek değildir.
- EVTX ayrıştırma `python-evtx`'e dayanır; bozuk/anormal EVTX atlanabilir.

## Testler

```bash
python -m pytest tests/ -q     # 20 test
```

## Sayıları yeniden üretmek

```bash
python bench_sigmahq.py /yol/sigma                # SigmaHQ bench (474 vaka)
rulekit lab --out lab/real --rules ./kurallar --run  # varsayılan lab (12 olay)
rulekit lab --out lab/x --extra-normal --rules ./kurallar --run  # geniş (28 olay)
```

Çıktılar `reports/sigmahq-bench.{json,html}` ve lab dizinine yazılır. Bu
README'deki her sayı bu komutlardan geliyor.

## Lisans

MIT
