# RuleKit

**Run your Sigma rules against real events and get numbers — instead of just linting them.**

[![CI](https://github.com/grbqq/rulekit/actions/workflows/ci.yml/badge.svg)](https://github.com/grbqq/rulekit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%20%7C%203.11%20%7C%203.12-blue.svg)](pyproject.toml)

Türkçe: [README.tr.md](README.tr.md)

```
Sigma rule (YAML) ──► pySigma (parse) ──► RuleKit matcher ──► TPR / FPR / F1
                                                                  ▲
                              real log events (JSON / EVTX) ──────┘
```

## Why?

Detection engineering has a blind spot. Teams write a Sigma rule, run
`sigma-cli` to lint it, convert it for the SIEM and ship it. Nobody answers the
one question that matters: **does this rule actually fire on the attack, and
does it stay quiet on normal traffic?**

Existing tools stop short of that:

| Tool | What it does | What it does not do |
|---|---|---|
| `sigma-cli` | lints / converts rules | **never runs them against events** |
| `sigmalint-cli` | style and structure checks | no effectiveness measurement |
| Atomic Red Team | generates attacks | does not evaluate rules |
| Wazuh / Elastic | runs rules inside the SIEM | **no isolated, reproducible measurement** |

RuleKit turns "I think this rule works" into a number you can put in CI.

### Before / after

| Without RuleKit | With RuleKit |
|---|---|
| "It passes lint, ship it." | `[high] TPR=0.12 FP=0  Suspicious Activity in Shell Commands` |
| False alarms discovered in production | False alarms found on a laptop, before the SIEM |
| "Our rules are fine." | 434 / 441 rules reproduce their own regression sample (98.4%) |

## Quick start

```bash
pip install .
rulekit doctor
rulekit run --rules ./rules --events ./events --html report.html
```

`python -m rulekit.cli ...` keeps working exactly the same.

## What it measured (real runs, not estimates)

### 1. SigmaHQ regression corpus — matcher accuracy

SigmaHQ ships one EVTX sample per rule (`regression_data`). RuleKit runs each
rule against its own sample:

| Metric | Value |
|---|---|
| Regression cases in SigmaHQ | **474** |
| Rules found under `rules/` | **445** |
| Evaluated | **441** |
| Reproduced the sample exactly (TP>0, FN=0) | **434 → 98.4%** |
| Caught at least one event | 438 |
| Missed every event | 3 |
| Partial (some events missed) | 4 |
| Mean TPR (over rules that caught something) | **0.9949** |

Reproduce it yourself:

```bash
git clone --depth 1 https://github.com/SigmaHQ/sigma /tmp/sigma
python bench_sigmahq.py /tmp/sigma
```

**Why 474 → 441?** The funnel is a scope decision, not a silent filter:

| Step | Count | Reason |
|---|---|---|
| Regression samples | 474 | one `.evtx` per rule |
| matched to a rule in `rules/` | 445 | 29 samples target rules that live in `rules-emerging-threats/` or `rules-threat-hunting/`, outside this benchmark's scope |
| evaluated | 441 | 4 rules are `network_connection` category and cannot apply to process events (`out_of_scope`) |

**What this number is — and is not.** It measures **matcher accuracy**: given
the exact event a rule was written for, does RuleKit's evaluator reach the same
verdict as the rule author intended? It says **nothing about rule quality**.
A rule can reproduce its sample perfectly and still be useless in production —
see the next section.

**What it does not measure: FPR.** The SigmaHQ regression corpus contains only
"Positive Detection Test" samples — there is no negative data. False-positive
rate cannot be computed from it, and this README does not pretend otherwise.

### 2. Real-command lab — where false positives show up

Synthetic samples never contain normal traffic, so RuleKit has a second
workload: `rulekit lab` runs real, harmless commands on the host and records the
real process events. Rules are then scored with genuine benign events in the mix.

Default lab (8 attack behaviours + **4 benign** events, 225 in-scope rules):

| Metric | Value |
|---|---|
| Rules that caught at least one attack | **7** |
| Clean catchers (TP>0, no false alarm) | **6** |
| Rules with a false alarm | **1** |
| In scope but matched nothing | 218 |
| Mean TPR / F1 | 0.125 / 0.219 |
| Out of scope for these events | 2 939 |

Extended lab — same attacks, **20 benign** events (`--extra-normal`):

| Metric | Default (4 benign) | Extended (20 benign) |
|---|---|---|
| Clean catchers | 6 | **3** |
| Rules with a false alarm | **1** | **6** |

**That gap is the point.** Four benign events are statistically meaningless for
FPR: they hid five of six noisy rules. As soon as the benign sample grew, more
false alarms surfaced. Any "FPR 0%" measured on a handful of normal events
should be read as "not measured yet".

Run the extended lab yourself:

```bash
rulekit lab --out lab/extended --extra-normal
rulekit lab --out lab/extended --extra-normal --rules ./rules --run --html lab.html
```

### The false positive this lab actually found

`Local System Accounts Discovery - MacOs` flags `ls /Users` as **T1033 (account
discovery)**. The triggering block:

```yaml
selection_home_dir_listing:
    Image|endswith: '*/ls'
    CommandLine|endswith: ['*/Users', "*/Users'", '*/Users"']
```

Listing a directory — the most ordinary thing on a laptop — is counted as
account discovery. The synthetic corpus never showed this; the real lab did.

### Engine gaps found and fixed while building the lab

1. **Scope gate** — a `product: windows` rule was firing on macOS events;
   `not 1 of filter_*` style rules alarm on every event when the field is
   missing. Added platform + category scope checking (35 268 of 37 956 rule×event
   pairs skipped as out of scope for this event set).
2. **Keyword selections** — field-less selections (`Mimikatz Use`) must be
   substring-searched across the whole event; it previously required an exact
   match.
3. **`|all` modifier** and Sigma's case-insensitivity for regex.

## Usage

```bash
# environment check
rulekit doctor

# run rules against your events
rulekit run --rules ./rules --events ./events --html report.html --json report.json

# CI gate: exit code 1 if mean TPR drops below 0.9
rulekit run --rules ./rules --events ./events --min-tpr 0.9

# structural findings in a rule pool (before it reaches the SIEM)
rulekit hunt --rules ./rules

# real-event lab: run real commands and collect the events
rulekit lab --out lab/real
rulekit lab --out lab/real --extra-normal --rules ./rules --run --html lab.html
```

### 3-minute example

```bash
mkdir -p rules events

cat > rules/ssh_brute.yml <<'EOF'
title: SSH Brute Force
logsource: {category: process_creation, product: linux}
detection:
  selection:
    Image|endswith: '/sshd'
    CommandLine|contains: 'Failed password'
  condition: selection
level: high
EOF

cat > events/attack.json <<'EOF'
{"Image": "/usr/sbin/sshd", "CommandLine": "sshd[1]: Failed password for root", "_platform": "linux"}
EOF

cat > events/normal.json <<'EOF'
{"Image": "/usr/sbin/sshd", "CommandLine": "sshd[2]: Accepted publickey for naim", "_platform": "linux"}
EOF

cat > manifest.json <<'EOF'
{"events": [
  {"path": "events/attack.json", "malicious": true,  "label": "brute"},
  {"path": "events/normal.json", "malicious": false, "label": "normal login"}
]}
EOF

rulekit run --rules rules --events manifest.json --html report.html
```

Output:

```
temiz yakalayan (TP>0 ve yanlış alarm yok): 1 (100.0%)
en az bir saldırı yakalayan : 1
  [high] TPR=1.00 FP=0  SSH Brute Force
```

### Event input formats

```jsonc
// manifest (recommended — tells RuleKit which events are attacks)
{"events": [
  {"path": "event1.json", "malicious": true,  "label": "T1110 brute force"},
  {"path": "event2.json", "malicious": false, "label": "normal login"}
]}
```

Or point at a directory — every event is treated as an attack (useful only for
coverage). Supported: **EVTX** (Windows) and **JSON** (Windows Event JSON,
`{"Event": {...}}`, or a flat dictionary).

## Supported Sigma features

- Nested AND/OR blocks, `1 of`, `all of`, `not`, parentheses
- Modifiers: `contains`, `startswith`, `endswith`, `re` (case-insensitive by
  default), `base64`, `windash`, `all`
- `SigmaExpansion` (the multi-value form `windash` produces)
- Numeric, boolean and null comparisons; wildcards (`*`/`?`)

Unsupported modifiers are **never silently ignored** — they are reported in the
`unsupported_modifiers` field so a rule cannot look green for the wrong reason.

## Findings (`hunt`)

Structural findings across a 3 164-rule SigmaHQ pool:

| Kind | Meaning |
|---|---|
| `all_of_or` | OR block combined with an `all of` condition — logic confusion candidate |
| `unused_block` | detection block never referenced in the condition |
| `keyword_only` | entirely field-less selection — high noise risk |

## Limitations

RuleKit is honest about what it cannot do:

- **FPR from the SigmaHQ corpus is impossible** — the corpus has no negative
  samples. Only the lab gives benign events, and the lab is small (4 by default,
  20 with `--extra-normal`). Both are far below a production baseline.
- **The lab is one host, one OS.** All benign events come from a single macOS
  arm64 machine; Windows and Linux normal traffic are not represented.
- Rule evaluation is **not a SIEM**. No correlations, no aggregation windows, no
  state. It answers "does this rule match this event", deliberately.
- Not every Sigma modifier is implemented; unsupported ones are reported, but a
  rule relying on them will be scored conservatively.
- `regression_data` measures matcher correctness only. A 98.4% score does not
  mean "98.4% of our rules are good".
- EVTX parsing relies on `python-evtx`; unusual or corrupted EVTX files may be
  skipped.

## Tests

```bash
python -m pytest tests/ -q     # 20 tests
```

## Reproducing the numbers

```bash
python bench_sigmahq.py /path/to/sigma            # SigmaHQ bench (474 cases)
rulekit lab --out lab/real --rules ./rules --run  # default lab (12 events)
rulekit lab --out lab/x --extra-normal --rules ./rules --run  # extended (28 events)
```

Artifacts land in `reports/sigmahq-bench.{json,html}` and the lab output
directory. Every number in this README comes from these commands.

## License

MIT
