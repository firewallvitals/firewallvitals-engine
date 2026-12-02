# FirewallVitals Engine (`pan_health`)

[![CI](https://github.com/firewallvitals/firewallvitals-engine/actions/workflows/ci.yml/badge.svg)](https://github.com/firewallvitals/firewallvitals-engine/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0_(stdlib_only)-2ea44f.svg)](pyproject.toml)
[![Checks](https://img.shields.io/badge/PAN--OS_Checks-143-orange.svg)](https://firewallvitals.com/checks)

**Zero-dependency, offline & read-only analysis engine for Palo Alto Networks PAN-OS firewalls (PAN-OS 11, 12, and legacy 10.x).**

This is the open-source Python analysis engine powering [firewallvitals.com](https://firewallvitals.com) — **143 deterministic health, licence, security policy, VPN, traffic, and best-practice checks** written using only the Python standard library.

> **Prefer a visual browser UI with Action & Full PDF reports?**
> Use the free, zero-login WebAssembly app at **[firewallvitals.com](https://firewallvitals.com/)** — everything runs locally in your browser with zero file uploads.

---

## Why this exists

Firewall tech support files (TSFs), stats dumps, and running configurations contain sensitive production secrets. Security engineers should be able to audit a Palo Alto firewall **completely offline, on an air-gapped jump box, with code they can inspect themselves** — without uploading files to a cloud platform or installing heavy agent stacks.

### Key properties
- **Zero external dependencies:** 100% Python standard library (`Python 3.10+`). Nothing to `pip install` on restricted or air-gapped networks.
- **Strictly offline / read-only:** Reads `.tgz` archives directly in memory (never extracts to disk) with size/member caps and credential masking. Optional live API mode enforces a strict read-only guard (`<show>` / export / log queries only — `set`, `edit`, `delete`, `commit`, `request`, `debug`, and `clear` are refused before anything is sent).
- **Evidence-first:** Separates *recorded licences*, *configured features*, and *observed operational state*. Never guesses when an input cannot prove a control (`NOT TESTED` instead of false failures).
- **187 synthetic regression fixtures:** Every check has deterministic test coverage in [`tests/fixture_test.py`](tests/fixture_test.py).

---

## Quickstart (10 seconds)

Clone the repo and run it immediately on Palo Alto Networks' public IronSkillet template included in `examples/`:

```bash
git clone https://github.com/firewallvitals/firewallvitals-engine.git
cd firewallvitals-engine

# Try it right now on the public IronSkillet template
python3 -m pan_health --config-xml examples/ironskillet-panos-10.2.xml
```

### Sample output (IronSkillet PAN-OS 10.2 template)

```markdown
# PAN-OS health check - panos-01
source saved configuration · package 1.10.16 · 0 read-only calls

| | Check | Result |
|---|---|---|
| ⚠️ | PAN-OS version support | PAN-OS 10.2.0 — standard support ended 2025-08-27; extended support until 2027-03-31 |
| ℹ️ | Assessed-control score | 89 % of scored controls · 12 assessed, 14 unverified · 11 pass, 0 partial, 1 fail |
| 🚨 | Admin authentication & password hash | high · not met · 1 local-only admin (adminuser); old MD5 password hash |
| ❔ | Admin services on internet interfaces | critical · not tested · internet-facing zone roles not supplied (never guesses) |
| ✅ | Threat, AV & WildFire update schedules | high · met · threats: every-30-mins; anti-virus: hourly; wildfire: real-time |
| ✅ | Local password complexity | medium · met · complexity: yes; minimum length: 12 |
| ✅ | SNMP version configuration | medium · met · SNMP v3 |
| ⚠️ | SSL forward-proxy decryption rules | critical · to review · 0 enabled SSL forward-proxy decryption rule(s) configured |

## What to fix
- 🚨 Administrator authentication inventory & password-hash type — review assigned
  authentication paths and MFA; reset old MD5 password hashes.
```

Or install locally as a CLI (`pan-health` / `firewallvitals-engine`):

```bash
uv tool install .
# or: pip install .
```

### Usage examples

```bash
# 1. Offline Tech Support File (TSF) -> Markdown + JSON report
python3 -m pan_health --tsf techsupport.tgz --md report.md --json report.json

# 2. Offline Configuration XML export
python3 -m pan_health --config-xml running-config.xml --md report.md --json report.json

# 3. Offline Stats Dump archive (recorded traffic, apps, threats, URLs)
python3 -m pan_health --stats-dump stats-dump.tgz --md stats.md --json stats.json

# 4. Run only specific areas
python3 -m pan_health --tsf techsupport.tgz --only licences,best-practice --md bp.md

# 5. Optional live read-only API mode (use a Superuser Read-Only API key, chmod 600)
python3 -m pan_health --host 192.0.2.1 --key-file ~/.panos_ro_key --md report.md
```

**Exit codes:** `0` = all OK/INFO, `1` = warnings or owner reviews, `2` = failed checks found, `3` = could not run.

---

## What it checks (143 checks)

Browse the full auto-generated checks catalogue at **[firewallvitals.com/checks](https://firewallvitals.com/checks)**:

- **System & hardware:** PAN-OS version & vendor EoL tracking, device certificate expiry, master key, management-plane processes, disk space, NTP, DNS, HA, and reboot history.
- **Cloud services & regions:** Content Cloud, Advanced DNS Security, WildFire public cloud, PAN-DB URL cloud, inline MLAV, and data-region visibility.
- **Licences & feature utilisation:** Compares paid subscriptions against actual configured policy and operating components (spots paid ATP, AURL, WildFire, ADNS, GP, or SD-WAN licences sitting unused).
- **Security policy & App-ID:** `service any` vs `application-default`, custom service ports outside application defaults, `application any`, missing security profile groups, logging, published NAT exposure, and RFC 1918 egress checks.
- **Security profiles, Decryption, VPN & Management:** Antivirus, Anti-Spyware / DNS sinkholing, Vulnerability Protection, URL Filtering, WildFire, SSL decryption readiness, weak IKE/IPsec crypto (3DES/SHA-1/DH2), GlobalProtect MFA/HIP/split-tunnel, and admin access hardening.
- **Dataplane counters & recorded activity:** Unmatched VLAN tags (`flow_rcv_dot1q_tag_err`), TCP non-SYN drops, out-of-order drops, management scan pressure, and stats-dump traffic/threat correlation.

---

## Running the test suite

```bash
python3 tests/fixture_test.py
```

All 187 synthetic regression cases run in under 2 seconds with zero external dependencies.

---

## Contributing

Contributions from Palo Alto Networks engineers are very welcome — especially new PAN-OS 11/12 checks, XML schema edge cases, false-positive fixes, and updated vendor documentation links.

See **[CONTRIBUTING.md](CONTRIBUTING.md)** before opening an issue or pull request.
**Important:** Never paste real customer configs, TSFs, hostnames, serial numbers, or live public IPs in issues or PRs — see **[SECURITY.md](SECURITY.md)**.

---

## Independent Consulting & Migrations

FirewallVitals is built and maintained by **[Louwrens Fourie](https://www.linkedin.com/in/louwrens-fourie-6599a971/)** (25+ years hands-on across enterprise firewalls, Palo Alto Networks, Strata Cloud Manager, and zero-trust segmentation), operated through **[Wolken Ware](https://wolkenware.com)**.

Need an independent principal engineer for a **fixed-fee firewall audit**, **staged hardening & remediation**, **greenfield Palo Alto build / Check Point / FortiGate / ASA migration**, or **MSP principal backup** (zero reseller margins, zero vendor bias)?

- Scope & details: **[firewallvitals.com/services](https://firewallvitals.com/services)**
- Contact: **info@firewallvitals.com**

---

## License & Trademarks

Licensed under the **Apache License 2.0** — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

*Palo Alto Networks, PAN-OS, Panorama, GlobalProtect and Strata are registered trademarks of Palo Alto Networks, Inc. This is an independent open-source project and is not affiliated with or endorsed by Palo Alto Networks, Inc.*
