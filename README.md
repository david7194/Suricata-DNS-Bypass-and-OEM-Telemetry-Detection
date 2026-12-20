# Suricata DNS Bypass and OEM Telemetry Detection

[![Rules](https://github.com/david7194/Suricata-DNS-Bypass-and-OEM-Telemetry-Detection/actions/workflows/rules.yml/badge.svg)](https://github.com/david7194/Suricata-DNS-Bypass-and-OEM-Telemetry-Detection/actions/workflows/rules.yml)

**TL;DR:** Alert-only Suricata rules that catch clients bypassing the configured resolver through plain DNS, DoH, DoT, DoQ, or cleartext DoH, plus OEM/Apple telemetry. One configured resolver is allowlisted; everything else is flagged. The offline replay suite covers 30 cases.

The goal of these rules is to detect when a client is not using the DNS server assigned by the administrator. The rules are alert-only by default; they can be changed to block in the **Policy** tab of **Intrusion Detection** in OPNsense.

The ruleset covers plain DNS, DNS over HTTPS (DoH), DNS over TLS (DoT), DNS over QUIC (DoQ), cleartext DoH, and OEM/Apple telemetry. Cleartext DoH means DoH requested over unencrypted HTTP on port 80, which exposes the host and path.

An IP allowlist approves the configured resolver across the ports it offers. DoH is allowed by resolver IP, not by SNI. The default allowlist is provisioned for AdGuard DNS and must be updated to reflect the user/admin-defined DNS server's IP address.

Everything else that looks like DNS bypass or vendor telemetry raises an alert. The telemetry block exists because a client with a hardcoded resolver IP or hostname can try to bypass the DNS server entirely, and its TLS SNI still raises a policy-relevant alert when it matches a known OEM/Apple telemetry hostname.

## How it works

```mermaid
flowchart LR
  C[Client] --> A{Approved resolver?}
  A -- IP --> P[pass: bypass remaining rules]
  A -- no --> T{Transport}
  T -->|Plain DNS 53| D1[1000110]
  T -->|DoH 443| D2[1000201 / 1000204]
  T -->|Cleartext DoH 80| D3[1000211-1000213]
  T -->|DoT or DoQ 853, 784| D4[1000301-1000303]
  T -->|Telemetry SNI 443| D5[1000401, 1000403-1000406]
  T -->|DoH over HTTP/3 UDP 443| D6[not detected]
```

## Requirements

- Suricata 7.x (validated with 7.0.17).
- OPNsense 26.7.x for the UI install path (manual check on 26.7.9_3).
- TLS parsing on port 443 (the OPNsense default) for the DoH and telemetry SNI rules.
- Podman (preferred) or Docker plus `tests/requirements.txt` only for the optional replay suite.

## Contents

- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Coverage](#coverage)
- [Rules directory](#rules-directory)
- [Installation](#installation)
- [Allowlist configuration](#allowlist-configuration)
- [Detection entries](#detection-entries)
- [Validation](#validation)
- [Limitations](#limitations)
- [License and credits](#license-and-credits)

## Coverage

| Transport | Port | Pass (allowlist) | Alert SIDs |
|---|---|---|---|
| Plain DNS | 53 UDP/TCP | `1000101` (TCP), `1000102` (UDP) | `1000110` |
| DoH | 443 TCP | `1000101` by IP | `1000201`, `1000204` |
| Cleartext DoH | 80 TCP | none | `1000211`, `1000212`, `1000213` |
| DoT | 853 TCP | `1000101` by IP | `1000301` |
| DoQ | 853 UDP | `1000102` by IP | `1000302` |
| Legacy DoQ | 784 UDP | `1000102` by IP | `1000303` |
| Telemetry | 443 TCP | none | `1000401`, `1000403`, `1000404`, `1000405`, `1000406` |

The IP allowlist uses one rule per protocol rather than one rule per row: `1000101` is a single `pass tcp` rule covering ports 53, 443, and 853, and `1000102` is a single `pass udp` rule covering 53, 443, 853, and 784. That is why the same SIDs appear in several rows. The **Pass** column lists rules that stop inspection; the **Alert SIDs** column lists detection rules.

Detection is fixed-port. DoH/3 on UDP/443, telemetry over HTTP/3 or non-443 ports, and non-standard ports such as 8443 and 8853 are not covered; see Limitations. The replay suite verifies UDP/53, TCP/53, UDP/443, TCP/443, TCP/853, UDP/853, UDP/784, and IPv6 UDP/53 for the allowlist.

Totals: **14 alert rules** and **2 pass rules**. The three telemetry lists cover **234 hostnames**: 96 Xiaomi, 46 Apple, and 92 Huawei/Honor.

## Rules directory

```
rules/
├── allowed-dns.rules
├── doh.rules
├── dot-doq.rules
├── telemetry-sni.rules
└── telemetry-hosts.rules
```

- `allowed-dns.rules` — resolver IP allowlist (`1000101`/`1000102`), plain-DNS bypass (`1000110`).
- `doh.rules` — DoH SNI (`1000201`), DoH by resolver IP (`1000204`), cleartext DoH (`1000211`–`1000213`).
- `dot-doq.rules` — DoT (`1000301`), DoQ 853 (`1000302`), legacy DoQ 784 (`1000303`).
- `telemetry-sni.rules` — TCL/Alcatel (`1000403`), Lenovo (`1000404`).
- `telemetry-hosts.rules` — Xiaomi (`1000401`, 96 hosts), Apple (`1000405`, 46 hosts), Huawei/Honor (`1000406`, 92 hosts).

### Hostname provenance

The 234 hostnames in telemetry-hosts.rules were manually compiled from public forum/community reports and other public sources; no third-party feed is bundled, and sources are not individually attributed. The list is intentionally conservative and incomplete, favoring specific hostnames over broad vendor suffixes; it is not vendor-verified. A match is a triage indicator, not proof of telemetry; validate locally before blocking.

## Installation

The five rule files are the primary installation path.

1. Copy the five `rules/*.rules` files to `/usr/local/etc/suricata/rules/`.
2. Remove stale or duplicate rule files from that directory. A stale copy that repeats an existing SID makes the reload fail, and the sensor silently keeps running the old ruleset.
3. Optional workstation full test run: run `python3 -m pip install -r tests/requirements.txt`, then `python3 tests/run_tests.py`. The runner requires Python 3, Scapy, and Podman (preferred) or Docker. It builds the PCAPs, checks for duplicate SIDs, merges the five files, pulls the `jasonish/suricata:7.0.17` container image if needed (with a mirror fallback), runs `suricata -T`, and replays all 30 cases. Do not run it against a sensor config that already loads the same SIDs. Network access is needed for pip and image pulls unless both are already cached.
4. Reload the sensor with `configctl ids reload`.
5. Confirm in **Services → Intrusion Detection → Rules** that the five files (or the optional merged file) are installed/selected, and in **Policy** that the intended IDS/IPS mode is active.
6. Check `/var/log/suricata/latest.log` for `rule reload complete` with no duplicate-SID or parse errors, then check **Services → Intrusion Detection → Alerts**.

On the sensor, do not point `-S` at a config that already loads the same SIDs; use `configctl ids reload` and `latest.log` instead.

Make the copied files readable by the Suricata process and match the ownership/mode of the existing files in that directory (on OPNsense typically `root:wheel`, `0644`).

The rules match on `$HOME_NET`, so `HOME_NET` must include the LAN, and the IPv6 LAN if IPv6 is in use. The DoH and telemetry SNI rules also require TLS parsing on port 443, which is the OPNsense default; if your build changes `tls.detection-ports`, keep 443 enabled.

A single merged file is optional. Generate it from the five files in this exact order:

```bash
cat rules/allowed-dns.rules rules/doh.rules rules/dot-doq.rules \
    rules/telemetry-sni.rules rules/telemetry-hosts.rules \
    > dns-bypass-and-telemetry.rules
```

Never keep both the five files and the merged file in the OPNsense rules directory; the duplicate SIDs prevent the reload.

### OPNsense custom ruleset metadata (optional)

Instead of copying the files manually, OPNsense can fetch them from this repository. As root, create `/usr/local/opnsense/scripts/suricata/metadata/rules/dns-bypass-telemetry.xml` with:

```xml
<?xml version="1.0"?>
<ruleset documentation_url="https://github.com/david7194/Suricata-DNS-Bypass-and-OEM-Telemetry-Detection">
  <location url="https://raw.githubusercontent.com/david7194/Suricata-DNS-Bypass-and-OEM-Telemetry-Detection/main/rules/" prefix="david7194-dns"/>
  <files>
    <file description="Allowed DNS resolvers">allowed-dns.rules</file>
    <file description="DNS over HTTPS">doh.rules</file>
    <file description="DNS over TLS and QUIC">dot-doq.rules</file>
    <file description="TCL and Lenovo telemetry">telemetry-sni.rules</file>
    <file description="Xiaomi, Apple, Huawei telemetry">telemetry-hosts.rules</file>
  </files>
</ruleset>
```

Then go to **Services → Intrusion Detection → Administration → Download**, select and enable this ruleset, and click **Download & Update Rules**. That button downloads the files and reloads Suricata, so no separate `configctl ids reload` is needed for this path. The `location` URL must end with `/` (filenames in `<files>` are concatenated to it). Use either this metadata source or the manual copy, not both. If you prefer one merged file, host it at a stable URL and list only that file in `<files>`.

## Allowlist configuration

The shipped allowlist is preconfigured for the AdGuard IPs (`94.140.14.14`, `94.140.15.15`, plus IPv6 addresses). Replace the allowlist to match the IP address(es) of your user/admin-defined DNS resolver, or the filtering rules will not be enforced.

DoH is allowed by resolver IP, not by SNI. The AdGuard hostnames remain known bypass names in the detection rules; an approved DoH name on an IP outside the allowlist will alert.

- Edit the IP list in both `1000101` (TCP) and `1000102` (UDP).
- `pass` stops all further inspection of the matching flow, not just these rules. An approved resolver IP can therefore suppress unrelated alerts for HTTPS to that IP; prefer a resolver IP dedicated to DNS/DoH.
- If the resolver changes, update both IP lists; the detection lists are independent of the allowlist.
- The IP allowlist covers TCP 53/443/853 and UDP 53/443/853/784 for the approved resolver.

Before/after, using documentation addresses:

```diff
# 1000101 (TCP) and 1000102 (UDP) share the same address list
- [94.140.14.14,94.140.15.15,2a10:50c0::ad1:ff,2a10:50c0::ad2:ff]
+ [203.0.113.53,2001:db8::53]
```

## Detection entries

**Robustness** is a qualitative score, not a measured value:

- `4` = a fixed port or address.
- `2` = a shared port plus a name or path.
- `1` = a name only.
- No current entry uses `3`; the scale is intentionally sparse.

The trailing letter names the field: **`H`** = host, address, or port field (destination IP, port, or TLS server name); **`P`** = HTTP request path. Higher scores are harder to evade because the port or address is fixed, while names and paths can be hidden by encryption, ECH, or a rename.

**Status `Validated`** means replay-tested: the rule parses and matched the generated PCAP cases. It does not certify hostname-list accuracy, real-world traffic coverage, false-positive rates, or production readiness; those require separate field validation.

| Entry | ID | Robustness | MITRE | Pass SIDs | Alert SIDs | Main false positives |
|---|---|---|---|---|---|---|
| Plain DNS bypass | `DE-2026-001` | 4H | T1071.004 | `1000101`, `1000102` | `1000110` | resolver not in allowlist; IPv6 outside `HOME_NET` |
| DoH | `DE-2026-002` | 2H | T1071.004, T1572 | `1000101` | `1000201`, `1000204` | ordinary HTTPS to a listed resolver IP that the allowlist does not pass; shared CDN/SNI; `1000201` + `1000204` overlap |
| Cleartext DoH | `DE-2026-003` | 2P | T1071.004, T1572 | none | `1000211`–`1000213` | root-level `/dns-query` (`1000212`); `1000213` also requires the `dns.google` host |
| DoT | `DE-2026-004` | 4H | T1071.004 | `1000101` | `1000301` | other services on TCP/853; 60 s per-source threshold |
| DoQ | `DE-2026-005` | 4H | T1071.004 | `1000102` | `1000302`, `1000303` | non-DNS traffic on UDP/853 or /784 |
| Telemetry | `DE-2026-006` | 1H | T1071.001 | none | `1000401`, `1000403`–`1000406` | legitimate diagnostics/OTA/app-store hosts; exact hostnames, not vendor-wide suffixes |

### `DE-2026-001` — Plain DNS bypass

**Metadata** — ID `DE-2026-001`; Version `1.0`; Status `Validated`; Date Created `2026-12-18`; Date Modified `2026-12-18`.

**Detection Overview** — A client sends a plain DNS query to a server other than the configured resolver. Robustness `4H`: the destination address and port are invariant and always visible.

**Analytic Details** — The data source is network traffic parsed by Suricata. `1000101` and `1000102` pass approved resolver flows on TCP and UDP; `1000110` alerts on DNS to a destination outside `HOME_NET`.

**Logic & Implementation** — `pass` rules run first, so an allowlisted resolver never alerts. The alert rule keys on the DNS parser and the destination address, not on payload content.

**Validation & Response** — Offline replay covered allowlisted plain DNS (pass flow) and plain DNS to a non-approved resolver (`1000110`); both matched expectations. Triage involves identifying the client and contacted resolver, then verifying them against the configured resolver and allowlist.

**SOAR** — Severity medium. Enrich with source IP and DNS destination. Containment requires manual approval. Notify through the OPNsense alert view.

**Framework Mappings** — MITRE ATT&CK T1071.004. D3FEND D3-NTA (Network Traffic Analysis). MITRE Engage: Understand → Detect.

### `DE-2026-002` — DNS over HTTPS

**Metadata** — ID `DE-2026-002`; Version `1.0`; Status `Validated`; Date Created `2026-12-18`; Date Modified `2026-12-18`.

**Detection Overview** — A client resolves names through an encrypted HTTPS resolver. Robustness `2H`: detection uses the always-visible destination address and the TLS server name, which is absent or shared on some flows.

**Analytic Details** — `1000101` passes the approved resolver IP on 443. `1000201` alerts on known resolver hostnames in the SNI, including approved names on a non-allowlisted IP, and `1000204` fires on any TLS flow to a known resolver IP, with or without SNI. Both can fire on one named-resolver flow; that overlap is intentional and is covered by the replay suite.

**Logic & Implementation** — The SNI and host lists are anchored and dot-escaped so lookalike subdomains do not match. The IP rule keys on the destination address alone and does not require an SNI, so it can overlap with `1000201`.

**Validation & Response** — Offline replay covered allowlisted DoH by IP (`1000101` pass), DoH by known SNI (`1000201`), approved DoH SNI on a non-allowlisted IP (`1000201`), DoH by resolver IP (`1000204`), and the intentional SNI + IP overlap; all matched. Triage involves identifying the client and verifying the resolver against the configured resolver and allowlist.

**SOAR** — Severity medium. Enrich with source IP and SNI or destination. Containment requires manual approval. Notify through the OPNsense alert view.

**Framework Mappings** — MITRE ATT&CK T1071.004, T1572. D3FEND D3-NTA. MITRE Engage: Understand → Detect.

### `DE-2026-003` — Cleartext DoH

**Metadata** — ID `DE-2026-003`; Version `1.0`; Status `Validated`; Date Created `2026-12-18`; Date Modified `2026-12-18`.

**Detection Overview** — A client sends a DoH request over plain HTTP on port 80, usually to a known resolver. Robustness `2P`: the host and URI are payload fields, visible only when HTTP is unencrypted.

**Analytic Details** — `1000211` matches a known resolver host, `1000212` matches the common `/dns-query` path, and `1000213` matches `/resolve` on `dns.google`. `1000211` and `1000213` intentionally overlap on that last combination.

**Logic & Implementation** — All three use the HTTP parser on port 80. Host matching is anchored; the URI rules are independent so a generic path still alerts on an unknown host.

**Validation & Response** — Offline replay covered known host plus `/resolve` (`1000211` and `1000213`) and `/dns-query` (`1000212`); both cases matched. Triage by identifying the client and application, then confirm whether cleartext DoH was intended.

**SOAR** — Severity medium. Enrich with source IP, host, and URI. Containment requires manual approval. Notify through the OPNsense alert view.

**Framework Mappings** — MITRE ATT&CK T1071.004, T1572. D3FEND D3-NTA. MITRE Engage: Understand → Detect.

### `DE-2026-004` — DNS over TLS

**Metadata** — ID `DE-2026-004`; Version `1.0`; Status `Validated`; Date Created `2026-12-18`; Date Modified `2026-12-18`.

**Detection Overview** — A client opens DoT to a non-approved resolver on TCP/853. Robustness `4H`: only the port and destination address are needed, so encryption does not hide the flow.

**Analytic Details** — `1000101` passes the approved resolver on TCP/853. `1000301` alerts on established TCP/853 to any other destination, limited to one alert per source every 60 seconds.

**Logic & Implementation** — The rule uses `alert tcp` rather than `alert tls` because the sensor parses TLS only on port 443. The per-source threshold keeps a persistent client from flooding the alert log.

**Validation & Response** — Offline replay covered allowlisted DoT (pass flow) and DoT to a non-approved resolver (`1000301`); both matched. Triage by identifying the client and confirming the 853 session is DNS rather than another TLS service.

**SOAR** — Severity medium. Enrich with source IP and destination. Containment requires manual approval. Notify through the OPNsense alert view.

**Framework Mappings** — MITRE ATT&CK T1071.004. D3FEND D3-NTA. MITRE Engage: Understand → Detect.

### `DE-2026-005` — DNS over QUIC

**Metadata** — ID `DE-2026-005`; Version `1.0`; Status `Validated`; Date Created `2026-12-18`; Date Modified `2026-12-18`.

**Detection Overview** — A client sends DoQ to a non-approved resolver on UDP/853, or the legacy UDP/784 port. Robustness `4H`: detection relies on the port and destination address, not on QUIC content.

**Analytic Details** — `1000102` passes the approved resolver on UDP/853 and /784. `1000302` alerts on UDP/853 to any other destination, and `1000303` does the same for UDP/784.

**Logic & Implementation** — QUIC payloads are not inspected; the rules key on transport and destination. The legacy rule carries a lower priority because port 784 is rarely used today.

**Validation & Response** — Offline replay covered allowlisted DoQ (pass flow), DoQ on 853 (`1000302`), and legacy DoQ on 784 (`1000303`); all matched. Triage by identifying the client and confirming the UDP flow is DNS rather than another QUIC service.

**SOAR** — Severity medium. Enrich with source IP and destination. Containment requires manual approval. Notify through the OPNsense alert view.

**Framework Mappings** — MITRE ATT&CK T1071.004. D3FEND D3-NTA. MITRE Engage: Understand → Detect.

### `DE-2026-006` — OEM and Apple telemetry

**Metadata** — ID `DE-2026-006`; Version `1.0`; Status `Validated`; Date Created `2026-12-18`; Date Modified `2026-12-18`.

**Detection Overview** — A device's TLS server name matches a known vendor telemetry hostname. This is a suspected, policy-relevant indicator, not proof that the application performed telemetry. Robustness `1H`: the name is visible unless ECH is used.

**Analytic Details** — `1000401` covers 96 Xiaomi/MIUI hosts, `1000405` covers 46 Apple metrics/analytics hosts, and `1000406` covers 92 Huawei/Honor hosts. `1000403` matches subdomains of `tclclouds.com` and `1000404` subdomains of `lenovomm.com`; the leading-dot match means the bare domains do not match.

**Logic & Implementation** — The Xiaomi/Apple/Huawei lists contain exact hostnames rather than broad vendor suffixes, so normal browsing and support sites are unaffected. Those hostnames live in `telemetry-hosts.rules` and are edited directly in that file.

**Validation & Response** — Offline replay covered Apple (`1000405`), Xiaomi (`1000401`), Huawei (`1000406`), TCL (`1000403`), and Lenovo (`1000404`); all matched. Triage by identifying the client and app, then confirm whether the telemetry is expected for that device.

**SOAR** — Severity low. Enrich with source IP and SNI. Containment requires manual approval. Notify through the OPNsense alert view.

**Framework Mappings** — MITRE ATT&CK T1071.001. D3FEND D3-NTA. MITRE Engage: Understand → Detect.

## Validation

Offline replay of allowlisted plain DNS, DoH, DoT, and DoQ on Suricata 7.0.17 produced pass flows. Plain DNS, DoH by SNI and by resolver IP, cleartext DoH, DoT, DoQ, legacy DoQ, and each telemetry vendor produced the expected SID. Benign TLS and HTTP produced no alerts.

The offline cases are in `tests/` (`expected.json` plus generated PCAPs); run `python3 -m pip install -r tests/requirements.txt`, then `python3 tests/run_tests.py` (Podman preferred, Docker fallback). The suite covers 30 cases, including the `1000201` + `1000204` overlap, TCP/53, UDP/443, UDP/784, IPv6, and four negative host/path cases. GitHub Actions runs the same suite via `.github/workflows/rules.yml`.

A trimmed `eve.json` alert from the plain-DNS bypass case:

```json
{"timestamp":"2023-11-14T22:13:20.000000+0000","event_type":"alert","src_ip":"10.0.0.5","dest_ip":"8.8.8.8","dest_port":53,"proto":"UDP","alert":{"signature_id":1000110,"signature":"DNS-BYPASS plain DNS to non-approved resolver","severity":2}}
```

| SID or result | Replay case(s) |
|---|---|
| `1000101` | allowlisted DoT, allowlisted DoH by IP, allowlisted TCP/53 |
| `1000102` | allowlisted UDP/53 DNS, allowlisted IPv6 DNS, allowlisted UDP/443, allowlisted DoQ, allowlisted UDP/784 |
| `1000110` | plain DNS bypass |
| `1000201` | DoH SNI, DoH overlap, approved SNI on an unlisted IP |
| `1000204` | DoH by resolver IP, DoH overlap |
| `1000211` | cleartext DoH host + `/resolve`, cleartext DoH to the approved resolver, nested `/resolve` |
| `1000213` | cleartext DoH host + `/resolve` |
| `1000212` | cleartext DoH `/dns-query` |
| `1000301` | DoT bypass |
| `1000302` | DoQ bypass |
| `1000303` | legacy DoQ |
| `1000401` | Xiaomi telemetry |
| `1000403` | TCL telemetry |
| `1000404` | Lenovo telemetry |
| `1000405` | Apple telemetry |
| `1000406` | Huawei telemetry |
| no alert | lookalike host, nested `/dns-query`, query-string path, benign TLS, benign HTTP |

A manual live check on OPNsense 26.7.9_3 loaded the same rules and confirmed the same SIDs; it is not a field validation or a false-positive assessment, and it is not part of the replay suite.

## Limitations

- **ECH** hides the TLS SNI, so the DoH and telemetry SNI rules can miss traffic when Encrypted Client Hello is used.
- **DoH over HTTP/3 (QUIC/UDP 443) is undetected**: there is no UDP/443 rule, and QUIC does not expose SNI to the current rule set. A client using DoH/3 to a non-approved resolver produces no alert. DoQ is detected only by UDP port 853 or 784, not by content.
- **`1000204` is broad and IPv4-only**: for a non-allowlisted IP in its list, it fires on any TLS to that IP, including ordinary HTTPS. Allowlisted IPs are passed by `1000101` first, so the rule does not fire for them. It covers only the resolver IP list, so DoH by IP to an unlisted resolver, or by IPv6 literal to a listed one, is not detected.
- **`1000110` and `1000301`–`1000303` only match destinations outside `HOME_NET`**: plain DNS, DoT, or DoQ to a rogue resolver inside the LAN, such as another LAN host, is not detected.
- **Telemetry over HTTP/3 or non-443 ports is undetected**: the telemetry rules match TLS SNI on TCP/443 only.
- **Detection is fixed-port**: 53, 80, 443, 853, and 784 only. DoH on 8443, DoT on 8853, and similar non-standard ports are not covered unless another rule matches them.
- **Cleartext DoH to the approved resolver still alerts**: port 80 is not part of the resolver allowlist, so `1000211` treats cleartext DoH as a policy violation even when the destination IP is approved. This is intentional.
- Only `1000301` has a threshold; DoH and telemetry alerts can repeat on busy networks. Suppress by SID/source in OPNsense rather than adding blind thresholds.
- The rules are **alert-only by default**; switch to blocking in the **Policy** tab of **Intrusion Detection**.
- `1000201` and `1000204` can both alert on one named-resolver flow; the replay suite covers that overlap. `1000301` is thresholded per source.
- The telemetry rules use large single-line PCRE alternations (the Xiaomi rule is about 2.8 KB). This keeps matching exact, but the rule can be split if size or inspection cost becomes a concern.

## License and credits

Licensed under the GNU General Public License v3.0; see [LICENSE](LICENSE).

- **Rule logic, README, and replay harness:** produced for this repository.
- **Detection-entry structure:** adapted from [`dcg420/detection-tmpl`](https://github.com/dcg420/detection-tmpl) (GPL-3.0).
- **Hostname lists:** compiled for this repository; provenance and redistribution caveats are described under [Hostname provenance](#hostname-provenance).
