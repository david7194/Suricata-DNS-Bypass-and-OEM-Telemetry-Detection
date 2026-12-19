#!/usr/bin/env python3
"""Offline Suricata replay tests for the DNS-bypass and telemetry rules.

The runtime is Podman by default, with Docker as a fallback. Suricata only
reads generated PCAPs with -r; no live interface, NET_ADMIN, or root is used.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

from scapy.all import DNS, DNSQR, Ether, IP, IPv6, Raw, TCP, UDP, conf, wrpcap

conf.verb = 0

ROOT = Path(__file__).resolve().parent.parent
TEST_DIR = ROOT / "tests"
PCAP_DIR = TEST_DIR / "pcaps"
OUT_DIR = TEST_DIR / "out"
RULE_FILES = [
    ROOT / "rules" / "allowed-dns.rules",
    ROOT / "rules" / "doh.rules",
    ROOT / "rules" / "dot-doq.rules",
    ROOT / "rules" / "telemetry-sni.rules",
    ROOT / "rules" / "telemetry-hosts.rules",
]
MERGED_NAME = "dns-bypass-and-telemetry.rules"
PRIMARY_IMAGE = "jasonish/suricata:7.0.17"
MIRROR_IMAGE = "mirror.gcr.io/jasonish/suricata:7.0.17"

SRC_IP = "10.0.0.5"
SRC_IP6 = "2001:db8::5"
HOME_NET = "10.0.0.0/24,2001:db8::/32"
CLIENT_MAC = "02:00:00:00:00:01"
SERVER_MAC = "02:00:00:00:00:02"


def eth_to(dst: str):
    return Ether(src=CLIENT_MAC, dst=SERVER_MAC) / IP(src=SRC_IP, dst=dst)


def eth_from(src: str):
    return Ether(src=SERVER_MAC, dst=CLIENT_MAC) / IP(src=src, dst=SRC_IP)


def eth6_to(dst: str):
    return Ether(src=CLIENT_MAC, dst=SERVER_MAC) / IPv6(src=SRC_IP6, dst=dst)


def client_hello(sni: str) -> bytes:
    host = sni.encode()
    sni_entry = b"\x00" + struct.pack("!H", len(host)) + host
    sni_data = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0, len(sni_data)) + sni_data

    alpn_list = b"\x02h2\x08http/1.1"
    alpn_ext = (
        struct.pack("!HH", 16, len(alpn_list) + 2)
        + struct.pack("!H", len(alpn_list))
        + alpn_list
    )

    extensions = sni_ext + alpn_ext
    body = (
        b"\x03\x03"
        + b"\x11" * 32
        + b"\x00"
        + struct.pack("!H", 4)
        + b"\x13\x01\x13\x02"
        + b"\x01\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def save(name: str, packets: list) -> None:
    for offset, packet in enumerate(packets):
        packet.time = 1700000000 + offset
    wrpcap(str(PCAP_DIR / name), packets)


def tcp_pcap(
    name: str, dst: str, dport: int, payload: bytes, sport: int
) -> None:
    cseq, sseq = 1000, 5000
    packets = [
        eth_to(dst) / TCP(sport=sport, dport=dport, flags="S", seq=cseq),
        eth_from(dst)
        / TCP(sport=dport, dport=sport, flags="SA", seq=sseq, ack=cseq + 1),
        eth_to(dst)
        / TCP(sport=sport, dport=dport, flags="A", seq=cseq + 1, ack=sseq + 1),
        eth_to(dst)
        / TCP(
            sport=sport,
            dport=dport,
            flags="PA",
            seq=cseq + 1,
            ack=sseq + 1,
        )
        / Raw(payload),
        eth_from(dst)
        / TCP(
            sport=dport,
            dport=sport,
            flags="A",
            seq=sseq + 1,
            ack=cseq + 1 + len(payload),
        ),
        eth_to(dst)
        / TCP(
            sport=sport,
            dport=dport,
            flags="FA",
            seq=cseq + 1 + len(payload),
            ack=sseq + 1,
        ),
        eth_from(dst)
        / TCP(
            sport=dport,
            dport=sport,
            flags="FA",
            seq=sseq + 1,
            ack=cseq + 2 + len(payload),
        ),
    ]
    save(name, packets)


def udp_pcap(
    name: str, dst: str, dport: int, payload: bytes, sport: int
) -> None:
    save(name, [eth_to(dst) / UDP(sport=sport, dport=dport) / Raw(payload)])


def dns_pcap(name: str, dst: str, sport: int) -> None:
    query = DNS(id=0x1234, rd=1, qd=DNSQR(qname="example.com"))
    save(name, [eth_to(dst) / UDP(sport=sport, dport=53) / query])


def dns_tcp_pcap(name: str, dst: str, sport: int) -> None:
    query = bytes(DNS(id=0x1234, rd=1, qd=DNSQR(qname="example.com")))
    payload = struct.pack("!H", len(query)) + query
    tcp_pcap(name, dst, 53, payload, sport)


def dns6_pcap(name: str, dst: str, sport: int) -> None:
    query = DNS(id=0x1234, rd=1, qd=DNSQR(qname="example.com"))
    save(name, [eth6_to(dst) / UDP(sport=sport, dport=53) / query])


def tls_pcap(name: str, dst: str, sni: str, sport: int) -> None:
    tcp_pcap(name, dst, 443, client_hello(sni), sport)


def http_pcap(name: str, dst: str, host: str, uri: str, sport: int) -> None:
    request = (
        f"GET {uri} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: suricata-replay-test\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode()
    tcp_pcap(name, dst, 80, request, sport)


def build_pcaps() -> None:
    PCAP_DIR.mkdir(parents=True, exist_ok=True)

    dns_pcap("dns-allow.pcap", "94.140.14.14", 40010)
    dns_pcap("dns-bypass.pcap", "8.8.8.8", 40011)

    tls_pcap("doh-sni.pcap", "203.0.113.10", "dns.google", 40012)
    tls_pcap("doh-ip.pcap", "8.8.8.8", "example.com", 40013)
    tls_pcap("doh-overlap.pcap", "8.8.8.8", "dns.google", 40032)
    tls_pcap("doh-allow-ip.pcap", "94.140.14.14", "example.com", 40033)
    tls_pcap(
        "doh-approved-sni-unlisted-ip.pcap",
        "203.0.113.10",
        "dns.adguard-dns.com",
        40014,
    )

    http_pcap(
        "doh-http-resolve.pcap",
        "8.8.8.8",
        "dns.google",
        "/resolve?name=example.com",
        40015,
    )
    http_pcap("doh-http-query.pcap", "203.0.113.10", "example.com", "/dns-query", 40016)
    http_pcap(
        "doh-http-lookalike.pcap",
        "203.0.113.10",
        "dns.google.evil.com",
        "/resolve",
        40017,
    )
    http_pcap(
        "doh-http-nested.pcap",
        "203.0.113.10",
        "example.com",
        "/foo/dns-query",
        40018,
    )
    http_pcap(
        "doh-http-queryparam.pcap",
        "203.0.113.10",
        "example.com",
        "/?next=/dns-query",
        40019,
    )
    http_pcap(
        "doh-http-nested-resolve.pcap",
        "203.0.113.10",
        "dns.google",
        "/foo/resolve",
        40034,
    )
    http_pcap(
        "doh-http-approved.pcap",
        "94.140.14.14",
        "dns.adguard.com",
        "/",
        40035,
    )

    tcp_pcap("dot-bypass.pcap", "9.9.9.9", 853, b"dot", 40020)
    tcp_pcap("dot-allow.pcap", "94.140.14.14", 853, b"dot", 40021)
    dns_tcp_pcap("dns-tcp-allow.pcap", "94.140.14.14", 40036)
    dns6_pcap("dns6-allow.pcap", "2a10:50c0::ad1:ff", 40037)
    udp_pcap("doq-bypass.pcap", "9.9.9.9", 853, b"\x00" * 16, 40022)
    udp_pcap("doq-allow.pcap", "94.140.14.14", 853, b"\x00" * 16, 40023)
    udp_pcap("udp443-allow.pcap", "94.140.14.14", 443, b"\x00" * 16, 40038)
    udp_pcap("doq-legacy.pcap", "9.9.9.9", 784, b"\x00" * 16, 40024)
    udp_pcap("udp784-allow.pcap", "94.140.14.14", 784, b"\x00" * 16, 40039)

    tls_pcap("telemetry-apple.pcap", "203.0.113.10", "metrics.apple.com", 40025)
    tls_pcap("telemetry-xiaomi.pcap", "203.0.113.10", "tracking.miui.com", 40026)
    tls_pcap(
        "telemetry-huawei.pcap",
        "203.0.113.10",
        "metrics.data.hicloud.com",
        40027,
    )
    tls_pcap("telemetry-tcl.pcap", "203.0.113.10", "api.tclclouds.com", 40028)
    tls_pcap("telemetry-lenovo.pcap", "203.0.113.10", "x.lenovomm.com", 40029)

    tls_pcap("benign-tls.pcap", "203.0.113.10", "www.example.com", 40030)
    http_pcap("benign-http.pcap", "203.0.113.10", "example.com", "/", 40031)


def merge_rules() -> Path:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    merged = OUT_DIR / MERGED_NAME
    chunks: list[str] = []
    seen: dict[str, str] = {}
    for path in RULE_FILES:
        text = path.read_text()
        for sid in re.findall(r"sid:(\d+);", text):
            if sid in seen:
                raise SystemExit(
                    f"duplicate SID {sid} in {path.name} and {seen[sid]}"
                )
            seen[sid] = path.name
        chunks.append(f"# ---- {path.name} ----\n{text}\n")
    merged.write_text("\n".join(chunks))
    return merged


def choose_runtime() -> str:
    override = os.environ.get("SURICATA_RUNTIME")
    if override:
        if shutil.which(override) or Path(override).is_file():
            return override
        raise SystemExit(f"SURICATA_RUNTIME not found: {override}")
    for name in ("podman", "docker"):
        found = shutil.which(name)
        if found:
            return found
    raise SystemExit("neither podman nor docker was found")


def image_present(runtime: str, image: str) -> bool:
    result = subprocess.run(
        [runtime, "image", "inspect", image],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return result.returncode == 0


def choose_image(runtime: str) -> str:
    override = os.environ.get("SURICATA_IMAGE")
    candidates = [override] if override else [PRIMARY_IMAGE, MIRROR_IMAGE]

    for image in candidates:
        if image_present(runtime, image):
            return image

    for image in candidates:
        print(f"Pulling {image} ...", flush=True)
        result = subprocess.run([runtime, "pull", image])
        if result.returncode == 0:
            return image

    raise SystemExit("could not obtain a Suricata image")


def container_args(runtime: str, image: str, merged: Path) -> list[str]:
    return [
        runtime,
        "run",
        "--rm",
        "-v",
        f"{ROOT / 'rules'}:/rules:ro",
        "-v",
        f"{merged}:/rules.rules:ro",
    ]


def preflight(runtime: str, image: str, merged: Path) -> None:
    cmd = container_args(runtime, image, merged) + [
        image,
        "-c",
        "/etc/suricata/suricata.yaml",
        "-S",
        "/rules.rules",
        "-T",
        "--set",
        f"vars.address-groups.HOME_NET={HOME_NET}",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stdout)
        print(result.stderr, file=sys.stderr)
        raise SystemExit("suricata -T failed")


def run_case(runtime: str, image: str, merged: Path, case: dict) -> tuple[bool, str]:
    pcap = PCAP_DIR / case["pcap"]
    outdir = OUT_DIR / pcap.stem
    if outdir.exists():
        shutil.rmtree(outdir)
    outdir.mkdir(parents=True)

    cmd = container_args(runtime, image, merged) + [
        "-v",
        f"{pcap}:/pcap.pcap:ro",
        "-v",
        f"{outdir}:/out",
        image,
        "-c",
        "/etc/suricata/suricata.yaml",
        "-r",
        "/pcap.pcap",
        "-S",
        "/rules.rules",
        "-l",
        "/out",
        "--set",
        f"vars.address-groups.HOME_NET={HOME_NET}",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        return False, (result.stderr or result.stdout).strip()

    eve = outdir / "eve.json"
    if not eve.exists():
        return False, "eve.json was not produced"

    events = []
    for line in eve.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue

    alerts = sorted(
        {
            int(event["alert"]["signature_id"])
            for event in events
            if event.get("event_type") == "alert" and "alert" in event
        }
    )
    expected = sorted(int(sid) for sid in case["alerts"])
    if alerts != expected:
        return False, f"alerts {alerts} != expected {expected}"

    if case["expect_pass"]:
        passed = False
        for event in events:
            if event.get("event_type") != "flow":
                continue
            flow = event.get("flow") or {}
            action = flow.get("action") or event.get("action")
            alerted = flow.get("alerted", event.get("alerted"))
            if action == "pass" and alerted is False:
                passed = True
                break
        if not passed:
            return False, "no pass flow event"

    return True, "ok"


def main() -> int:
    expected_path = TEST_DIR / "expected.json"
    cases = json.loads(expected_path.read_text())["cases"]
    build_pcaps()
    merged = merge_rules()

    runtime = choose_runtime()
    image = choose_image(runtime)
    print(f"runtime: {runtime}")
    print(f"image:   {image}")
    print(f"rules:   {len(cases)} cases")

    preflight(runtime, image, merged)

    failures = 0
    for case in cases:
        ok, detail = run_case(runtime, image, merged, case)
        status = "PASS" if ok else "FAIL"
        print(f"[{status}] {case['name']}: {detail}")
        if not ok:
            failures += 1

    print(f"{len(cases) - failures}/{len(cases)} cases passed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
