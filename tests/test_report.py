import subprocess
import sys
from pathlib import Path

import pytest
from scapy.all import ARP, DNS, ICMP, IP, TCP, UDP, Ether, IPv6, Raw, wrpcap

from analyzer.capture import read_capture
from analyzer.detect import detect
from analyzer.report import build_report, readable_size
from analyzer.summary import summarize

ROOT = Path(__file__).parent.parent
SAMPLE = ROOT / "samples" / "office.pcap"


@pytest.fixture
def small_capture(tmp_path):
    a, b = "10.0.0.1", "10.0.0.2"
    packets = [
        Ether() / IP(src=a, dst=b) / UDP(sport=5000, dport=53) / DNS(),
        Ether() / IP(src=b, dst=a) / UDP(sport=53, dport=5000) / DNS(),
        Ether() / ARP(psrc=a, pdst=b),
        Ether() / IPv6(src="fe80::1", dst="fe80::2") / TCP(sport=6000, dport=443, flags="S"),
        # An error that quotes a UDP packet: it must count as ICMP.
        Ether() / IP(src=b, dst=a) / ICMP(type=3, code=3) / IP(src=a, dst=b) / UDP(sport=1, dport=2),
        Ether() / Raw(b"no address here"),
    ]
    for i, packet in enumerate(packets):
        packet.time = 1000 + i
    path = tmp_path / "small.pcap"
    wrpcap(str(path), packets)
    return path


def test_each_packet_gets_the_right_protocol(small_capture):
    rows = read_capture(small_capture)
    assert [row["protocol"] for row in rows] == ["UDP", "UDP", "ARP", "TCP", "ICMP"]
    assert [row["service"] for row in rows] == ["DNS", "DNS", None, "HTTPS", None]


def test_totals_agree_with_the_packets(small_capture):
    rows = read_capture(small_capture)
    tables = summarize(rows)
    size = sum(row["size"] for row in rows)
    assert tables["totals"].iloc[0]["packets"] == 5
    assert tables["totals"].iloc[0]["addresses"] == 4
    assert tables["protocols"]["bytes"].sum() == size
    assert tables["timeline"]["bytes"].sum() == size


def test_both_directions_are_one_conversation(small_capture):
    conversations = summarize(read_capture(small_capture))["conversations"]
    assert list(conversations["packets"]) == [4, 1]


def test_an_empty_capture_is_refused():
    with pytest.raises(ValueError):
        summarize([])


def test_the_sample_has_three_attacks():
    alerts = detect(read_capture(SAMPLE))
    assert [(a["kind"], a["source"], a["count"]) for a in alerts] == [
        ("Port scan", "198.51.100.23", 120),
        ("Repeated logins", "198.51.100.77", 40),
        ("Host sweep", "192.168.1.13", 60),
    ]


def test_the_report_shows_the_alerts_and_escapes_names():
    rows = read_capture(SAMPLE)
    page = build_report("<script>x</script>.pcap", summarize(rows), detect(rows))
    assert "Port scan" in page
    assert "<script>" not in page


def test_sizes_are_readable():
    assert [readable_size(n) for n in (999, 1500, 2_000_000)] == ["999 B", "1.5 KB", "2.0 MB"]


def test_the_command_writes_a_report(tmp_path):
    output = tmp_path / "r.html"
    done = subprocess.run([sys.executable, "-m", "analyzer", SAMPLE, "-o", output], cwd=ROOT, capture_output=True, text=True)
    assert done.returncode == 0 and output.exists()
    assert "3 alert(s)" in done.stdout


def test_a_missing_file_gives_a_sentence(tmp_path):
    done = subprocess.run([sys.executable, "-m", "analyzer", tmp_path / "no.pcap"], cwd=ROOT, capture_output=True, text=True)
    assert done.returncode == 1
    assert "Could not analyze" in done.stderr and "Traceback" not in done.stderr
