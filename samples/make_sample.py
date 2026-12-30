"""Makes samples/office.pcap: an invented office network with three attacks in it.

No real traffic is used, and nothing is sent. The outside addresses come from the
ranges that are reserved for examples (RFC 5737), so they belong to nobody.
"""

import random
from pathlib import Path

from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether, Raw, wrpcap

START = 1798560000  # 29 December 2026, 16:00 UTC
OFFICE = [f"192.168.1.{n}" for n in range(10, 18)]
WEB = [f"203.0.113.{n}" for n in range(1, 9)]
DNS_SERVER = "192.168.1.1"
SERVER = "192.168.1.50"
SCANNER = "198.51.100.23"
GUESSER = "198.51.100.77"
INFECTED = OFFICE[3]

random.seed(7)  # the same file every time
packets = []


def add(time, src, dst, layer, size=0):
    """`size` is the length of the content. Only its length is saved, to keep the file small."""
    packet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst) / layer
    if size:
        packet[IP].len = len(packet[IP]) + size
        packet.wirelen = len(packet) + size
    packet.time = START + time
    packets.append(packet)


def browse(time):
    """A normal visit: a DNS question, then a page over HTTPS."""
    client, site, port = random.choice(OFFICE), random.choice(WEB), random.randint(49152, 65535)
    add(time, client, DNS_SERVER, UDP(sport=port, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com")))
    add(time + 0.03, client, site, TCP(sport=port, dport=443, flags="S"))
    add(time + 0.06, site, client, TCP(sport=443, dport=port, flags="SA"))
    add(time + 0.07, client, site, TCP(sport=port, dport=443, flags="A"))
    for i in range(random.randint(3, 25)):
        add(time + 0.1 + i * 0.02, site, client, TCP(sport=443, dport=port, flags="PA"), 1400)


def port_scan(time):
    for i, port in enumerate(random.sample(range(1, 1025), 120)):
        add(time + i * 0.12, SCANNER, SERVER, TCP(sport=40000 + i, dport=port, flags="S"))
        add(time + i * 0.12 + 0.01, SERVER, SCANNER, TCP(sport=port, dport=40000 + i, flags="RA"))


def guess_ftp_passwords(time):
    for i in range(40):
        moment, port = time + i * 0.8, 50000 + i
        add(moment, GUESSER, SERVER, TCP(sport=port, dport=21, flags="S"))
        add(moment + 0.02, SERVER, GUESSER, TCP(sport=21, dport=port, flags="SA"))
        add(moment + 0.2, SERVER, GUESSER, TCP(sport=21, dport=port, flags="PA") / Raw(b"530 Login incorrect.\r\n"))


def sweep_office(time):
    for i in range(60):
        add(time + i * 0.25, INFECTED, f"192.168.1.{100 + i}", TCP(sport=52000 + i, dport=445, flags="S"))


for _ in range(420):
    browse(random.uniform(0, 295))
port_scan(70)
guess_ftp_passwords(140)
sweep_office(230)

packets.sort(key=lambda packet: packet.time)
wrpcap(str(Path(__file__).with_name("office.pcap")), packets)
print(f"{len(packets)} packets written")
