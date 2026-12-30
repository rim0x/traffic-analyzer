"""Turns a capture file (.pcap or .pcapng) into one simple row per packet."""

import logging

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)  # hides warnings about this computer

from scapy.all import ARP, ICMP, IP, TCP, UDP, IPv6, PcapReader, Raw  # noqa: E402

COLUMNS = ["time", "src", "dst", "protocol", "sport", "dport", "size", "flags", "service", "ftp_code"]

# A port number is only a hint: any program can use any port.
SERVICES = {
    20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS",
    3306: "MySQL", 3389: "RDP", 5353: "mDNS", 8080: "HTTP",
}


def service_name(sport, dport):
    """DNS, HTTPS... from whichever side uses a known port, or None."""
    return SERVICES.get(dport) or SERVICES.get(sport)


def packet_to_row(packet):
    """Keeps what the analysis needs. Returns None for packets without an address."""
    row = dict.fromkeys(COLUMNS)
    row["time"] = float(packet.time)
    row["size"] = getattr(packet, "wirelen", None) or len(packet)

    if IP in packet:
        row["src"], row["dst"] = packet[IP].src, packet[IP].dst
    elif IPv6 in packet:
        row["src"], row["dst"] = packet[IPv6].src, packet[IPv6].dst
    elif ARP in packet:
        row["src"], row["dst"] = packet[ARP].psrc, packet[ARP].pdst
        row["protocol"] = "ARP"
        return row
    else:
        return None

    # An ICMP error quotes the packet that caused it, so ICMP is checked first.
    if ICMP in packet:
        row["protocol"] = "ICMP"
    elif TCP in packet:
        row["protocol"] = "TCP"
        row["sport"], row["dport"] = packet[TCP].sport, packet[TCP].dport
        row["flags"] = str(packet[TCP].flags)
        if packet[TCP].sport == 21 and Raw in packet:
            row["ftp_code"] = bytes(packet[Raw].load[:3]).decode("ascii", "replace")
    elif UDP in packet:
        row["protocol"] = "UDP"
        row["sport"], row["dport"] = packet[UDP].sport, packet[UDP].dport
    else:
        row["protocol"] = "Other"
    row["service"] = service_name(row["sport"], row["dport"])
    return row


def read_capture(path):
    """All the rows of a file, oldest first. Packets are read one by one to save memory."""
    with PcapReader(str(path)) as packets:
        rows = [row for row in map(packet_to_row, packets) if row]
    return sorted(rows, key=lambda row: row["time"])
