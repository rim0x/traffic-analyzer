"""Four rules that look for suspicious behaviour. Each alert says why it was raised.

They all use the same idea: count how many different things one address tries
within a minute. A person opens a few connections. A tool tries dozens.
"""

from collections import defaultdict, deque

WINDOW = 60  # seconds
SCAN_PORTS = 15  # different ports on one machine
SWEEP_HOSTS = 15  # different machines on one port
LOGIN_TRIES = 10  # connections to a login service
TRACEROUTE_PORTS = range(33434, 33535)  # traceroute tries these on purpose, to draw a route
LOGIN_SERVICES = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "RDP"}


def most_in_window(events, window=WINDOW):
    """The largest number of different values seen within `window` seconds.

    `events` is a list of (time, value), oldest first. The window slides: each new
    event goes in on the right, and the ones that are too old leave on the left.
    """
    recent = deque()
    counts = defaultdict(int)
    best = 0
    for time, value in events:
        recent.append((time, value))
        counts[value] += 1
        while time - recent[0][0] > window:
            _, old = recent.popleft()
            counts[old] -= 1
            if counts[old] == 0:
                del counts[old]
        best = max(best, len(counts))
    return best


def new_connections(rows):
    """Packets that open a TCP connection: the SYN flag without ACK."""
    return [row for row in rows if row["protocol"] == "TCP" and "S" in row["flags"] and "A" not in row["flags"]]


def new_udp_exchanges(rows):
    """The first UDP packet between two ports. UDP has no SYN flag, so answers are left out by hand.

    Without this, a DNS server answering many questions would look like a scan.
    """
    seen = set()
    first = []
    for row in rows:
        if row["protocol"] != "UDP":
            continue
        there = (row["src"], row["sport"], row["dst"], row["dport"])
        back = (row["dst"], row["dport"], row["src"], row["sport"])
        # The question may be older than the capture. An answer still goes from a low port to a high one.
        late_answer = row["sport"] < 1024 <= row["dport"]
        if there not in seen and back not in seen and not late_answer and row["dport"] not in TRACEROUTE_PORTS:
            first.append(row)
        seen.add(there)
    return first


def group_events(connections, key, value):
    """Puts connections with the same key together, as {key: [(time, value), ...]}."""
    groups = defaultdict(list)
    for row in connections:
        groups[key(row)].append((row["time"], value(row)))
    return groups


def alert(kind, source, target, count, events, why):
    return {
        "kind": kind, "source": source, "target": target, "count": count,
        "start": events[0][0], "end": events[-1][0], "why": why,
    }


def find_port_scans(connections, kind="Port scan", limit=SCAN_PORTS):
    """One address tries many ports on one machine, to see which ones are open."""
    alerts = []
    groups = group_events(connections, lambda r: (r["src"], r["dst"]), lambda r: r["dport"])
    for (src, dst), events in groups.items():
        most = most_in_window(events)
        if most >= limit:
            total = len({port for _, port in events})
            alerts.append(alert(
                kind, src, dst, total, events,
                f"Tried {total} different ports on one machine, up to {most} within a minute. "
                f"The limit is {limit}.",
            ))
    return alerts


def find_host_sweeps(connections, limit=SWEEP_HOSTS):
    """One address tries the same port on many machines, to find the ones that answer."""
    alerts = []
    groups = group_events(connections, lambda r: (r["src"], r["dport"]), lambda r: r["dst"])
    for (src, port), events in groups.items():
        most = most_in_window(events)
        # Browsing opens port 443 on many servers, so web ports would give false alarms.
        if most >= limit and port not in (80, 443):
            total = len({host for _, host in events})
            alerts.append(alert(
                "Host sweep", src, f"port {port}", total, events,
                f"Tried port {port} on {total} different machines, up to {most} within a minute. "
                f"The limit is {limit}.",
            ))
    return alerts


def find_login_attacks(connections, rows, limit=LOGIN_TRIES):
    """One address keeps opening connections to a login service, as when guessing passwords."""
    # FTP is not encrypted, so its refusals (code 530) can be read. SSH hides them.
    refused = defaultdict(int)
    for row in rows:
        if row["ftp_code"] == "530":
            refused[(row["dst"], row["src"])] += 1

    alerts = []
    logins = [row for row in connections if row["dport"] in LOGIN_SERVICES]
    # The source port tells two connections apart, and a repeated SYN counts once.
    groups = group_events(logins, lambda r: (r["src"], r["dst"], r["dport"]), lambda r: r["sport"])
    for (src, dst, port), events in groups.items():
        most = most_in_window(events)
        if most >= limit:
            service = LOGIN_SERVICES[port]
            total = len({sport for _, sport in events})
            why = (f"Opened {total} connections to {service}, up to {most} within a minute. "
                   f"The limit is {limit}.")
            if port == 21 and refused[(src, dst)]:
                why += f" The server refused {refused[(src, dst)]} logins."
            elif port != 21:
                why += f" {service} content isn't read, so this doesn't prove that the logins failed."
            alerts.append(alert("Repeated logins", src, f"{dst} ({service})", total, events, why))
    return alerts


def detect(rows, ports=SCAN_PORTS, hosts=SWEEP_HOSTS, logins=LOGIN_TRIES):
    """Every alert, in the order they started."""
    connections = new_connections(rows)
    alerts = (
        find_port_scans(connections, limit=ports)
        + find_port_scans(new_udp_exchanges(rows), "UDP port scan", ports)
        + find_host_sweeps(connections, hosts)
        + find_login_attacks(connections, rows, logins)
    )
    return sorted(alerts, key=lambda a: a["start"])
