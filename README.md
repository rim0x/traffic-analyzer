# Traffic Analyzer

[![Tests](https://github.com/rim0x/traffic-analyzer/actions/workflows/tests.yml/badge.svg)](https://github.com/rim0x/traffic-analyzer/actions/workflows/tests.yml)

Give it a network capture from Wireshark or tcpdump. It shows who talks to whom and when the traffic peaks, then flags suspicious behaviour and says why.

**See a sample report:** https://rim0x.github.io/traffic-analyzer/

![A report: three alerts, then the traffic over time with the suspicious periods in red](docs/report.png)

## What it finds

| Alert | Rule, within one minute | Why it matters |
| --- | --- | --- |
| Port scan | One address tries 15 ports or more on one machine | Someone is looking for an open door |
| UDP port scan | The same, over UDP. Answers and traceroute are left out | Services such as DNS and SNMP use UDP |
| Host sweep | One address tries the same port on 15 machines or more | An infected machine may be looking for others |
| Repeated logins | One address opens 10 connections or more to FTP, SSH, Telnet or RDP | Someone may be guessing passwords |

## Try it

With Python 3.10 or newer:

```
git clone https://github.com/rim0x/traffic-analyzer
cd traffic-analyzer
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m analyzer samples/office.pcap
```

Then open `report.html`. On Windows, the activation line is `.venv\Scripts\activate`.

To be stricter or more tolerant, change the limits: `--ports`, `--hosts` and `--logins`. For example, `python -m analyzer samples/office.pcap --ports 200` ignores the scan of 120 ports.

Only capture traffic on a network you own or have permission to test.

## How it works

1. **Read:** [Scapy](https://scapy.net) reads the packets one by one, and each becomes a simple row: time, addresses, ports, size, flags.
2. **Summarize:** the rows go into a temporary SQLite database, and SQL answers the questions (top senders, protocols, conversations).
3. **Detect:** a sliding window counts how many *different* ports, machines or connections each address tries within 60 seconds.
4. **Report:** pandas and matplotlib make one HTML file, with the charts inside it.

A connection attempt is a TCP packet with the SYN flag and no ACK. Counting only those means that answers from a busy server never look like a scan. UDP has no such flag, so only the first packet between two ports counts.

## Does it work?

- `pytest` runs the tests, which also run on GitHub at every push. They check the limits of each rule, and normal behaviour that must not raise an alert.
- It was also run on 76 public captures from [chrissanders/packets](https://github.com/chrissanders/packets). It raised one alert, on `synscan.pcapng`, which holds a real scan of 1,000 ports.

## What it can't do

- A slow scan, such as one port every two minutes, stays under the limits. A test shows it.
- Services are guessed from the port number, so a program on an unusual port is mislabelled.
- SSH and RDP are encrypted. It counts connections, but can't tell if a login failed. FTP isn't encrypted, so refused logins are counted.
- A UDP scan sent from a port below 1024 can pass for answers, so it is missed.
- A legitimate tool, such as a monitoring system, can look like a sweep. An alert is a reason to look, not proof.

## Next

- [ ] Spot unusual DNS activity

## How it is organised

| File | Job |
| --- | --- |
| `analyzer/capture.py` | Reads the packets |
| `analyzer/summary.py` | The SQL questions |
| `analyzer/detect.py` | The four rules |
| `analyzer/report.py` | The HTML report and its charts |
| `samples/make_sample.py` | Makes the invented capture used as an example |
| `tests/` | The tests |
