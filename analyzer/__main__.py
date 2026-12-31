"""The command: python -m analyzer capture.pcap"""

import argparse
import sys
from pathlib import Path

from .capture import read_capture
from .detect import LOGIN_TRIES, SCAN_PORTS, SWEEP_HOSTS, detect
from .report import build_report, readable_size
from .summary import summarize


def limit(text):
    """A limit of 1 would flag every connection, so it starts at 2."""
    number = int(text)
    if number < 2:
        raise argparse.ArgumentTypeError("the limit must be 2 or more")
    return number


def main():
    parser = argparse.ArgumentParser(prog="analyzer", description="Summarize a capture and flag suspicious behaviour.")
    parser.add_argument("capture", type=Path, help="a .pcap or .pcapng file")
    parser.add_argument("-o", "--output", type=Path, default=Path("report.html"), help="where to write the report")
    parser.add_argument("--note", default="", help="a sentence to show at the top of the report")
    parser.add_argument("--ports", type=limit, default=SCAN_PORTS, help="ports tried in a minute that make a scan")
    parser.add_argument("--hosts", type=limit, default=SWEEP_HOSTS, help="machines tried in a minute that make a sweep")
    parser.add_argument("--logins", type=limit, default=LOGIN_TRIES, help="login connections in a minute to flag")
    options = parser.parse_args()

    try:
        rows = read_capture(options.capture)
        tables = summarize(rows)
    except Exception as problem:  # a missing or damaged file should give a sentence, not a traceback
        sys.exit(f"Could not analyze {options.capture}: {problem}")

    alerts = detect(rows, options.ports, options.hosts, options.logins)
    options.output.write_text(build_report(options.capture.name, tables, alerts, options.note), encoding="utf-8")

    totals = tables["totals"].iloc[0]
    print(f"{int(totals['packets']):,} packets, {readable_size(totals['bytes'])}, {len(alerts)} alert(s)")
    for item in alerts:
        print(f"- {item['kind']}: {item['source']} -> {item['target']}. {item['why']}")
    print(f"Report: {options.output}")


if __name__ == "__main__":
    main()
