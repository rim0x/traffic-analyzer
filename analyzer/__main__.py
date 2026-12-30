"""The command: python -m analyzer capture.pcap"""

import argparse
import sys
from pathlib import Path

from .capture import read_capture
from .detect import detect
from .report import build_report, readable_size
from .summary import summarize


def main():
    parser = argparse.ArgumentParser(prog="analyzer", description="Summarize a capture and flag suspicious behaviour.")
    parser.add_argument("capture", type=Path, help="a .pcap or .pcapng file")
    parser.add_argument("-o", "--output", type=Path, default=Path("report.html"), help="where to write the report")
    parser.add_argument("--note", default="", help="a sentence to show at the top of the report")
    options = parser.parse_args()

    try:
        rows = read_capture(options.capture)
        tables = summarize(rows)
    except Exception as problem:  # a missing or damaged file should give a sentence, not a traceback
        sys.exit(f"Could not analyze {options.capture}: {problem}")

    alerts = detect(rows)
    options.output.write_text(build_report(options.capture.name, tables, alerts, options.note), encoding="utf-8")

    totals = tables["totals"].iloc[0]
    print(f"{int(totals['packets']):,} packets, {readable_size(totals['bytes'])}, {len(alerts)} alert(s)")
    for item in alerts:
        print(f"- {item['kind']}: {item['source']} -> {item['target']}. {item['why']}")
    print(f"Report: {options.output}")


if __name__ == "__main__":
    main()
