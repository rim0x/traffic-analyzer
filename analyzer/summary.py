"""Answers the usual questions about a capture with SQL, in a temporary SQLite database."""

import sqlite3

import pandas as pd

from .capture import COLUMNS

QUERIES = {
    "protocols": """
        SELECT protocol, COUNT(*) AS packets, SUM(size) AS bytes
        FROM packets GROUP BY protocol ORDER BY packets DESC, protocol
    """,
    "services": """
        SELECT service, COUNT(*) AS packets, SUM(size) AS bytes
        FROM packets WHERE service IS NOT NULL
        GROUP BY service ORDER BY bytes DESC, service LIMIT 8
    """,
    "senders": """
        SELECT src AS address, COUNT(*) AS packets, SUM(size) AS bytes, COUNT(DISTINCT dst) AS contacts
        FROM packets GROUP BY src ORDER BY bytes DESC, src LIMIT 8
    """,
    # MIN and MAX put A -> B and B -> A in the same conversation.
    "conversations": """
        SELECT MIN(src, dst) AS a, MAX(src, dst) AS b, COUNT(*) AS packets, SUM(size) AS bytes
        FROM packets GROUP BY MIN(src, dst), MAX(src, dst) ORDER BY bytes DESC, a, b LIMIT 8
    """,
    "totals": """
        SELECT COUNT(*) AS packets, SUM(size) AS bytes, MIN(time) AS start, MAX(time) AS end,
               (SELECT COUNT(*) FROM (SELECT src FROM packets UNION SELECT dst FROM packets)) AS addresses
        FROM packets
    """,
}

TIMELINE = """
    SELECT CAST((time - :start) / :step AS INTEGER) AS slot, SUM(size) AS bytes
    FROM packets GROUP BY slot ORDER BY slot
"""


def summarize(rows, slots=60):
    """One table (a pandas DataFrame) per question."""
    if not rows:
        raise ValueError("This capture has no packets with an address to analyze.")
    with sqlite3.connect(":memory:") as db:
        pd.DataFrame(rows, columns=COLUMNS).to_sql("packets", db, index=False)
        tables = {name: pd.read_sql(query, db) for name, query in QUERIES.items()}

        # Cuts the capture into equal parts, to see when the traffic peaks.
        totals = tables["totals"].iloc[0]
        step = max((totals["end"] - totals["start"]) / slots, 0.001)
        timeline = pd.read_sql(TIMELINE, db, params={"start": totals["start"], "step": step})

    timeline = timeline.set_index("slot").reindex(range(int(timeline["slot"].max()) + 1), fill_value=0)
    timeline["seconds"] = timeline.index * step
    timeline["bytes_per_second"] = timeline["bytes"] / step
    tables["timeline"] = timeline.reset_index(drop=True)
    return tables
