"""Writes the results as one HTML file that opens anywhere, with the charts inside it."""

import base64
import io
from datetime import datetime, timezone
from html import escape

import matplotlib

matplotlib.use("Agg")  # draws to a file, no window needed
import matplotlib.pyplot as plt  # noqa: E402

BLUE = "#1d4e89"
RED = "#c0392b"

STYLE = """
body { margin: 0; font: 16px/1.55 system-ui, sans-serif; color: #17212b; background: #fff; }
main { max-width: 960px; margin: auto; padding: 32px 20px 64px; }
h1 { font-size: 34px; line-height: 1.15; margin: 0; }
h2 { font-size: 22px; margin: 44px 0 12px; }
p { margin: 6px 0; } .muted { color: #55606c; }
.facts { display: flex; flex-wrap: wrap; gap: 12px 40px; margin-top: 24px; }
.facts b { display: block; font-size: 26px; line-height: 1.2; }
.alert { border: 1px solid #e3b5af; background: #fdf3f2; border-radius: 8px; padding: 14px 18px; margin: 12px 0; }
.alert h3 { margin: 0; font-size: 18px; color: #8f2318; overflow-wrap: anywhere; }
.ok { background: #eef7f0; border: 1px solid #b5d8bf; border-radius: 8px; padding: 14px 18px; }
img { width: 100%; height: auto; } .wide { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: right; padding: 8px 12px; border-bottom: 1px solid #dde3e8; white-space: nowrap; }
th { color: #55606c; font-weight: 600; } th.text, td.text { text-align: left; }
"""


def readable_size(size):
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1000 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1000


def readable_time(seconds):
    if seconds < 120:
        return f"{seconds:.0f} seconds"
    return f"{seconds / 60:.0f} minutes"


def clock(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def to_image(figure, description):
    buffer = io.BytesIO()
    figure.savefig(buffer, format="png", dpi=160, bbox_inches="tight")
    plt.close(figure)
    data = base64.b64encode(buffer.getvalue()).decode()
    return f'<img src="data:image/png;base64,{data}" alt="{escape(description)}">'


def clean(axes):
    axes.spines[["top", "right"]].set_visible(False)


def timeline_chart(timeline, alerts, start):
    figure, axes = plt.subplots(figsize=(9, 3))
    axes.fill_between(timeline["seconds"], timeline["bytes_per_second"] / 1000, step="post", color=BLUE, alpha=0.85)
    for number, item in enumerate(alerts):
        axes.axvspan(item["start"] - start, max(item["end"] - start, item["start"] - start + 0.5), color=RED,
                     alpha=0.22, linewidth=0, label="Suspicious activity" if number == 0 else None)
    axes.set(xlabel="Seconds since the start", ylabel="KB per second", ylim=(0, None))
    axes.margins(x=0)
    if alerts:
        axes.legend(frameon=False, loc="lower right", bbox_to_anchor=(1, 1))
    clean(axes)
    return to_image(figure, "Traffic over time, with the suspicious periods in red")


def bar_chart(names, values, label):
    figure, axes = plt.subplots(figsize=(9, 0.45 * len(names) + 0.9))
    bars = axes.barh(list(names)[::-1], list(values)[::-1], color=BLUE)
    axes.bar_label(bars, labels=[readable_size(v) for v in list(values)[::-1]], padding=5)
    axes.set(xlabel=label, xticks=[])
    axes.margins(x=0.12)
    clean(axes)
    return to_image(figure, label)


def html_table(table, headings, text_columns):
    def cell(tag, column, value):
        kind = ' class="text"' if column in text_columns else ""
        return f"<{tag}{kind}>{escape(str(value))}</{tag}>"

    table = table.assign(bytes=table["bytes"].map(readable_size))
    head = "".join(cell("th", column, headings.get(column, column.capitalize())) for column in table)
    body = "".join(
        "<tr>" + "".join(cell("td", column, row[column]) for column in table) + "</tr>"
        for row in table.to_dict("records")
    )
    return f'<div class="wide"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def alert_box(item, start):
    begins = readable_time(item["start"] - start)
    return (
        f'<div class="alert"><h3>{escape(item["kind"])}: {escape(item["source"])} → {escape(item["target"])}</h3>'
        f'<p>{escape(item["why"])}</p>'
        f'<p class="muted">Began {begins} after the start and lasted {readable_time(item["end"] - item["start"])}.</p></div>'
    )


def build_report(name, tables, alerts, note=""):
    totals = tables["totals"].iloc[0]
    start = totals["start"]
    facts = [
        (f"{int(totals['packets']):,}", "packets"), (readable_size(totals["bytes"]), "of traffic"),
        (int(totals["addresses"]), "addresses"), (readable_time(totals["end"] - start), "long"),
        (len(alerts), "alert" if len(alerts) == 1 else "alerts"),
    ]
    services = tables["services"]
    parts = [
        f"<h1>{escape(name)}</h1><p class='muted'>Captured {clock(start)}</p>",
        f"<p>{escape(note)}</p>" if note else "",
        '<div class="facts">' + "".join(f"<div><b>{escape(str(v))}</b>{label}</div>" for v, label in facts) + "</div>",
        "<h2>Suspicious behaviour</h2>",
        "".join(alert_box(item, start) for item in alerts)
        or '<p class="ok">None of the three rules found anything. A slow or unusual attack could still be there.</p>',
        "<h2>When the traffic peaks</h2>", timeline_chart(tables["timeline"], alerts, start),
        "<h2>What the traffic is</h2>",
        bar_chart(services["service"], services["bytes"], "Traffic by service, guessed from the port number")
        if len(services) else "",
        html_table(tables["protocols"], {}, ["protocol"]),
        "<h2>Who sends the most</h2>",
        html_table(tables["senders"], {"contacts": "Addresses contacted"}, ["address"]),
        "<h2>Who talks to whom</h2>",
        html_table(tables["conversations"], {"a": "Between", "b": "And"}, ["a", "b"]),
    ]
    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{escape(name)}: traffic report</title><style>{STYLE}</style></head>"
        f"<body><main>{''.join(parts)}</main></body></html>"
    )
