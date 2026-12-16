"""A portable, static SVG snapshot. Only trusted inventory labels and bounded SOC fields are displayed."""

from html import escape

from soc import component_id


def dashboard(status, expected, replay):
    navy, ink, muted = "#122d47", "#193650", "#52687c"
    cyan, mint, warn, red = "#72e2dc", "#057267", "#995308", "#ab352b"
    items = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1080 716" role="img">',
             '<title>Northstar security operations snapshot</title>',
             '<g font-family="DejaVu Sans, sans-serif">']

    def rect(x, y, w, h, color, radius=10):
        items.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{radius}" fill="{color}"/>')

    def text(x, y, value, size=14, color=ink, bold=False):
        items.append(f'<text x="{x}" y="{y}" fill="{color}" font-size="{size}" '
                     f'font-weight="{700 if bold else 400}">{escape(str(value))}</text>')

    rect(0, 0, 1080, 716, "#eaf0f5", 0)
    rect(0, 0, 1080, 108, navy, 0)
    text(28, 32, "NORTHSTAR    /    13     +     SECURITY OPERATIONS", 13, cyan, True)
    text(28, 75, "Analyst handover", 32, "white", True)
    text(725, 39, "RECORDED EXERCISE" if replay else "LOCAL SNAPSHOT", 14, cyan, True)
    text(725, 70, status["as_of"][:19].replace("T", "  ") + " UTC", 18, "white", True)
    components = {c["component_id"]: c["state"] for c in status["components"]}
    feeds = status["collection"]
    live = sum(s["state"] == "receiving" for s in feeds)
    summary = status["counts"]
    counts = summary["incidents"]
    cards = [("RETAINED EVENTS", summary["events"], ink),
             ("FRESH FEEDS", f"{live} / {len(feeds)}", mint if live == len(feeds) else red),
             ("OPEN CASES", counts["open"], warn if counts["open"] else ink),
             ("ACKNOWLEDGED", counts["acknowledged"], ink), ("CLOSED", counts["closed"], ink)]
    for index, (label, number, color) in enumerate(cards):
        x = 24 + index * 209
        rect(x, 126, 196, 88, "white")
        text(x + 16, 154, label, 12, muted, True)
        text(x + 16, 192, number, 28, color, True)

    rect(24, 230, 483, 195, "white")
    text(43, 262, "Network coverage", 19, ink, True)
    for index, (label, key) in enumerate((("Cabled paths", None), ("Routing peers by router", "OSPF 13"),
                                          ("HTTPS service switches", "HTTPS"), ("SYSLOG receiver", "SYSLOG"))):
        states = [components.get(k, "missing") for k, (_, detail) in expected.items()
                  if (" to " in detail if key is None else detail == key)]
        healthy = states.count("up")
        y = 300 + index * 32
        text(43, y, label)
        rect(252, y - 10, 137, 9, "#e3ebf1", 4)
        if healthy:
            rect(252, y - 10, 137 * healthy / len(states), 9, mint, 4)
        text(408, y, f"{healthy} / {len(states)}", 15, mint if healthy == len(states) else red, True)

    rect(24, 441, 483, 210, "white")
    text(43, 474, "Feed freshness", 19, ink, True)
    text(329, 473, f"{status['window_seconds']} s window", 13, muted)
    for index, feed in enumerate(feeds):
        x, y = 44 + index // 4 * 233, 512 + index % 4 * 35
        color = mint if feed["state"] == "receiving" else red
        rect(x, y - 10, 9, 9, color, 4)
        text(x + 17, y, feed["source"], 13, ink, True)
        age = str(feed["age_seconds"]) + " s" if feed["state"] == "receiving" else feed["state"]
        text(x + 153, y, age, 13, color)

    rect(523, 230, 533, 421, "white")
    text(542, 262, "Incident queue", 19, ink, True)
    text(898, 262, "OPEN FIRST", 12, muted, True)
    text(542, 295, "ID", 12, muted, True)
    text(595, 295, "RULE", 12, muted, True)
    text(784, 295, "SOURCE", 12, muted, True)
    text(926, 295, "STATE", 12, muted, True)
    labels = {component_id("syslog", d, "signature 2004"): d for d in ("HUB-CHI", "HUB-DAL", "IPS-HQ")}
    labels.update({k: v[0] for k, v in expected.items()})
    entries = status["incidents"]
    if not entries:
        text(542, 337, "No incidents recorded. Check feed freshness.", 15, muted)
    rules = {"ips_quarantine": "IPS quarantine", "repeated_sensor_alert": "Signature burst",
             "network_app_correlation": "Network + application", "posture_or_revocation": "Posture / revocation"}
    for index, event in enumerate(entries[:13]):
        y = 320 + index * 23
        if index % 2 == 0:
            rect(535, y - 16, 509, 22, "#f1f5f9", 4)
        text(542, y, event["id"], 12, muted)
        text(595, y, rules.get(event["type"], event["type"].replace("_", " ").capitalize()), 13, ink, True)
        text(784, y, labels.get(event["component_id"], event["source"]), 13)
        text(926, y, event["state"], 13, {"closed": mint, "open": warn, "acknowledged": muted}[event["state"]], True)
    text(542, 628, f"Showing {min(13, len(entries))} of {sum(counts.values())} cases  /  details in JSON", 13, muted)
    text(28, 686, "Snapshot only. A service switch is not a transaction check. A signature is not proof of a block.", 15, navy, True)
    items.append("</g></svg>")
    return "\n".join(items)
