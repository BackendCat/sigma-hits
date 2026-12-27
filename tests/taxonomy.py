"""Compares the tables in cli/src/windows.rt with the Windows part of the Sigma taxonomy.

Usage: taxonomy.py sigma-appendix-taxonomy.md, from
https://github.com/SigmaHQ/sigma-specification/blob/v2.1.0/specification/sigma-appendix-taxonomy.md
"""

import pathlib
import re
import sys

source = (pathlib.Path(__file__).parents[1] / "cli/src/windows.rt").read_text()
constants = dict(re.findall(r'const (\w+): &str = "([^"]*)";', source))


def strings(items):
    return [constants[word] if word else text for text, word in re.findall(r'"([^"]*)"|\b([A-Z_0-9]+)\b', items)]


ours = {}
for name, ids, channels in re.findall(r'Category \{ name: "([^"]*)", ids: &\[(.*?)\], channels: &\[(.*?)\]', source, re.S):
    ours["category", name] = (strings(ids), strings(channels))
for name, channels in re.findall(r'Service \{ name: "([^"]*)", channels: &\[(.*?)\]', source, re.S):
    ours["service", name] = ([], strings(channels))

theirs = {}
taxonomy = pathlib.Path(sys.argv[1]).read_text()
taxonomy = taxonomy[taxonomy.index("### Windows Folder") : taxonomy.index("## Network Events")]
for line in taxonomy.splitlines():
    if not line.startswith("| windows"):
        continue
    log, text = [cell.strip() for cell in line.strip("|").split("|")][1:3]
    kind, name = re.search(r"(category|service): (\S+)", log).groups()
    if "ETW Provider" in text:
        theirs[kind, name] = ([], [])
        continue
    ids, channels = text.split("Channel:")
    channels = [part.strip(" -").removeprefix("WinEventLog:") for part in channels.split("<br>")]
    theirs[kind, name] = (re.findall(r"\b\d+\b", ids) if kind == "category" else [], [part for part in channels if part])

MORE = {("service", name) for name in ("microsoft-servicebus-client", "smbclient-connectivity", "smbserver-connectivity")}
assert ours.keys() == theirs.keys() | MORE, ours.keys() ^ theirs.keys()
# The extra channel names used in event logs.
aliases = {
    "dns-client": ["Microsoft-Windows-DNS-Client/Operational"],
    "dns-server-analytic": ["Microsoft-Windows-DNSServer/Analytical"],
    "dns-server-audit": ["Microsoft-Windows-DNSServer/Audit"],
    "hyper-v-worker": ["Microsoft-Windows-Hyper-V-Worker-Admin", "Microsoft-Windows-Hyper-V-Worker-Operational"],
    "kernel-event-tracing": ["Microsoft-Windows-Kernel-EventTracing/Admin"],
    "vhdmp": ["Microsoft-Windows-VHDMP-Operational"],
}
more = 0
for log, (ids, channels) in theirs.items():
    extra = aliases.get(log[1], []) if log[0] == "service" else []
    assert ours[log] == (ids, channels + extra), (log, ours[log], ids, channels + extra)
    more += len(extra)
print(len(theirs), "logs as in the taxonomy, and", more, "more names of channels")
