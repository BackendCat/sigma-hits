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
more = 0
for log, (ids, channels) in theirs.items():
    assert ours[log][0] == ids and ours[log][1][: len(channels)] == channels, (log, ours[log], ids, channels)
    more += len(ours[log][1]) - len(channels)
assert more == source.count("// As in the events") + source.count("and the next one"), more
print(len(theirs), "logs as in the taxonomy, and", more, "more names of channels")
