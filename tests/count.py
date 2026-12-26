"""Count admission, including overlaps with unsupported modifiers."""

import sys
from collections import Counter
from pathlib import Path

import yaml

from adapter.model import Projection, Refusal
from adapter.reader import MODIFIERS, TRANSFORMS, documents, read_rule


def count(roots):
    totals = Counter()
    refused = Counter()
    projection = Projection()
    for root in roots:
        for path in sorted(Path(root).rglob("*.yml")):
            for content in documents(path.read_bytes()):
                totals["documents"] += 1
                doc = yaml.load(content, Loader=yaml.CSafeLoader)
                detection = doc.get("detection", {})
                keys = {key for name, sel in detection.items() if name != "condition"
                        for part in (sel if isinstance(sel, list) else [sel])
                        if isinstance(part, dict) for key in part}
                mods = {m for k in keys for m in k.split("|")[1:]}
                totals["regex"] += "re" in mods
                totals["supported_modifiers"] += mods <= MODIFIERS | TRANSFORMS
                try:
                    rule = read_rule(content, str(path))
                    projection.encode(rule.tree)
                except Refusal as error:
                    message = str(error)
                    reason = (message.split(" on ")[0] if message.startswith("unsupported modifier")
                              else message.split("'")[0].strip())
                    refused[reason] += 1
                    continue
                totals["accepted"] += 1
    print(totals, "refused", sum(refused.values()), "slots", len(projection.slots))
    print(refused.most_common(20))


if __name__ == "__main__":
    count(sys.argv[1:])
