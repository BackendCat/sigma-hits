"""Run the two public APIs on the finite synthetic table in probes.tsv."""

import json
from pathlib import Path
import sqlite3

from sigma.rule import SigmaRule
from sigma_rule_matcher import RuleMatcher
from sigma.collection import SigmaCollection
from sigma.backends.sqlite import sqliteBackend

HERE = Path(__file__).resolve().parent
db = sqlite3.connect(":memory:")
db.execute("CREATE TABLE logs (F,G)")


def answers():
    for i, line in enumerate((HERE / "probes.tsv").read_text().splitlines(), 1):
        body, record, *condition = line.split("\t")
        if not body.startswith("["):
            body = "{" + body + "}"
        rule = ("title: Toy\nlogsource: {product: test}\ndetection:\n  selection: " + body
                + "\n  condition: " + (condition or ["selection"])[0] + "\n")
        event = json.loads(record)
        db.execute("DELETE FROM logs")
        db.execute("INSERT INTO logs VALUES(?,?)", (event.get("F", event.get("f")), event.get("G")))
        try:
            a = RuleMatcher(SigmaRule.from_yaml(rule)).match(event)
        except Exception as error:
            a = type(error).__name__
        try:
            sql = sqliteBackend().convert(SigmaCollection.from_yaml(rule))[0]
            b = bool(db.execute(sql).fetchone())
        except Exception as error:
            b = type(error).__name__
        yield f"{i}\t{a}\t{b}"


if __name__ == "__main__":
    observed = list(answers())
    expected = (HERE / "answers.tsv").read_text().splitlines()
    for got, want in zip(observed, expected, strict=True):
        assert got == want, (got, want)
    print(len(observed), "probe pairs reproduced")
