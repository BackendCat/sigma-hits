"""Parse the complete condition. Resolve quantifiers over selection names."""

import re

from .model import Op, Refusal, Tree, combine

RESERVED = {"and", "or", "not", "of", "all", "them", "1", "condition", "timeframe"}
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
TOKEN = re.compile(r"[A-Za-z0-9_*]+|[()]|\S")


def identifiers(pattern, names):
    visible = [name for name in names if not name.startswith("_")]
    if pattern == "them":
        return visible
    if "*" not in pattern:
        raise Refusal(f"expected a name pattern, got {pattern!r}")
    pieces = pattern.split("*")

    def fits(name):
        if not name.startswith(pieces[0]) or not name.endswith(pieces[-1]):
            return False
        end = len(name) - len(pieces[-1])
        pos = len(pieces[0])
        for literal in pieces[1:-1]:
            index = name.find(literal, pos, end)
            if index < 0:
                return False
            pos = index + len(literal)
        return pos <= end

    return [name for name in visible if fits(name)]


class Condition:
    def __init__(self, text, selections):
        self.tokens = iter(TOKEN.findall(text))
        self.current = next(self.tokens, None)
        self.selections = selections

    def parse(self):
        tree = self.disjunction()
        if self.current is not None:
            raise Refusal(f"unexpected condition token {self.current!r}")
        return tree

    def accept(self, token):
        if self.current != token:
            return False
        self.current = next(self.tokens, None)
        return True

    def need(self, token):
        if not self.accept(token):
            raise Refusal(f"expected {token!r} in condition, got {self.current!r}")

    def disjunction(self):
        terms = [self.conjunction()]
        while self.accept("or"):
            terms.append(self.conjunction())
        return combine(Op.OR, terms)

    def conjunction(self):
        terms = [self.factor()]
        while self.accept("and"):
            terms.append(self.factor())
        return combine(Op.AND, terms)

    def factor(self):
        if self.accept("not"):
            return Tree(Op.NOT, (self.factor(),))
        if self.accept("("):
            tree = self.disjunction()
            self.need(")")
            return tree

        name = self.current
        if name is None:
            raise Refusal("incomplete condition")
        self.need(name)
        if name in ("1", "all"):
            self.need("of")
            pattern = self.current
            if not pattern:
                raise Refusal("missing selection pattern")
            self.need(pattern)
            names = identifiers(pattern, self.selections)
            if not names:
                raise Refusal(f"no selections match {pattern!r}")
            op = Op.OR if name == "1" else Op.AND
            return combine(op, (self.selections[key] for key in names))
        if name not in self.selections:
            raise Refusal(f"unknown selection {name!r}")
        return self.selections[name]
