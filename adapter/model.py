"""Resolve field views and encode typed trees for the Rattle matcher."""

from array import array
from dataclasses import dataclass, field
from enum import IntEnum
from ipaddress import ip_address

MAX_FRAME = 16 * 1024 * 1024
ONE, MANY = 0x110000, 0x110001
PROVENANCE = {"__file", "__offset", "__id", "__written"}
DASHES = frozenset("-/\u2013\u2014\u2015")


class Refusal(ValueError):
    pass


class Op(IntEnum):
    PRESENT = 0
    SCALAR = 1
    FIELD = 2
    WORDS = 3
    NOT = 4
    AND = 5
    OR = 6


class Pattern(IntEnum):
    LITERAL = 0
    PREFIX = 1
    SUFFIX = 2
    SUBSTRING = 3
    WILD = 4


@dataclass(frozen=True)
class View:
    name: str
    cased: bool = False
    windash: bool = False
    network: object = None
    reference: str | None = None
    substring: bool = False

    def project(self, event):
        value = event[self.name]
        if self.network is not None:
            if not isinstance(value, str) or "%" in value:
                return False
            try:
                return ip_address(value) in self.network
            except ValueError:
                return False
        if self.reference is None:
            return value
        if self.reference not in event:
            return False
        other = event[self.reference]
        if type(value) is not type(other):
            return False
        if not isinstance(value, str):
            return not self.substring and value == other
        left = tuple(map(str.casefold, value))
        right = tuple(map(str.casefold, other))
        if self.substring:
            return any(left[i:i + len(right)] == right for i in range(len(left) - len(right) + 1))
        return left == right


@dataclass(frozen=True)
class Tree:
    op: Op
    children: tuple = ()
    view: View | None = None
    payload: tuple = ()


def combine(op, parts):
    level = list(parts)
    if not level:
        raise Refusal("empty selection or list")
    while len(level) > 1:
        pairs = [Tree(op, (level[i], level[i + 1])) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            pairs.append(level[-1])
        level = pairs
    return level[0]


def scalar(value):
    if value is None:
        return (0,)
    if isinstance(value, bool):
        return (1, int(value))
    return (2, *map(ord, str(value)))


# Keep one symbol per input scalar even when a Unicode fold expands.
_expansions = {}


def symbol(ch, view):
    if view.windash and ch in DASHES:
        return ord("-")
    if view.cased:
        return ord(ch)
    folded = ch.casefold()
    if len(folded) == 1:
        return ord(folded)
    return _expansions.setdefault(folded, MANY + 1 + len(_expansions))


def pattern(text, view, kind):
    tokens = []
    if kind in ("contains", "endswith"):
        tokens.append(MANY)
    i = 0
    while i < len(text):
        ch = text[i]
        i += 1
        if ch == "\\" and i < len(text) and text[i] in "\\*?":
            tokens.append(symbol(text[i], view))
            i += 1
        elif ch == "*":
            if not tokens or tokens[-1] != MANY:
                tokens.append(MANY)
        elif ch == "?":
            tokens.append(ONE)
        else:
            tokens.append(symbol(ch, view))
    if kind in ("contains", "startswith") and (not tokens or tokens[-1] != MANY):
        tokens.append(MANY)

    left = bool(tokens and tokens[0] == MANY)
    right = bool(tokens and tokens[-1] == MANY)
    middle = tokens[int(left):len(tokens) - int(right)]
    if ONE in middle or MANY in middle:
        return (Pattern.WILD, len(tokens), *tokens)
    mode = {(False, False): Pattern.LITERAL, (True, True): Pattern.SUBSTRING,
            (True, False): Pattern.SUFFIX, (False, True): Pattern.PREFIX}
    return (mode[left, right], len(middle), *middle)


WORDS = View("")


@dataclass
class Projection:
    slots: dict = field(default_factory=dict)
    keywords: bool = False

    def encode(self, tree):
        packet = array("I")
        stack = [(tree, 0)]
        added = {}
        keywords = False
        while stack:
            node, depth = stack.pop()
            if depth > 128:
                raise Refusal("expanded rule depth exceeds 128")
            packet.append(node.op)
            if node.view is not None:
                if node.view in self.slots:
                    index = self.slots[node.view]
                else:
                    index = added.setdefault(node.view, len(self.slots) + len(added))
                packet.append(index)
            keywords |= node.op == Op.WORDS
            packet.extend(node.payload)
            if len(packet) * 4 > MAX_FRAME:
                raise Refusal("expanded rule exceeds 16 MiB")
            stack.extend((child, depth + 1) for child in reversed(node.children))
        self.slots.update(added)
        self.keywords |= keywords
        return packet

    def record(self, event):
        packet = array("I", [len(self.slots)])
        for view in self.slots:
            if view.name not in event:
                packet.append(0)
                continue
            value = view.project(event)
            if isinstance(value, str):
                packet.extend((2, len(value)))
                add_text(packet, value, view)
            else:
                content = scalar(value)
                packet.extend((1, len(content), *content))
        words = [v for k, v in event.items()
                 if k not in PROVENANCE and isinstance(v, str)] if self.keywords else []
        packet.append(len(words))
        for word in words:
            packet.append(len(word))
            add_text(packet, word, WORDS)
        if len(packet) * 4 + 4 > MAX_FRAME:
            raise Refusal("projected record exceeds 16 MiB")
        return packet


def add_text(packet, text, view):
    if text.isascii() and not view.windash:
        packet.extend(map(ord, text if view.cased else text.lower()))
        return
    packet.extend(symbol(ch, view) for ch in text)
