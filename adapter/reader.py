"""A single, explicit Sigma profile over YAML syntax nodes."""

from base64 import b64encode
from ipaddress import ip_network
import re
from dataclasses import dataclass

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode
from yaml.tokens import AliasToken, AnchorToken, DirectiveToken, TagToken

from .condition import Condition, NAME, RESERVED
from .model import Op, Refusal, Tree, View, WORDS, combine, pattern, scalar

LOADER = getattr(yaml, "CBaseLoader", yaml.BaseLoader)
METADATA = frozenset("""
title id name related status description license author references date modified
tags fields falsepositives level scope taxonomy logsource detection regression_tests_path
simulation
""".split())
MODIFIERS = {"contains", "startswith", "endswith", "all", "windash", "exists", "cased"}
TRANSFORMS = {"cidr", "fieldref", "base64", "base64offset", "wide", "utf16le"}
POSITION = {"contains", "startswith", "endswith"}
AMBIGUOUS = re.compile(
    r"(?i)(?:[-+]?(?:[0-9][0-9_]*(?::[0-9_]+)*(?:\.[0-9_]*)?(?:e[-+]?[0-9_]+)?"
    r"|0x[0-9a-f_]+|0[ob][0-9_]+|\.[0-9_]+(?:e[-+]?[0-9_]+)?|\.inf|\.nan)"
    r"|y|n|yes|no|on|off|~|null|true|false|[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}.*)"
)
INTEGER = re.compile(r"-?(?:0|[1-9][0-9]*)")
DOCUMENT = re.compile(rb"(?m)^---(?=[ \t\r\n]|$)")


@dataclass(frozen=True)
class Rule:
    title: str
    identity: str
    author: str
    tree: Tree


def documents(content):
    content = content.removeprefix(b"\xef\xbb\xbf").replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    start = 0
    for match in DOCUMENT.finditer(content):
        prefix = content[start:match.start()]
        # A directive belongs to the following document and must refuse it.
        if any(line.strip() and not line.lstrip().startswith((b"#", b"%")) for line in prefix.splitlines()):
            yield prefix
            start = match.start()
    yield content[start:]


def read_rule(content, source, label=None):
    try:
        text = content.decode("utf-8-sig")
        for token in yaml.scan(text, Loader=LOADER):
            if isinstance(token, (AliasToken, AnchorToken, TagToken, DirectiveToken)):
                raise Refusal(f"YAML {token.id} at line {token.start_mark.line + 1}")
        node = yaml.compose(text, Loader=LOADER)
        if not isinstance(node, MappingNode):
            raise Refusal("expected one rule map")
        doc = unpack(node)
        if label is not None:
            for key in ("title", "id", "author"):
                value = doc.get(key)
                if isinstance(value, ScalarNode) and value.value.strip():
                    label[key] = value.value
        return resolve(doc, source)
    except (yaml.YAMLError, UnicodeError, RecursionError) as error:
        raise Refusal(f"YAML {str(error)[:300]}") from None


def unpack(node, depth=0):
    if depth > 32:
        raise Refusal("YAML depth exceeds 32")
    if isinstance(node, MappingNode):
        out = {}
        for key, value in node.value:
            if not isinstance(key, ScalarNode) or not key.value or key.value == "<<":
                raise Refusal(f"unsupported mapping key at line {key.start_mark.line + 1}")
            name = key.value
            name.encode("utf-8")
            if name in out:
                raise Refusal(f"duplicate key {name!r} at line {key.start_mark.line + 1}")
            out[name] = unpack(value, depth + 1)
        return out
    if isinstance(node, SequenceNode):
        return [unpack(value, depth + 1) for value in node.value]
    if not isinstance(node, ScalarNode):
        raise Refusal("unsupported YAML node")
    node.value.encode("utf-8")
    return node


def string(node, label):
    if not isinstance(node, ScalarNode) or not node.value.strip():
        raise Refusal(f"missing or invalid {label}")
    return node.value


def resolve(doc, source):
    extra = sorted(doc.keys() - METADATA)
    if extra:
        raise Refusal(f"unsupported rule key {extra[0]!r}")
    title = string(doc.get("title"), "title")
    identity = string(doc["id"], "id") if "id" in doc else source
    author = string(doc["author"], "author") if "author" in doc else ""
    if "taxonomy" in doc and string(doc["taxonomy"], "taxonomy") != "sigma":
        raise Refusal("unsupported taxonomy")
    logsource = doc.get("logsource")
    if not isinstance(logsource, dict) or not (logsource.keys() & {"product", "service", "category"}):
        raise Refusal("missing or invalid logsource")
    for name, value in logsource.items():
        if name not in {"product", "service", "category", "definition"}:
            raise Refusal(f"unsupported logsource key {name!r}")
        string(value, f"logsource {name}")

    detection = doc.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise Refusal("missing detection or condition")
    selections = {}
    for name, entry in detection.items():
        if name == "condition":
            continue
        if not NAME.fullmatch(name) or name in RESERVED:
            raise Refusal(f"unsupported search identifier {name!r}")
        selections[name] = selection(entry)
    conditions = detection["condition"]
    if not isinstance(conditions, list):
        conditions = [conditions]
    tree = combine(Op.OR, (Condition(string(c, "condition"), selections).parse() for c in conditions))
    return Rule(title, identity, author, tree)


def selection(entry):
    if isinstance(entry, dict):
        return combine(Op.AND, (attribute(key, value) for key, value in entry.items()))
    if not isinstance(entry, list):
        raise Refusal("selection must be a map or list")
    if all(isinstance(part, dict) for part in entry):
        return combine(Op.OR, (selection(part) for part in entry))
    return combine(Op.OR, (keyword(part) for part in entry))


def keyword(part):
    text = atom(part)
    if not isinstance(text, str) or not text:
        raise Refusal("expected a nonempty keyword")
    return Tree(Op.WORDS, payload=pattern(text, WORDS, "contains"))


def attribute(key, entry):
    name, *chain = key.split("|")
    if key == "|all":
        if not isinstance(entry, list) or len(entry) < 2:
            raise Refusal("keyword |all requires at least two keywords")
        return combine(Op.AND, (keyword(part) for part in entry))
    if not name:
        raise Refusal(f"unsupported keyword modifier {key!r}")
    if name != name.strip() or any(ord(c) < 32 for c in name):
        raise Refusal(f"invalid field {name!r}")
    if set(chain) & TRANSFORMS:
        items = entry if isinstance(entry, list) else [entry]
        return combine(Op.OR, (transformed(name, chain, atom(item)) for item in items))
    mods = set(chain)
    unknown = [m for m in chain if m not in MODIFIERS]
    if unknown:
        raise Refusal(f"unsupported modifier {unknown[0]!r} on {name}")
    if len(chain) != len(mods) or len(mods & POSITION) > 1:
        raise Refusal(f"conflicting modifiers on {key}")
    view = View(name, "cased" in mods, "windash" in mods)
    if "exists" in mods:
        value = atom(entry)
        if len(mods) != 1 or not isinstance(value, bool):
            raise Refusal(f"{key} requires a boolean and no other modifier")
        test = Tree(Op.PRESENT, view=view)
        return test if value else Tree(Op.NOT, (test,))

    values = entry if isinstance(entry, list) else [entry]
    if "all" in mods and len(values) < 2:
        raise Refusal(f"{key} requires at least two values")
    parts = []
    for item in values:
        value = atom(item)
        if isinstance(value, str):
            mode = next(iter(mods & POSITION), None)
            parts.append(Tree(Op.FIELD, view=view, payload=pattern(value, view, mode)))
            continue
        if value is None and isinstance(entry, list):
            raise Refusal(f"null in field list on {name}")
        if mods - {"all"}:
            raise Refusal(f"non-text operand for {key}")
        payload = scalar(value)
        parts.append(Tree(Op.SCALAR, view=view, payload=(len(payload), *payload)))
    return combine(Op.AND if "all" in mods else Op.OR, parts)


def atom(node):
    if not isinstance(node, ScalarNode):
        raise Refusal("expected scalar field value")
    text = node.value
    if node.style:
        return text
    if not text:
        raise Refusal("implicit empty value, use null or quoted empty text")
    if text == "null":
        return None
    if text in ("true", "false"):
        return text == "true"
    if INTEGER.fullmatch(text):
        if len(text) > 128:
            raise Refusal("integer exceeds 128 characters")
        return int(text)
    if AMBIGUOUS.fullmatch(text):
        raise Refusal(f"quote ambiguous scalar {text!r}")
    return text


def transformed(name, chain, text):
    if not isinstance(text, str):
        raise Refusal("expected text operand")
    if chain == ["cidr"]:
        try:
            if not re.fullmatch(r"[^%/]+/[0-9]+", text):
                raise Refusal("invalid CIDR")
            view = View(name, network=ip_network(text, strict=False))
        except ValueError:
            raise Refusal("invalid CIDR") from None
        return Tree(Op.SCALAR, view=view, payload=(2, *scalar(True)))
    if chain in (["fieldref"], ["fieldref", "contains"]):
        if not text or text.strip() != text or any(ord(c) < 32 for c in text):
            raise Refusal("invalid field reference")
        view = View(name, reference=text, substring=len(chain) == 2)
        return Tree(Op.SCALAR, view=view, payload=(2, *scalar(True)))

    raw = text.encode()
    if "*" in text or "?" in text or not raw or len(raw) > 65536:
        raise Refusal("expected nonempty literal up to 65536 bytes")
    if chain == ["base64", "contains"]:
        needles = [b64encode(raw)]
    else:
        if chain[0] in ("wide", "utf16le"):
            raw = text.encode("utf-16le")
            chain = chain[1:]
        if chain != ["base64offset", "contains"]:
            raise Refusal("unsupported encoding")
        needles = [b64encode(bytes(n) + raw)[(8*n+5)//6:8*(n+len(raw))//6] for n in range(3)]
        if not all(needles):
            raise Refusal("base64offset value too short")
    view = View(name)
    return combine(Op.OR, (Tree(Op.FIELD, view=view, payload=pattern(s.decode(), view, "contains"))
                           for s in needles))
