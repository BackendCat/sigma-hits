"""Compare decoded YAML nodes, including ignored metadata, before conversion."""

from pathlib import Path
import subprocess
import sys

import yaml


def field(value):
    content = value.encode()
    return str(len(content)).encode() + b":" + content


def encode(node):
    if isinstance(node, yaml.ScalarNode):
        return (b"s" if node.style else b"p") + field(node.value)
    if isinstance(node, yaml.SequenceNode):
        return b"[" + b"".join(map(encode, node.value)) + b"]"
    return b"{" + b"".join(field(k.value) + encode(v) for k, v in node.value) + b"}"


def main():
    paths = sorted(p for root in sys.argv[2:] for p in Path(root).rglob("*.yml"))
    refused = 0
    for start in range(0, len(paths), 100):
        batch = paths[start:start + 100]
        stream = subprocess.check_output([sys.argv[1], *batch])
        for path in batch:
            if stream.startswith(b"!"):
                refused += 1
                stream = stream[1:]
                continue
            expected = encode(yaml.compose(path.read_bytes(), Loader=yaml.CBaseLoader))
            if not stream.startswith(expected):
                n = next(i for i, pair in enumerate(zip(stream, expected)) if pair[0] != pair[1])
                raise AssertionError((path, n, stream[n:n + 70], expected[n:n + 70]))
            stream = stream[len(expected):]
        assert not stream
    print(len(paths), "files", len(paths) - refused, "equal trees", refused, "refused")


if __name__ == "__main__":
    main()
