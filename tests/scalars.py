"""Compare scalar spelling and block breaks with an independent YAML reader."""

from itertools import product
from pathlib import Path
import sys
import tempfile

from trees import compare


def documents():
    yield "k:\n"
    yield "a:\n  k:  # no child\nb: 1\n"
    yield "a:\n  k:\n  v: ''\n"
    yield "a:\n- item\nb:\n...\n"
    for style, sign, before, middle, after, deeper in product(
            "|>", ("", "+", "-"), range(3), range(3), range(4), (False, True)):
        indent = "    " if deeper else "  "
        yield ("s: " + style + sign + " # header\n" + "\n" * before + "  x#y\n" +
               "\n" * middle + indent + "# content\n  z" + "\n" * after)
    for operand in ("'x''y'", "'no'", '"012"', '"1e3"', '"0x10"', "1.2.3", "2001:db8::1",
                    r'"\x00\u03b1\U0001f642"', r'"\a\b\t\n\v\f\r\e\N\_\L\P"', "a#b", "x:y", "''"):
        for template in ("s: VAL", "- k: VAL\n  s: 'tail'", "s: {k: VAL, t: [VAL, VAL]}",
                         "s:\n- VAL\n- VAL\nz: x", "s:\n  - - VAL\n    - VAL", "s: [VAL,]"):
            yield "---\n" + template.replace("VAL", operand) + " # end\n...\n"
    for n in range(4):
        yield "s: x\n" + "\n" * n + "  y # tail\nz: 7"
        yield "s:\n  one\n" + "\n" * n + "  two # end\n"


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=sys.argv[1]) as folder:
        paths = []
        for i, text in enumerate(documents()):
            path = Path(folder) / f"{i}.yml"
            path.write_text(text)
            paths.append(path)
        assert not compare(sys.argv[2], paths)
