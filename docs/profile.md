# The document read by sigma-check

Use this with [YAML 1.2.2](https://yaml.org/spec/1.2.2/).
The executable definition is [document](../grammar/specs/Lib.antt).
It uses Unicode scalar numbers. The total contract of
[read](../grammar/src/lib.rt) is equality with that function on every
input. Both success and refusal are values. The grammar describes a
restricted language. It does not assert agreement with every YAML loader.

## Stream and locations (sections 5, 6 and 9)

The command accepts UTF-8. It removes one initial BOM and replaces CRLF
and lone CR with LF. A line starting at column one with three hyphens
and a boundary (space, tab or end of line) starts a document. Keep a
comment or directive preamble with its document. A directive causes
refusal. Count a file without content as a refused input.

The grammar receives one such document. Lines and columns count from
one. Columns count Unicode scalars, including a tab as one. On a UTF-8
error before decoding the command reports a byte column. File locations
add the line offset of the document. Report the position where the
grammar can decide the error. For example a sibling can establish that
a pending child was empty. The command bounds files at 4 MiB. Position
increments in the formal model saturate at 4194305.

The optional start and end lines contain --- and ... respectively,
followed by whitespace, an optional separated comment or end of line.
Outside scalars skip blank and comment lines. Reject raw C0 except HT
and LF, DEL, C1, U+2028, U+2029, U+FEFF, U+FFFE and U+FFFF. Reject
non-scalars. Indent with spaces. A hash starts a comment after separation
or at the start of a line. The hash in a#b is content.

## Document events (sections 7.4 and 8.2)

    node     = Leaf(position, plain, text)
             | Open(position, map)  (Key(position, text) node)* Close
             | Open(position, list) node* Close
    document = node
    answer   = Document(events) | Refused(line, column, reason)

Map is true in Open. Plain is true for an unquoted non-block scalar.
Retain order and decoded spelling. Keys are nonempty single-line scalars.
Reject a repeated decoded key anywhere, including unused metadata. Reject
the merge key << even if quoted. Anchors, aliases, tags, explicit keys
and implicit empty nodes are outside the profile. Write null or ''.
A map can contain up to 4096 keys. Root depth is zero. A child increases
depth by one. Refuse a node at depth greater than 32.

* In a block map each sibling key starts in the same column. A colon
  followed by separation or end of line introduces its value. Put a
  child on that line or indent it on the following content line.
* In a block list start each item in the same column with a separated
  hyphen. The item can start a compact map or another list. A list
  under a map key can align its hyphens with the key. A key in that
  column then closes the list.
* Dedent closes collections back to an open sibling column. Reject
  unexplained indentation. In flow form use braces for maps and brackets
  for lists. Separate entries by commas. A trailing comma is allowed.
  Keep the whole collection on one line. Separate key colons even
  after quoted keys. Spell flow maps with braces.
* The token rules are opening, lex and scan. The collection decisions
  are align, keyed, node and expect. The function tokens consumes one
  physical line. Move skips the remainder of an already decoded token.
  Halt ends that line. The function lines feeds resume and then done.

## Text (sections 5.7, 7.3 and 8.1)

A plain scalar stops before a separated colon, a separated comment or
end of line. Flow punctuation also stops it in flow context. Trim trailing
separation. In block context a more indented line can continue plain
text. Fold adjoining lines to a space, and n intervening blank lines
to n line feeds. A trailing comment ends continuation.

Keep quoted scalars on one physical line. Double an apostrophe inside
single quotes. In double quotes use the YAML single-character escapes
or x, u and U with 2, 4 and 8 hex digits after the backslash. The decoded
number must be a Unicode scalar. There is no surrogate pairing in YAML.

Block headers are | for literal and > for folded, optionally followed by
- or +. Explicit indentation digits are outside the profile. Infer the
margin from the leading nonblank content line. Leading blank indentation
may not exceed that margin. Remove the margin from content and keep
additional indentation. Hashes are ordinary content here. A folded break
between ordinary lines becomes a space. With n intervening blank lines
keep n breaks instead. Preserve breaks beside more indented lines.
For the trailing breaks, - strips all, + keeps all, and the default
keeps one if there was a break after content. Do not invent a final LF.

## Detection operands

Apply the Sigma profile after scanning. Key names and labels use decoded
text. Detection operands use the following order.

| Spelling | Interpretation |
|---|---|
| Quoted or block | Text, including escaped and folded content |
| null, true, false in lowercase | Null or Boolean |
| Optional minus and 0 or nonzero decimal digits | Integer, up to 128 characters including sign. Treat -0 as 0 |
| no, ON, Null, y, ~ and similar schema words | Refuse and ask for quotes |
| 1e3, 0x10, 012, +7, 1.2, 12:25, .inf | Refuse and ask for quotes |
| 2026-12-26 or a timestamp with a date prefix | Refuse and ask for quotes |
| 1.2.3, v1.2, 127.0.0.1, other unambiguous plain text | Text |

See [atom.rt](../rules/src/atom.rt) for the ambiguity tests. Quoting
'012' preserves three characters. A numeric rule will never match a
string by coercion. The profile deliberately avoids a loader's default
schema for choosing which spelling is a number or Boolean.

## JSON lines

Split at LF, including a final unterminated line. Count the LF toward
the 4 MiB line bound. Drain an oversized line before proceeding. Each
line must be a UTF-8 JSON object with up to 256 members. Reject arrays,
nested objects, duplicate decoded names, lone surrogates, fractions and
exponents. A valid UTF-16 escape pair decodes to one scalar. Keep integers
up to 128 characters as decimal digits, including values beyond 64 bits.
Validate every member even when the rules never request it.

The [strict contract](../strict/specs/Lib.antt) uses coilson read at
depth 128, UTF-8 and recursive uniqueness. The earlier flat guard and
the subsequent ordered projection are defined in
[projection](../projection/specs/Lib.antt). Missing keys produce Absent.
For keyword matching retain string values in input order except for
the four EVTX provenance keys.
