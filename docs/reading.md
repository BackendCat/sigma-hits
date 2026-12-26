# Which rule files are read

In a folder, every file that ends in `.yml` or `.yaml` is read, also in folders below. Hidden files and others are counted and left out. A symbolic link is refused by
name and not followed, so that a folder of rules can't lead anywhere else. A file named in the call is read whatever its name is.

A file may hold several rules, with `---` between them. If one is broken, the others still run.
For each refusal the terminal report gives a location such as `demo.yml#2:17:16`.
This means the second rule, line 17 of the file, column 16. The report shortens
paths over 4096 characters and reasons over 512. Use `--json` for the full text.

## YAML

Rules are read as a part of [YAML 1.2](https://yaml.org/spec/1.2.2/), and what isn't in it is refused with its line. Of SigmaHQ's 3,779 rules, one needs quotes around a number with leading zeros.

- Maps, lists, quoted and plain texts, and blocks with `|` and `>`. Lists and maps in brackets stay on one line.
- No anchors, aliases, tags, merge keys (`<<`), explicit keys (`?`), directives, or numbers for the indentation of a block.
- No key twice in a map.
- In a block map, an omitted value is `null` under the [YAML core schema](https://yaml.org/spec/1.2.2/#103-core-schema). Use `''` for empty text.
- Quoted texts stay on one line.
- At most 4 MiB for a file, 4,096 keys in a map, and 32 levels.

**Ambiguous values are refused.** Readers of YAML don't agree on what `no`, `012`, `1e3`, `1.0` or `2026-12-26` is. Write it in quotes.

## Rules

- A rule needs `title`, `logsource`, and `detection` with a `condition`.
- Correlations, filters (`filter:` at the top) and unknown keys at the top are refused, and so are unknown modifiers.
- Names of selections have letters, digits and `_`.
- A selection that the condition doesn't use has to be right too.
- At most 64 brackets inside each other in a condition.
- A [regular expression](meaning.md#regular-expressions) can have 4,096 UTF-8 bytes,
  64 levels of groups and repeat counts up to 1,000. The expanded form may
  use 8,192 cells. Count the two constants, one cell per gate, per class
  range after folding, and per part built while joining the copies.
  Each use in a rule costs 32 units per cell against the 4,194,304 unit
  rule budget, in addition to the source charge. Repeated uses share
  one compilation per file for the same expression and flags.
