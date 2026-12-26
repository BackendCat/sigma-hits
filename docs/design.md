# Which rules can we judge?

Build a detector for one preselected stream of flat JSON events. Keep every
input path and document number. Report a hit per matching rule and record.
End with named refusals and totals. An input error must change the exit status.

Use [Sigma v2.1.0](https://github.com/SigmaHQ/sigma-specification/tree/v2.1.0/specification)
(rules and modifiers, public domain). Public [rules](https://github.com/SigmaHQ/sigma/blob/master/LICENSE)
use DRL 1.1. Keep author and title on hits. No public rules shipped here.

## Decisions at the boundary

A is sigma-rule-matcher 0.1.0. B is pySigma-backend-sqlite 2.0.0 on SQLite
logs(F,G), default collation, absent columns filled with NULL. Both use
pySigma 1.5.1. Fourteen of 53 probes gave opposite booleans. These are
observations for that setup. The backend choices below matter to an author.

| Probe | A / B | This profile |
|---|---|---|
| Abc on abc, key F on f | yes/no, no/yes | fold values except cased, exact keys |
| `a?c` on aBc, `a*c` on ac | both yes | one scalar, zero or more scalars |
| `a\\*` on a followed by backslash and z | both yes | paired backslashes give one backslash |
| `a\*b` on `a*b`, `a\?b` on `a?b` | no/yes twice | escape star, question mark and backslash |
| value list, map, list of maps | OR, AND, error/OR | OR, AND, OR |
| null on absent or null | error/yes | explicit null |
| empty on empty, empty on absent | both yes, both no | empty string |
| exists on null, negated equality on missing | yes/no, both yes | present, true |
| all [a,b] on a | yes/no | AND, require two or more |
| contains a?b on zaQbz | both yes | surround parsed pattern with stars |
| re ^a on A | no/no REGEXP function | refuse pending PCRE subset checks with [coilregex](https://github.com/iluebbe/coilregex) |
| cidr 10.1.0.0/16 on 10.1.2.3 | both yes | prefix in the same IP family |
| windash -k on /k | both yes | five dash forms |
| base64offset then contains abc on YWJj | both yes | any stable alignment |
| number 42 on text 42 and reverse | both no | typed integer equality |
| 1 of selection* with matching selection | both yes | OR over matching names, refuse empty set |
| keyword cat on bobcat | both errors | substring in any text value |

Use the [YAML profile](profile.md) with PyYAML syntax nodes as a test
oracle. [PraxisGrove/rattle-yaml](https://github.com/PraxisGrove/rattle-yaml)
(Apache-2.0) also supports general YAML emission. Its schema conversion
can discard the spelling needed for this profile. jopohl/sigma-rust
(MIT or Apache-2.0) covers 2.0.0. The Go engine by markuskont is
Apache-2.0. Neither supplies our Rattle proof.

At SigmaHQ/sigma 7e5653f, 3067 of 3163 main files and 3650 of 3807
across rules* are admitted. Regex occurs in 92 and 125 respectively.
See tests/count.py. coilregex (Apache-2.0) processes nodes per byte,
but its byte dot, missing anchors, counts and flags preclude the
required semantics. jiayaoqijia/regex-automata-rattle lists GPL-3.0.
Both remain outside the binary. The exact refusals include re and
its flags. Placeholder expansion requires deployment-specific values.

## What to prove

For every typed rule and record, running its compiled form gives the
author's recursive meaning. Lifting over a list returns one judgement per
accepted occurrence in order. Projecting the admission decisions back to
their inputs recovers the input sequence, with accepted plus refused equal
to its length. YAML, field mapping and stream I/O require separate checks.
