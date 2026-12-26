# What is copied, and from where

## coilson

- Source: https://github.com/iluebbe/coilson, the folder `coilson/`, commit 21ad7073eb4210c91eb3564391a5488dfbb6db36. All files are unchanged but
  `BUILD.bazel`, which got a line that lets the other packages here use it.
- Copyright 2026 the coilson authors, Apache-2.0: `coilson/LICENSE` and `coilson/NOTICE`. The archive of tests that the notice names isn't copied.
- What it is for: reading each record, with proofs.

## Not in this folder

- [rules/src/fold.rt](../rules/src/fold.rt) says which letters are the same without case. It is made from Unicode 16.0.0 by
  [tests/fold_table.py](../tests/fold_table.py). The Unicode licence is among those of Rattle's library in the archive of each release.
- The tables of logs in [cli/src/windows.rt](../cli/src/windows.rt) are from the Sigma specification, which is in the public domain.
