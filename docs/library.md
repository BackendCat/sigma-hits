# Call the library from another project

Pass a pattern and text as code points. In the pattern, 1114112 stands for `?` and 1114113 for `*`.
Here 97 is `a` and 98 is `b`. The pattern matches `ab` but misses `ba`.
A star alone also matches empty text.

The [contract](../src/lib.rt) fixes the answer to the last cell of the [table](../specs/Lib.antt).
A star uses the cells above and to the left. A literal uses the diagonal and the character comparison.
The proof does not tell you that the table captures every Sigma convention, or that a YAML rule
became the right tokens. See [what the tests cover](guarantees.md).

## Build the example

Use a fresh folder on x86-64 Linux. Copy `.bazelrc` and `.bazelversion` from this release.
Install the [pinned Rattle compiler](../CONTRIBUTING.md) under `.cache/upstream`.
Create these three files.

`MODULE.bazel`

```python
module(name = "try_sigma_hits")
bazel_dep(name = "rattle")
bazel_dep(name = "sigma_hits")
git_override(
    module_name = "sigma_hits",
    remote = "https://github.com/BackendCat/sigma-hits.git",
    tag = "v0.3.0",
)
local_path_override(
    module_name = "rattle",
    path = ".cache/upstream/rattle",
)
```

`BUILD.bazel`

```python
load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "read",
    deps = ["@sigma_hits//:sigma", "@rattle//library/std"],
)
```

`src/main.rs`

```rust
fn main() {
    let pattern = [97, 1114113]; // a*
    println!("{}", sigma::wildcard(&pattern, &[97, 98])); // ab
    println!("{}", sigma::wildcard(&pattern, &[98, 97])); // ba
}
```

Run from the project folder.

```sh
bazel build //:read && ./bazel-bin/read
```

Expected output

```text
true
false
```
