# Install on macOS, ARM Linux or an older PC

Unproved means this build lacks Rattle's compiler proof.
The release checks sample inputs against the proved program.
A release may have only the proved archive.

| System | File |
| --- | --- |
| Linux x86-64 with AVX2 (proved) | `sigma-hits-0.3.0-linux-x86_64.tar.gz` |
| Apple silicon | `sigma-hits-0.3.0-macos-arm64-unproved.tar.gz` |
| Intel Mac | `sigma-hits-0.3.0-macos-x86_64-unproved.tar.gz` |
| Linux ARM64 | `sigma-hits-0.3.0-linux-arm64-unproved.tar.gz` |
| Linux x86-64 without AVX2 | `sigma-hits-0.3.0-linux-x86_64-old-unproved.tar.gz` |

## Download and check

Try a rule and one matching input.

Start in an empty folder. Use [GitHub CLI](https://cli.github.com/) for
the attestation. On a Mac, `uname -m` prints `arm64` on Apple silicon
or `x86_64` on Intel or under Rosetta. On Linux set `platform` to
`linux-arm64` or `linux-x86_64-old` instead and use `sha256sum -c`.

```sh
platform=macos-$(uname -m)
name=sigma-hits-0.3.0-$platform-unproved
file=$name.tar.gz
url=https://github.com/BackendCat/sigma-hits/releases/download/v0.3.0
curl -fLO "$url/$file" &&
  curl -fLO "$url/$file.sha256" &&
  shasum -a 256 -c "$file.sha256" &&
  gh attestation verify "$file" --repo BackendCat/sigma-hits \
    --source-ref refs/tags/v0.3.0 \
    --signer-workflow BackendCat/sigma-hits/.github/workflows/unproved.yml &&
  tar -xzf "$file" &&
  cd "$name" &&
  ./sigma-hits --version
```

Look for `OK` and a successful verification. Stop if either check fails.
The version line ends with "Unproved means this build lacks Rattle's compiler proof."

## If macOS blocks the first command

There is no Apple Developer ID signature or notarization. If macOS
cannot verify the developer, check the file and its origin as above.
Only if you trust it, follow [Apple's instructions](https://support.apple.com/en-us/102445)
under System Settings > Privacy & Security > Open Anyway for the named
program. Retry the command. Leave Gatekeeper on. If macOS reports damage
or malware, stop.

## First example

From the extracted folder run

```sh
cat > sample.yml <<'RULE'
title: Sample download
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\certutil.exe'
  condition: selection
level: high
RULE
printf '%s\n' '{"Image":"C:\\Windows\\certutil.exe"}' | ./sigma-hits --any-log sample.yml
```

You see `Sample download` and one matching record. Exit 0 means the check finished. A hit does not change the status.
For Windows logs use the [Mac build of evtx](https://github.com/BackendCat/evtx#install)
and pipe `evtx --flat Logs` into `./sigma-hits --windows sigma/rules/windows`
with the Windows rules from the README.
