#!/bin/bash
# Synthetic downloads. Run from the checkout root.
set -euo pipefail
unset CDPATH
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
digest=$(printf sample | sha256sum)
sed -E "s/^get [a-f0-9]{64} /get ${digest%% *} /" tests/public.sh > "$tmp/get.sh"
cd "$tmp"
export PATH="$tmp:/usr/bin:/bin"
cat > curl <<'CURL'
#!/bin/bash
echo fetch >> requests
printf '%s' "${DATA:-sample}" > "${!#}"
CURL
chmod +x curl
if DATA=invalid bash "$tmp/get.sh" > /dev/null 2>&1; then exit 1; fi
[[ ! -f .cache/public/taxonomy.md ]]
bash "$tmp/get.sh"
[[ $(wc -l < .cache/public/requests) == 3 ]]
echo 'exit 1' >> curl
bash "$tmp/get.sh"
echo changed > .cache/public/sigma.tar.gz
if bash "$tmp/get.sh" > /dev/null 2>&1; then exit 1; fi
