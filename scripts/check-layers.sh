#!/usr/bin/env bash
# Enforce the dependency rules in docs/project-structure.md.
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0

# Rule 1: packages in crates/ must not depend on packages in apps/.
violations=$(cargo metadata --no-deps --format-version 1 | jq -r '
  .workspace_root as $root
  | [.packages[] | select(.manifest_path | startswith($root + "/apps/")) | .name] as $apps
  | .packages[]
  | select(.manifest_path | startswith($root + "/crates/"))
  | .name as $from
  | .dependencies[].name
  | select(. as $d | $apps | index($d))
  | "\($from) -> \(.)"')
if [[ -n "$violations" ]]; then
  echo "error: crates/ must not depend on apps/:" >&2
  echo "$violations" >&2
  fail=1
fi

# Rule 2: the core library must not pull in virtual-NIC or upper-layer crates.
forbidden='^(tun|tun-rs|tun2|tokio-tun|wintun|wintun-bindings|plymesh-netstack|plymesh-ffi) '
tree=$(cargo tree -p plymesh -e normal,build --all-features --target all --prefix none)
if hits=$(grep -E "$forbidden" <<<"$tree"); then
  echo "error: the plymesh core library has forbidden dependencies:" >&2
  sort -u <<<"$hits" >&2
  fail=1
fi

# Rule 4: applications on the local interface must not pull in the network code.
tree=$(cargo tree -p plymesh-local -e normal,build --all-features --target all --prefix none)
if hits=$(grep -E '^plymesh(-proto)? ' <<<"$tree"); then
  echo "error: plymesh-local must not depend on:" >&2
  sort -u <<<"$hits" >&2
  fail=1
fi

[[ $fail -eq 0 ]] && echo "layer check passed"
exit "$fail"
