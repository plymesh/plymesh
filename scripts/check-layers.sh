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
if hits=$(grep -E '^plymesh(-proto|-network)? ' <<<"$tree"); then
  echo "error: plymesh-local must not depend on:" >&2
  sort -u <<<"$hits" >&2
  fail=1
fi

# Rule 5: relays and the core library must not know about virtual networks.
for package in plymesh plymesh-relay; do
  tree=$(cargo tree -p "$package" -e normal,build --all-features --target all --prefix none)
  if grep -qE '^plymesh-network ' <<<"$tree"; then
    echo "error: $package must not depend on plymesh-network" >&2
    fail=1
  fi
done

# Rule 6: what programs need from the system has nothing to do with the network.
tree=$(cargo tree -p plymesh-system -e normal,build --all-features --target all --prefix none)
if hits=$(grep -E '^plymesh(-[a-z]+)? ' <<<"$tree" | grep -vE '^plymesh-(system|local) '); then
  echo "error: plymesh-system must not depend on:" >&2
  sort -u <<<"$hits" >&2
  fail=1
fi

# Rule 7: the program that manages networks is not in them, and members do not contain it.
tree=$(cargo tree -p plymesh-control -e normal,build --all-features --target all --prefix none)
if hits=$(grep -E "$forbidden" <<<"$tree"); then
  echo "error: plymesh-control has forbidden dependencies:" >&2
  sort -u <<<"$hits" >&2
  fail=1
fi
tree=$(cargo tree -p plymesh-client -e normal,build --all-features --target all --prefix none)
if grep -qE '^plymesh-control ' <<<"$tree"; then
  echo "error: plymesh-client must not depend on plymesh-control, except in tests" >&2
  fail=1
fi

# Rule 8: whoever only talks to the running client does not contain it.
tree=$(cargo tree -p plymesh-client-commands -e normal,build --all-features --target all --prefix none)
if hits=$(grep -E "$forbidden|^plymesh(-[a-z-]+)? " <<<"$tree" |
  grep -vE '^plymesh-(client-commands|system|local) '); then
  echo "error: plymesh-client-commands must not depend on:" >&2
  sort -u <<<"$hits" >&2
  fail=1
fi

# Rule 9: the interface is not a node.
tree=$(cargo tree -p plymesh-desktop -e normal,build --all-features --target all --prefix none)
if hits=$(grep -E "$forbidden|^plymesh(-[a-z-]+)? " <<<"$tree" |
  grep -vE '^plymesh-(desktop|client-commands|page|system|local) '); then
  echo "error: plymesh-desktop must not depend on:" >&2
  sort -u <<<"$hits" >&2
  fail=1
fi

# Rule 10: only the program that manages networks has a web server.
for package in plymesh plymesh-relay plymesh-client; do
  tree=$(cargo tree -p "$package" -e normal,build --all-features --target all --prefix none)
  if grep -qE '^hyper ' <<<"$tree"; then
    echo "error: $package must not depend on hyper" >&2
    fail=1
  fi
done

[[ $fail -eq 0 ]] && echo "layer check passed"
exit "$fail"
