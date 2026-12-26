#!/bin/sh
# Writes the licenses of everything that the programs contain: licenses.sh <file>
# Needs cargo-about. Fails if there is a license that nobody has looked at yet.
set -eu
out=$(realpath "$(dirname "$1")")/$(basename "$1")
cd "$(dirname "$0")/.."
cargo about generate --locked --workspace --fail -c packaging/about.toml packaging/about.hbs -o "$out"
