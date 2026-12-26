#!/bin/sh
# Downloads the driver for virtual interfaces on Windows: wintun.sh <directory>
# Its license permits to distribute it together with programs that use it.
set -eu
mkdir -p "$1"
cd "$1"
curl --fail --silent --show-error --location --output wintun.zip https://www.wintun.net/builds/wintun-0.14.1.zip
sum=07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51
if command -v sha256sum >/dev/null; then set -- sha256sum; else set -- shasum -a 256; fi
echo "$sum  wintun.zip" | "$@" -c - >&2
unzip -q -o -j wintun.zip wintun/bin/amd64/wintun.dll wintun/LICENSE.txt
mv LICENSE.txt WINTUN-LICENSE.txt
rm wintun.zip
