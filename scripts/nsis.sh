#!/bin/bash
# Builds makensis, which makes the installer for Windows, on Linux: nsis.sh <directory>
# Those of distributions are often without the fixes for CVE-2025-43715 and CVE-2026-42171, with
# which other users of a computer could interfere with installers that the system itself runs.
# Needs scons, a C++ compiler, the headers of zlib, and unzip.
set -euo pipefail
mkdir -p "$1"
cd "$1"
get() { # <file> <SHA-256>
  curl -sSfL --retry 3 -o "$1" "https://downloads.sourceforge.net/project/nsis/NSIS%203/3.13/$1"
  echo "$2  $1" | sha256sum -c -
}
get nsis-3.13.zip ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8
get nsis-3.13-src.tar.bz2 a8ffe024602d46b6d766f9e1ce30c324ad2a24daeacd3efc2642d436a0c157ac
unzip -q nsis-3.13.zip
tar -xjf nsis-3.13-src.tar.bz2
# Everything that is part of installers comes from the archive above, as built by its authors.
(cd nsis-3.13-src && scons -s -j"$(nproc)" makensis VERSION=3.13 NSIS_CONFIG_CONST_DATA_PATH=no \
  SKIPMISC=all SKIPPLUGINS=all SKIPSTUBS=all SKIPUTILS=all)
mv nsis-3.13-src/build/urelease/makensis/makensis nsis-3.13/
cat >makensis <<'END'
#!/bin/sh
here=$(cd "$(dirname "$0")" && pwd)
NSISDIR=$here/nsis-3.13 exec "$here/nsis-3.13/makensis" "$@"
END
chmod +x makensis
rm -r nsis-3.13.zip nsis-3.13-src.tar.bz2 nsis-3.13-src
