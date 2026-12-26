#!/bin/bash
# Makes the files that users download: package.sh <programs> <out>
#
# <programs> has a directory for each target, such as x86_64-unknown-linux-gnu, with the programs.
# Only what is there is packaged. Needs nfpm for Linux, makensis for Windows, and a Mac for macOS.
set -euo pipefail
programs=$(cd "$1" && pwd)
mkdir -p "$2"
out=$(cd "$2" && pwd)
cd "$(dirname "$0")/.."
version=${VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
./scripts/licenses.sh "$work/THIRD-PARTY-LICENSES.txt"
cp LICENSE deploy/plymesh-client.toml deploy/plymesh-relay.toml deploy/plymesh-relay.service "$work"

for target in x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu; do
  [ -d "$programs/$target" ] || continue
  [ $target = x86_64-unknown-linux-gnu ] && arch=amd64 || arch=arm64
  files=$work/linux-$arch
  mkdir "$files"
  install -m 755 "$programs/$target"/plymesh-{client,relay} "$files"
  cp "$work"/{LICENSE,THIRD-PARTY-LICENSES.txt,plymesh-client.toml,plymesh-relay.toml,plymesh-relay.service} "$files"
  for format in deb rpm; do
    ARCH=$arch VERSION=$version FILES=$files nfpm package -f packaging/linux/nfpm.yaml -p $format \
      -t "$out/plymesh-client-$version-linux-$arch.$format"
  done
  tar --owner 0 --group 0 -czf "$out/plymesh-$version-linux-$arch.tar.gz" -C "$work" \
    --transform "s/^linux-$arch/plymesh-$version/" "linux-$arch"
done

target=x86_64-pc-windows-msvc
if [ -d "$programs/$target" ]; then
  files=$work/windows
  mkdir "$files"
  cp "$programs/$target"/plymesh-{client,relay}.exe "$files"
  ./scripts/wintun.sh "$files"
  cp LICENSE "$files/LICENSE.txt"
  # Everything of others in one file.
  { cat "$work/THIRD-PARTY-LICENSES.txt"; printf '\n%80s\nwintun.dll (https://www.wintun.net)\n\n' '' | tr ' ' =; cat "$files/WINTUN-LICENSE.txt"; } >"$files/THIRD-PARTY-LICENSES.txt"
  rm "$files/WINTUN-LICENSE.txt"
  makensis -V2 -DVERSION="$version" -DNUMBERS="${version%%-*}" -DFILES="$files" \
    -DOUT="$out/plymesh-client-$version-windows-x64.exe" packaging/windows/installer.nsi
  cp deploy/plymesh-{client,relay}.toml "$files"
  mv "$files" "$work/plymesh-$version"
  (cd "$work" && zip -qr "$out/plymesh-$version-windows-x64.zip" "plymesh-$version")
  rm -r "$work/plymesh-$version"
fi

if [ -d "$programs/aarch64-apple-darwin" ]; then
  root="$work/root/Library/Application Support/Plymesh"
  mkdir -p "$root" "$work/scripts" "$work/resources"
  for program in client relay; do
    lipo -create "$programs"/{aarch64,x86_64}-apple-darwin/plymesh-$program -output "$work/plymesh-$program"
    # "-" means that nobody vouches for it, but the system wants to have a signature.
    codesign --force --sign "${MACOS_IDENTITY:--}" "$work/plymesh-$program"
  done
  install -m 755 "$work/plymesh-client" "$root"
  cp "$work"/{LICENSE,THIRD-PARTY-LICENSES.txt} "$root"
  cp packaging/macos/postinstall "$work/scripts"
  cp LICENSE "$work/resources"
  pkgbuild --quiet --root "$work/root" --scripts "$work/scripts" --ownership recommended \
    --identifier com.github.plymesh.client --version "$version" "$work/client.pkg"
  productbuild --quiet --distribution packaging/macos/distribution.xml --resources "$work/resources" \
    --package-path "$work" --version "$version" "$out/plymesh-client-$version-macos.pkg"
  files=$work/plymesh-$version
  mkdir "$files"
  mv "$work"/plymesh-{client,relay} "$files"
  cp "$work"/{LICENSE,THIRD-PARTY-LICENSES.txt,plymesh-client.toml,plymesh-relay.toml} "$files"
  COPYFILE_DISABLE=1 tar --uid 0 --gid 0 -czf "$out/plymesh-$version-macos.tar.gz" -C "$work" "plymesh-$version"
fi
ls -l "$out"
