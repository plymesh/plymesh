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
configs=(deploy/plymesh-{client,control,relay}.toml)
cp LICENSE "${configs[@]}" deploy/plymesh-relay.service "$work"

# Those with an installer.
title() { if [ "$1" = client ]; then echo Plymesh; else echo 'Plymesh Control'; fi; }
fill() { # <client or control> <from> <to>
  mkdir -p "$3"
  local file directory=plymesh-control
  if [ "$1" = client ]; then directory=plymesh; fi
  for file in "$2"/*; do
    sed -e "s/@NAME@/$1/g" -e "s/@PROGRAM@/plymesh-$1/g" -e "s/@TITLE@/$(title "$1")/g" \
      -e "s/@DIRECTORY@/$directory/g" "$file" >"$3/$(basename "$file")"
  done
}

for target in x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu; do
  [ -d "$programs/$target" ] || continue
  [ $target = x86_64-unknown-linux-gnu ] && arch=amd64 || arch=arm64
  files=$work/linux-$arch
  mkdir "$files"
  install -m 755 "$programs/$target"/plymesh-{client,control,relay} "$files"
  cp "$work"/{LICENSE,THIRD-PARTY-LICENSES.txt,*.toml,plymesh-relay.service} "$files"
  # Separate, because it needs libraries that servers do not have, and newer systems.
  desktop=$work/desktop-$arch
  mkdir "$desktop"
  install -m 755 "$programs/$target/plymesh-desktop" "$desktop"
  cp "$work"/{LICENSE,THIRD-PARTY-LICENSES.txt} packaging/linux/plymesh-desktop.desktop "$desktop"
  cp apps/plymesh-desktop/icons/icon.png "$desktop/plymesh-desktop.png"
  for format in deb rpm; do
    # As nfpm writes the version of plymesh-client.
    exact=${version/-/\~}
    if [ $format = rpm ]; then exact=$exact-1; fi
    sed -e "s|\${ARCH}|$arch|" -e "s|\${VERSION}|$version|" -e "s|\${EXACT}|$exact|" \
      -e "s|\${FILES}|$desktop|" packaging/linux/desktop.yaml >"$work/desktop-$arch.yaml"
    nfpm package -f "$work/desktop-$arch.yaml" -p $format \
      -t "$out/plymesh-desktop-$version-linux-$arch.$format"
  done
  for name in client control; do
    scripts=$work/scripts-$name-$arch
    mkdir "$scripts-in" && cp packaging/linux/*.sh "$scripts-in"
    fill $name "$scripts-in" "$scripts"
    variables=(-e "s|\${ARCH}|$arch|" -e "s|\${VERSION}|$version|" -e "s|\${FILES}|$files|" -e "s|\${SCRIPTS}|$scripts|")
    sed "${variables[@]}" packaging/linux/$name.yaml >"$work/$name-$arch.yaml"
    for format in deb rpm; do
      nfpm package -f "$work/$name-$arch.yaml" -p $format \
        -t "$out/plymesh-$name-$version-linux-$arch.$format"
    done
  done
  tar --owner 0 --group 0 -czf "$out/plymesh-$version-linux-$arch.tar.gz" -C "$work" \
    --transform "s/^linux-$arch/plymesh-$version/" "linux-$arch"
done

target=x86_64-pc-windows-msvc
if [ -d "$programs/$target" ]; then
  files=$work/windows
  mkdir "$files"
  cp "$programs/$target"/plymesh-{client,control,relay}.exe "$files"
  ./scripts/wintun.sh "$files"
  cp LICENSE "$files/LICENSE.txt"
  # Everything of others in one file.
  { cat "$work/THIRD-PARTY-LICENSES.txt"; printf '\n%80s\nwintun.dll (https://www.wintun.net)\n\n' '' | tr ' ' =; cat "$files/WINTUN-LICENSE.txt"; } >"$files/THIRD-PARTY-LICENSES.txt"
  rm "$files/WINTUN-LICENSE.txt"
  cp "$programs/$target/plymesh-desktop.exe" apps/plymesh-desktop/icons/icon.png "$files"
  for name in client control; do
    makensis -V2 -DVERSION="$version" -DNUMBERS="${version%%-*}" -DFILES="$files" \
      -DNAME=$name -DTITLE="$(title $name)" \
      -DOUT="$out/plymesh-$name-$version-windows-x64.exe" packaging/windows/installer.nsi
  done
  cp "${configs[@]}" "$files"
  rm "$files"/{plymesh-desktop.exe,icon.png}
  mv "$files" "$work/plymesh-$version"
  (cd "$work" && zip -qr "$out/plymesh-$version-windows-x64.zip" "plymesh-$version")
  rm -r "$work/plymesh-$version"
fi

if [ -d "$programs/aarch64-apple-darwin" ]; then
  mkdir -p "$work/resources"
  cp LICENSE "$work/resources"
  for program in client control relay; do
    lipo -create "$programs"/{aarch64,x86_64}-apple-darwin/plymesh-$program -output "$work/plymesh-$program"
    # "-" means that nobody vouches for it, but the system wants to have a signature.
    codesign --force --sign "${MACOS_IDENTITY:--}" "$work/plymesh-$program"
  done
  app=$work/root-client/Applications/Plymesh.app
  mkdir -p "$app/Contents"/{MacOS,Resources}
  lipo -create "$programs"/{aarch64,x86_64}-apple-darwin/plymesh-desktop \
    -output "$app/Contents/MacOS/plymesh-desktop"
  sed "s/@VERSION@/${version%%-*}/" packaging/macos-app/Info.plist >"$app/Contents/Info.plist"
  cp apps/plymesh-desktop/icons/icon.icns "$app/Contents/Resources"
  codesign --force --sign "${MACOS_IDENTITY:--}" "$app"
  for name in client control; do
    root="$work/root-$name/Library/Application Support/$(title $name)"
    mkdir -p "$root" "$work/scripts-$name"
    install -m 755 "$work/plymesh-$name" "$root"
    cp "$work"/{LICENSE,THIRD-PARTY-LICENSES.txt} "$root"
    fill $name packaging/macos "$work/macos-$name"
    install -m 755 "$work/macos-$name/postinstall" "$work/scripts-$name"
    # Otherwise the system replaces a copy of the application that is somewhere else.
    pkgbuild --quiet --analyze --root "$work/root-$name" "$work/$name.plist"
    if [ $name = client ]; then plutil -replace 0.BundleIsRelocatable -bool NO "$work/$name.plist"; fi
    pkgbuild --quiet --root "$work/root-$name" --component-plist "$work/$name.plist" --scripts "$work/scripts-$name" \
      --ownership recommended --identifier com.github.plymesh.$name --version "$version" \
      "$work/$name.pkg"
    productbuild --quiet --distribution "$work/macos-$name/distribution.xml" \
      --resources "$work/resources" --package-path "$work" --version "$version" \
      "$out/plymesh-$name-$version-macos.pkg"
  done
  files=$work/plymesh-$version
  mkdir "$files"
  mv "$work"/plymesh-{client,control,relay} "$files"
  cp "$work"/{LICENSE,THIRD-PARTY-LICENSES.txt,*.toml} "$files"
  COPYFILE_DISABLE=1 tar --uid 0 --gid 0 -czf "$out/plymesh-$version-macos.tar.gz" -C "$work" "plymesh-$version"
fi
ls -l "$out"
