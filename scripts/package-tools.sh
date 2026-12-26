#!/bin/bash
# Downloads what scripts/package.sh needs: package-tools.sh <directory>, to be added to PATH.
set -euo pipefail
mkdir -p "$1"
cd "$1"
get() { # <URL> <SHA-256>
  curl -sSfL -o archive.tgz "$1"
  if command -v sha256sum >/dev/null; then echo "$2  archive.tgz" | sha256sum -c -; else echo "$2  archive.tgz" | shasum -a 256 -c -; fi
  tar -xzf archive.tgz
  rm archive.tgz
}
about=https://github.com/EmbarkStudios/cargo-about/releases/download/0.9.3/cargo-about-0.9.3
case "$(uname -sm)" in
  'Linux x86_64')
    get https://github.com/goreleaser/nfpm/releases/download/v2.49.2/nfpm_2.49.2_Linux_x86_64.tar.gz \
      494554fc9105c0bcea5c5e8e6cb9b4ac155ff5b22f27501c9e9e8d8803ca1c15
    get $about-x86_64-unknown-linux-musl.tar.gz \
      3ad1e94ea1e63d69d1961f4fb15ccbbe9575d906111f96d2cb4dce6df48f71b4 ;;
  'Linux aarch64')
    get https://github.com/goreleaser/nfpm/releases/download/v2.49.2/nfpm_2.49.2_Linux_arm64.tar.gz \
      c8fbda66464c76d0dff238ac6edbca5d818c14b333a10611f7dd9a492b7cefde
    get $about-aarch64-unknown-linux-musl.tar.gz \
      eb4d9ff6ebd2518152a8308729431a04b3836e71d2bd5ead7aea69f91a71162e ;;
  'Darwin arm64')
    get $about-aarch64-apple-darwin.tar.gz \
      45520df8680978a6e7c4023ace0e3f311c73efc208cd68e5a7f4ed4822fa0349 ;;
  *) echo "not prepared for $(uname -sm)" >&2; exit 1 ;;
esac
mv cargo-about-*/cargo-about .
