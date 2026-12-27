#!/bin/bash
# Installs packages on this computer, uses them, and removes them again:
# test-package.sh <client> <control>
# Only for computers that nobody needs, such as those of the CI. Needs sudo without a password.
set -euo pipefail
client=$(realpath "$1")
control=$(realpath "$2")
fail() { echo "error: $1" >&2; exit 1; }
case "$client" in
  *.deb) install() { sudo apt-get install -y --reinstall --allow-downgrades "$control" "$client"; }
    remove() { sudo apt-get purge -y plymesh-client plymesh-control; } ;;
  *.rpm) install() { sudo rpm -U --force "$control" "$client"; }
    remove() { sudo rpm -e plymesh-client plymesh-control; } ;;
  *.pkg)
    install() {
      sudo installer -pkg "$control" -target /
      sudo installer -pkg "$client" -target /
    }
    remove() {
      sudo "$(command -v plymesh-client)" service uninstall
      sudo "$(command -v plymesh-control)" service uninstall
    }
    PATH="$PATH:/Library/Application Support/Plymesh:/Library/Application Support/Plymesh Control" ;;
  *) fail "what is $client?" ;;
esac
# The system has interfaces that come and go, so this looks for an address of the network.
address() { { if [ "$(uname)" = Linux ]; then ip addr; else ifconfig; fi; } | grep -F 'inet 10.123.45.'; }

install
hash -r
plymesh-client --version
plymesh-control --version
# As a normal user, who is the one that has installed it.
plymesh-control network create test --range 10.123.45.0/24
plymesh-client network join "$(plymesh-control key create test)" --computer this
for _ in $(seq 20); do address >/dev/null && break; sleep 0.5; done
plymesh-client network list
plymesh-client doctor
address || fail 'there is no interface'

plymesh-control member list | grep this

# A new version keeps everything.
install
for _ in $(seq 20); do address >/dev/null && break; sleep 0.5; done
plymesh-client network list | grep 'interface' && address || fail 'the network is gone'
plymesh-control member list | grep this || fail 'the member is gone'

remove
if address; then fail 'the interface is still there'; fi
if pgrep -f 'plymesh-(client|control) service'; then fail 'it still runs'; fi
echo 'everything works'
