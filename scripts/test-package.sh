#!/bin/bash
# Installs a package on this computer, uses it, and removes it again: test-package.sh <file>
# Only for computers that nobody needs, such as those of the CI. Needs sudo without a password.
set -euo pipefail
file=$(realpath "$1")
fail() { echo "error: $1" >&2; exit 1; }
case "$file" in
  *.deb) install() { sudo apt-get install -y --reinstall --allow-downgrades "$file"; }
    remove() { sudo apt-get purge -y plymesh-client; } ;;
  *.rpm) install() { sudo rpm -U --force "$file"; }
    remove() { sudo rpm -e plymesh-client; } ;;
  *.pkg) install() { sudo installer -pkg "$file" -target /; }
    remove() { sudo "$(command -v plymesh-client)" service uninstall; }
    PATH="$PATH:/Library/Application Support/Plymesh" ;;
  *) fail "what is $file?" ;;
esac
# The system has interfaces that come and go, so this looks for an address of the network.
address() { { if [ "$(uname)" = Linux ]; then ip addr; else ifconfig; fi; } | grep -F 'inet 10.123.45.'; }

install
hash -r
plymesh-client --version
# As a normal user, who is the one that has installed it.
plymesh-client network create test --computer this --range 10.123.45.0/24
for _ in $(seq 20); do plymesh-client network list | grep -q 'interface' && break; sleep 0.5; done
plymesh-client network list
plymesh-client doctor
address || fail 'there is no interface'

# A new version keeps everything.
install
for _ in $(seq 20); do plymesh-client network list 2>/dev/null | grep -q 'interface' && break; sleep 0.5; done
plymesh-client network list | grep 'interface' && address || fail 'the network is gone'

remove
if address; then fail 'the interface is still there'; fi
if pgrep -f 'plymesh-client service'; then fail 'it still runs'; fi
echo 'everything works'
