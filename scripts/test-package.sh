#!/bin/bash
# Installs packages on this computer, uses them, and removes them again:
# test-package.sh <client> <control> [<desktop>]
# On macOS, the interface is in the package of the client.
# Only for computers that nobody needs, such as those of the CI. Needs sudo without a password.
set -euo pipefail
client=$(realpath "$1")
control=$(realpath "$2")
desktop=$(realpath "${3:-$1}")
fail() { echo "error: $1" >&2; exit 1; }
case "$client" in
  *.deb) install() { sudo apt-get install -y --reinstall --allow-downgrades "$control" "$client" "$desktop"; }
    remove() { sudo apt-get purge -y '^plymesh-.*'; } ;;
  *.rpm) install() { sudo dnf install -y "$control" "$client" "$desktop" && sudo rpm -U --force "$control" "$client" "$desktop"; }
    remove() { sudo rpm -e $(rpm -qa 'plymesh-*'); } ;;
  *.pkg)
    install() {
      sudo installer -pkg "$control" -target /
      sudo installer -pkg "$client" -target /
    }
    remove() {
      sudo "$(command -v plymesh-client)" service uninstall
      sudo "$(command -v plymesh-control)" service uninstall
      pkill -x plymesh-desktop
      /Applications/Plymesh.app/Contents/MacOS/plymesh-desktop --remove-autostart
      sudo rm -r /Applications/Plymesh.app
    }
    PATH="$PATH:/Library/Application Support/Plymesh:/Library/Application Support/Plymesh Control" ;;
  *) fail "what is $client?" ;;
esac
# The system has interfaces that come and go, so this looks for an address of the network.
address() { { if [ "$(uname)" = Linux ]; then ip addr; else ifconfig; fi; } | grep -F 'inet 10.123.45.'; }

# Whether there is a window with its page. It stays open.
window() {
  if [ "$(uname)" = Darwin ]; then
    open /Applications/Plymesh.app
    page=com.apple.WebKit.WebContent
  elif command -v plymesh-desktop >/dev/null; then
    xvfb-run -a dbus-run-session plymesh-desktop >/dev/null 2>&1 &
    page=WebKitWebProcess
  else
    return 0
  fi
  for _ in $(seq 60); do pgrep -f "$page" >/dev/null && break; sleep 0.5; done
  sleep 3
  { pgrep -f "$page" && pgrep -x plymesh-desktop; } >/dev/null || fail 'there is no window'
}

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

window
# A new version keeps everything, also while the window is open.
install
for _ in $(seq 20); do address >/dev/null && break; sleep 0.5; done
plymesh-client network list | grep 'interface' && address || fail 'the network is gone'
plymesh-control member list | grep this || fail 'the member is gone'

remove
if address; then fail 'the interface is still there'; fi
pkill -x plymesh-desktop || true
if [ -e ~/Library/LaunchAgents/com.github.plymesh.desktop.plist ]; then fail 'it would start again'; fi
if pgrep -f 'plymesh-(client|control) service'; then fail 'it still runs'; fi
echo 'everything works'
