#!/bin/sh
# Not for a new version, where the first argument is another one.
case "$1" in
  remove | 0) ;;
  *) exit 0 ;;
esac
if [ -d /run/systemd/system ] && [ -e /etc/systemd/system/plymesh-client.service ]; then
  /usr/bin/plymesh-client service uninstall || true
fi
