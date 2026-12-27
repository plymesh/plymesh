#!/bin/sh
# Not for a new version, where the first argument is another one.
case "$1" in
  remove | 0) ;;
  *) exit 0 ;;
esac
if [ -d /run/systemd/system ] && [ -e /etc/systemd/system/@PROGRAM@.service ]; then
  /usr/bin/@PROGRAM@ service uninstall || true
fi
