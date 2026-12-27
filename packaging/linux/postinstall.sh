#!/bin/sh
# scripts/package.sh replaces the names in all of these.
# dpkg calls this with "configure" and the old version, rpm with the number of versions.
set -e
case "$1" in
  configure) old=$2 ;;
  1) old= ;;
  2) old=yes ;;
  *) exit 0 ;;
esac
# Nobody can start services in most containers.
[ -d /run/systemd/system ] || exit 0
# Then somebody has removed the service, but not the program.
if [ -n "$old" ] && [ ! -e /etc/systemd/system/@PROGRAM@.service ]; then exit 0; fi
if [ -e /usr/local/bin/@PROGRAM@ ]; then
  echo "@PROGRAM@: there is another one in /usr/local/bin, which should be deleted" >&2
fi
# Whoever has used sudo can control the service. A new version does not change that.
/usr/bin/@PROGRAM@ service install ||
  echo '@PROGRAM@: the service does not run, try "sudo @PROGRAM@ service install"' >&2
