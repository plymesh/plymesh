#!/bin/sh
# Only if the user wants to keep nothing. The directory has the key of this computer, and maybe
# those of networks.
if [ "$1" = purge ]; then rm -rf /var/lib/plymesh; fi
