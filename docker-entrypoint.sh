#!/bin/sh
# Hosts often mount the data disk owned by root. Take ownership, then drop root for good.
set -e
if [ "$(id -u)" = 0 ]; then
  chown -R shield:shield /data
  exec setpriv --reuid=shield --regid=shield --init-groups "$@"
fi
exec "$@"
