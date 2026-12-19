#!/bin/sh
# the rootfs's loader started directly (ldd's way): --argv0 names the program as the kernel would
exec "$1" --argv0 directname /bin/bash -c 'echo "$0"'
