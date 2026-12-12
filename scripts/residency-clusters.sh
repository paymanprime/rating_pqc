#!/bin/sh
# Two PostgreSQL clusters standing in for the US and EU stacks, for
# residency's TestReplication (X-07). Usage: residency-clusters.sh start|stop [DIR]
# Prints the environment the test needs. PostgreSQL 16 or later; BIN may name
# its binaries' directory.
set -e
D=${2:-/tmp/pqr-residency}
B=${BIN:-$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -1)}
RUNAS=""
if [ "$(id -u)" = 0 ]; then RUNAS="su postgres -c"; fi
run() { if [ -n "$RUNAS" ]; then su postgres -c "$*"; else sh -c "$*"; fi; }
case "$1" in
start)
  for x in us:5441 eu:5442; do
    n=${x%:*}; p=${x#*:}
    if [ -f "$D/$n/postmaster.pid" ]; then continue; fi
    mkdir -p "$D"; [ -n "$RUNAS" ] && chown postgres "$D"
    run "rm -rf $D/$n && $B/initdb -D $D/$n -A trust -U postgres -E UTF8 --no-locale >/dev/null"
    printf "port=%s\nunix_socket_directories='%s'\nlisten_addresses=''\nwal_level=logical\nmax_replication_slots=10\nmax_wal_senders=10\nmax_logical_replication_workers=8\nfsync=off\n" "$p" "$D" >> "$D/$n/postgresql.conf"
    run "$B/pg_ctl -D $D/$n -l $D/$n.log -w start >/dev/null"
  done
  echo "PQR_RESIDENCY_US=host=$D port=5441 user=postgres dbname=postgres sslmode=disable"
  echo "PQR_RESIDENCY_EU=host=$D port=5442 user=postgres dbname=postgres sslmode=disable" ;;
stop)
  for n in us eu; do run "$B/pg_ctl -D $D/$n -m fast stop >/dev/null" || true; done ;;
*) echo "usage: $0 start|stop [DIR]" >&2; exit 2 ;;
esac
