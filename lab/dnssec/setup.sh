#!/bin/sh
# DNSSEC lab for probe/dnskey's TestAgainstBIND (Stage 5 plan, "DNSSEC"):
# BIND signs zones with each algorithm the profile maps, serves them on
# 127.0.0.1:5301, and a second BIND validates them on 127.0.0.1:5302 against
# static trust anchors. Usage: setup.sh DIR; then
#   PQR_DNSLAB=127.0.0.1:5302 go test ./probe/dnskey -run TestAgainstBIND
# Stop it with: kill $(cat DIR/auth/named.pid DIR/res/named.pid)
set -e
D=${1:-/tmp/dnslab}
rm -rf "$D"; mkdir -p "$D/auth" "$D/res"; cd "$D/auth"
zone() { # name alg ksk-bits zsk-bits [extra signzone args]
  z=$1; a=$2
  cat > "$z.db" <<Z
\$TTL 300
@ IN SOA ns.$z. host.$z. 1 3600 600 86400 300
@ IN NS ns.$z.
ns IN A 127.0.0.1
www IN A 192.0.2.1
Z
  if [ -n "$3" ]; then k=$(dnssec-keygen -q -a "$a" -b "$3" -f KSK "$z"); z1=$(dnssec-keygen -q -a "$a" -b "$4" "$z");
  else k=$(dnssec-keygen -q -a "$a" -f KSK "$z"); z1=$(dnssec-keygen -q -a "$a" "$z"); fi
  cat "$k.key" "$z1.key" >> "$z.db"
  echo "$k" > "$z.ksk"
}
zone a8short.test RSASHA256 2048 1024
zone a8.test RSASHA256 2048 2048
zone a13.test ECDSAP256SHA256
zone a14.test ECDSAP384SHA384
zone a15.test ED25519
zone a16.test ED448
zone island.test ECDSAP256SHA256
zone bogus.test ECDSAP256SHA256
zone roll.test RSASHA256 2048 2048
k2=$(dnssec-keygen -q -a ECDSAP256SHA256 -f KSK roll.test); z2=$(dnssec-keygen -q -a ECDSAP256SHA256 roll.test)
cat "$k2.key" "$z2.key" >> roll.test.db
SHA1=yes; zone a5.test RSASHA1 2048 2048 2>/dev/null || SHA1=no
for z in *.db; do
  n=${z%.db}
  if [ "$n" = bogus.test ]; then dnssec-signzone -q -P -s 20200101000000 -e 20200201000000 -o "$n" "$z" >/dev/null
  else dnssec-signzone -q -o "$n" "$z" >/dev/null; fi
done
{
  echo "options { directory \"$D/auth\"; listen-on port 5301 { 127.0.0.1; }; listen-on-v6 { none; }; pid-file \"$D/auth/named.pid\"; recursion no; allow-query { any; }; };"
  for z in *.db; do n=${z%.db}; echo "zone \"$n\" { type primary; file \"$D/auth/$z.signed\"; };"; done
} > named.conf
cd "$D/res"
{
  echo "options { directory \"$D/res\"; listen-on port 5302 { 127.0.0.1; }; listen-on-v6 { none; }; pid-file \"$D/res/named.pid\"; recursion yes; allow-recursion { 127.0.0.1; }; dnssec-validation yes; };"
  echo "trust-anchors {"
  for f in "$D"/auth/*.ksk; do
    n=$(basename "$f" .ksk); [ "$n" = island.test ] && continue
    for k in $(cat "$f") $( [ "$n" = roll.test ] && echo "$D/auth/$(basename $k2)" ); do
      awk -v n="$n." '$4=="DNSKEY" || $3=="DNSKEY" {for(i=1;i<=NF;i++) if($i=="DNSKEY"){f=$(i+1);p=$(i+2);a=$(i+3);k="";for(j=i+4;j<=NF;j++)k=k $j; printf "  %s static-key %s %s %s \"%s\";\n", n, f, p, a, k}}' "$D/auth/$(basename $k).key"
    done
  done
  echo "};"
  for z in "$D"/auth/*.db; do n=$(basename "$z" .db); echo "zone \"$n\" { type forward; forward only; forwarders { 127.0.0.1 port 5301; }; };"; done
} > named.conf
named-checkconf "$D/auth/named.conf"; named-checkconf "$D/res/named.conf"
# NAMED: a copy of named outside /usr/sbin runs without the distribution's
# AppArmor profile, which would refuse files under $D (CI sets it).
N=${NAMED:-named}
if id bind >/dev/null 2>&1; then chown -R bind "$D"; fi
$N -c "$D/auth/named.conf" -u bind -L "$D/auth/log" 2>/dev/null || $N -c "$D/auth/named.conf" -L "$D/auth/log"
$N -c "$D/res/named.conf" -u bind -L "$D/res/log" 2>/dev/null || $N -c "$D/res/named.conf" -L "$D/res/log"
for i in 1 2 3 4 5 6 7 8 9 10; do
  dig +short -p 5302 @127.0.0.1 a8.test DNSKEY >/dev/null 2>&1 && break
  sleep 1
done
echo "lab ready in $D; RSASHA1 zone: $SHA1"
