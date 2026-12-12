#!/bin/sh
set -e
cat > /haproxy.cfg <<CONF
global
  ssl-default-bind-curves ${HAPROXY_CURVES}
defaults
  mode http
  timeout connect 5s
  timeout client 15s
  timeout server 15s
frontend lab
  bind :443 ssl crt /combined.pem ${HAPROXY_BIND}
  http-request return status 204
CONF
haproxy -vv 2>&1 | grep -E "^HAProxy version|Built with OpenSSL|Running on OpenSSL"
exec haproxy -db -f /haproxy.cfg
