#!/bin/sh
set -e
cat > /opt/nginx/conf/nginx.conf <<CONF
worker_processes 1;
daemon off;
error_log stderr warn;
events { worker_connections 256; }
http {
  access_log off;
  server {
    listen 443 ssl;
    ssl_certificate /cert.pem;
    ssl_certificate_key /key.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve ${NGINX_CURVES};
    return 204;
  }
}
CONF
/opt/nginx/sbin/nginx -V 2>&1 | head -2
exec /opt/nginx/sbin/nginx
