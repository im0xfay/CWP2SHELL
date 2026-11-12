#!/bin/bash
# CWP2SHELL lab entrypoint: reproduce the CWP layout (user panel on 8080, user API bound to
# LOOPBACK:2302 only) and seed the marker files the pipeline needs to observe.
set -e

# user API on loopback only — same containment as CWP's 127.0.0.1:2302
php -S 127.0.0.1:2302 -t /var/www/html/cwsim/userapi /var/www/html/cwsim/userapi/index.php \
  >/var/log/cwsim-userapi.log 2>&1 &

# a second service on the docker network (not loopback): the "reflector" peer
php -S 0.0.0.0:2304 -t /var/www/html/cwsim/reflector /var/www/html/cwsim/reflector/index.php \
  >/var/log/cwsim-reflector.log 2>&1 &

# marker files: root-owned /tmp marktomb that only root can read
echo "${CWSIM_ROOT_FLAG:-CWSIM_ROOT_OK}" > /tmp/.cwsim_root_flag
chmod 600 /tmp/.cwsim_root_flag
echo "CWSIM_LOOP_OK" > /tmp/.cwsim_loop
chmod 644 /tmp/.cwsim_loop
printf 'cwsim-hosted-account\n' > /tmp/.cwsim_accounts

# world-writable web path so the file-write sink has a legal landing zone
chmod 777 /var/www/html/cwsim/public 2>/dev/null || true

echo "[cwsim] user panel  :8080   user API 127.0.0.1:2302   reflector :2304"
echo "[cwsim] hardened dispatcher=${CWSIM_HARDENED}  api-hardened=${CWSIM_API_HARDENED:-0}  siteauth=${CWSIM_SITEAUTH:-0}"
exec "$@"
