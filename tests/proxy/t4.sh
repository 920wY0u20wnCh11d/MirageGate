#!/bin/sh
set -eu
/usr/local/openresty/bin/openresty -e stderr -p /tmp/ -c /check.conf
testone() {
   start=$(cut -d' ' -f1 /proc/uptime)
   wget -T 9 -S -O /dev/null "http://127.0.0.1:17778/staging/robots.txt?$1" 2>/tmp/out || :
   stop=$(cut -d' ' -f1 /proc/uptime)
   code=$(awk '/HTTP\/1/{print $2;exit}' /tmp/out)
   echo "fixture $1 => $code, $(awk -v a=$start -v b=$stop 'BEGIN{print b-a}')s"
   test "$code" = "$2" || { cat /tmp/out; exit 1; }
   awk -v a=$start -v b=$stop -v min=$3 -v max=$4 'BEGIN{exit !(b-a>=min && b-a<max)}'
}
testone 't=0&code=403' 200 0 1
testone 't=1&code=403' 200 0.18 1.5
testone 't=3&code=403' 200 3.8 6
testone 't=4&code=444' 502 0 1
testone 't=4&code=403' 403 0 1
testone 't=4&code=403&dry=1' 403 0 1
echo "PASS isolated T0/T1/T3/T4 proxy matrix"
