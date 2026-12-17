# shellcheck shell=sh disable=SC2016
# Reports on the frida-server of this app. $1 version. Prints "pid <n>" or
# "pid none" (no pid file); for a pid, "state dead", "state foreign" (the pid
# is not our server) or "state ours" followed by "listen 127.0.0.1:<port>"
# from its command line; then "tcp", the device's /proc/net/tcp and tcp6, and
# "end". The token on its command line is never printed.
case "$1" in ''|.*|*[!0-9.]*) echo 'error arguments'; exit 64;; esac
id -u | grep -qx 0 || { echo 'error root'; exit 65; }
# Only digits of the pid file reach the inner script, after the version; the
# trailing "none" keeps it running once when the file is missing or empty.
{ head -c 32 /data/local/tmp/aemu-frida/run/fs.pid 2>/dev/null | tr -cd 0-9; echo ' none'; } | xargs sh -c '
case "$2" in ""|*[!0-9]*) echo "pid none"; exit 0;; esac
echo "pid $2"
kill -0 "$2" 2>/dev/null || { echo "state dead"; exit 0; }
if head -c 4096 "/proc/$2/cmdline" 2>/dev/null | tr "\000" "\n" | head -n 1 | grep -qxF "/data/local/tmp/aemu-frida/$1/aemu-fs"; then
  echo "state ours"
  head -c 4096 "/proc/$2/cmdline" 2>/dev/null | tr "\000" "\n" | grep -m 1 -x "127\.0\.0\.1:[0-9]*" | sed "s/^/listen /"
else
  echo "state foreign"
fi
' sh "$1"
echo tcp
cat /proc/net/tcp /proc/net/tcp6 2>/dev/null
echo end
